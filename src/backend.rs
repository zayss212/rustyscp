// ============================================================
// Remote backends: SSH/SFTP via russh + russh-sftp,
// FTP/FTPS via suppaftp.
//
// Each session owns a worker thread that owns the connection.
// The UI talks to it through command/event channels so the
// GUI thread never blocks on network I/O.
//
// SSH host keys are verified against ~/.ssh/known_hosts; unknown
// keys trigger a HostKeyQuery event and the UI answers through
// the dedicated hostkey channel (the worker is blocked inside
// the connect future while waiting, so the answer must bypass
// the command channel).
// ============================================================

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// ---------------- Public types ----------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Sftp,
    Ftp,
    Ftps,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Sftp => "SFTP",
            Protocol::Ftp => "FTP",
            Protocol::Ftps => "FTPS",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Sftp => 22,
            Protocol::Ftp | Protocol::Ftps => 21,
        }
    }
}

#[derive(Clone)]
pub enum AuthMethod {
    Password(String),
    PrivateKey {
        path: String,
        passphrase: Option<String>,
    },
}

#[derive(Clone)]
pub struct ConnectParams {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: AuthMethod,
}

#[derive(Clone, Debug)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<u64>, // unix timestamp
}

#[derive(Clone)]
pub enum RemoteCmd {
    Connect(ConnectParams),
    ListDir(String),
    Mkdir(String),
    Rename { from: String, to: String },
    Remove { path: String, is_dir: bool },
    Chmod { path: String, mode: u32 },
    Download { remote: String, local: PathBuf },
    Upload { local: PathBuf, remote_dir: String },
    Disconnect,
}

pub struct HostKeyQuery {
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub algo: String,
    /// True when the key differs from the one stored in known_hosts.
    pub changed: bool,
}

pub enum RemoteEvent {
    Connected { cwd: String, proto: &'static str },
    ConnectFailed(String),
    ListDir {
        path: String,
        result: Result<Vec<RemoteEntry>, String>,
    },
    HostKeyQuery(HostKeyQuery),
    OpDone { description: String, result: Result<(), String> },
    TransferProgress { name: String, done: u64, total: u64 },
    TransferDone { name: String, result: Result<(), String> },
    Log(String),
    Closed,
}

pub struct RemoteHandle {
    pub cmd_tx: Sender<RemoteCmd>,
    pub evt_rx: Receiver<RemoteEvent>,
    /// Send `true` to trust the pending host key, `false` to reject.
    pub hostkey_tx: Sender<bool>,
}

pub fn spawn_remote() -> RemoteHandle {
    let (cmd_tx, cmd_rx) = channel::<RemoteCmd>();
    let (evt_tx, evt_rx) = channel::<RemoteEvent>();
    let (hostkey_tx, hostkey_rx) = channel::<bool>();
    thread::Builder::new()
        .name("rustyscp-remote".into())
        .spawn(move || worker(cmd_rx, evt_tx, hostkey_rx))
        .expect("failed to spawn remote worker thread");
    RemoteHandle { cmd_tx, evt_rx, hostkey_tx }
}

// ---------------- Worker internals ----------------

struct ClientHandler {
    host: String,
    port: u16,
    evt_tx: Sender<RemoteEvent>,
    /// Receiver for the UI's trust/reject answer; taken on first use.
    hostkey_rx: Option<Receiver<bool>>,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let fingerprint = pubkey
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let algo = format!("{:?}", pubkey.algorithm());

        // 1. Already trusted?
        match russh::keys::check_known_hosts(&self.host, self.port, &pubkey) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(russh::keys::Error::KeyChanged { .. }) => {
                // Known but different: warn through the same prompt path.
                let Some(rx) = self.hostkey_rx.take() else { return Ok(false) };
                let _ = self.evt_tx.send(RemoteEvent::HostKeyQuery(HostKeyQuery {
                    host: self.host.clone(),
                    port: self.port,
                    fingerprint: fingerprint.clone(),
                    algo: algo.clone(),
                    changed: true,
                }));
                return match rx.recv_timeout(Duration::from_secs(120)) {
                    Ok(true) => {
                        let _ = russh::keys::known_hosts::learn_known_hosts(&self.host, self.port, &pubkey);
                        Ok(true)
                    }
                    _ => Ok(false),
                };
            }
            Err(_) => {}
        }

        // 2. Unknown key: ask the user.
        let Some(rx) = self.hostkey_rx.take() else {
            // No way to ask (e.g. rekey): reject rather than trust blindly.
            return Ok(false);
        };
        let _ = self.evt_tx.send(RemoteEvent::HostKeyQuery(HostKeyQuery {
            host: self.host.clone(),
            port: self.port,
            fingerprint,
            algo,
            changed: false,
        }));
        match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(true) => {
                let _ = russh::keys::known_hosts::learn_known_hosts(&self.host, self.port, &pubkey);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

type RusshHandle = russh::client::Handle<ClientHandler>;

struct SftpConn {
    rt: tokio::runtime::Runtime,
    // Held only to keep the SSH connection alive for the session lifetime.
    #[allow(dead_code)]
    handle: RusshHandle,
    sftp: Arc<russh_sftp::client::SftpSession>,
}

enum FtpConn {
    Plain(suppaftp::FtpStream),
    Tls(suppaftp::NativeTlsFtpStream),
}

enum Conn {
    Sftp(Box<SftpConn>),
    Ftp(FtpConn),
}

fn worker(cmd_rx: Receiver<RemoteCmd>, evt_tx: Sender<RemoteEvent>, hostkey_rx: Receiver<bool>) {
    let mut conn: Option<Conn> = None;
    let mut hostkey_rx = Some(hostkey_rx);
    // Kept for opening extra FTP control connections for transfers.
    let mut ftp_params: Option<ConnectParams> = None;

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            RemoteCmd::Connect(params) => {
                if conn.is_some() {
                    let _ = evt_tx.send(RemoteEvent::ConnectFailed(
                        "Already connected".into(),
                    ));
                    continue;
                }
                let is_ftp = matches!(params.protocol, Protocol::Ftp | Protocol::Ftps);
                ftp_params = if is_ftp { Some(clone_connect_params(&params)) } else { None };
                let _ = evt_tx.send(RemoteEvent::Log(format!(
                    "Connecting via {} to {}:{} ...",
                    params.protocol.label(),
                    params.host,
                    params.port
                )));
                match params.protocol {
                    Protocol::Sftp => {
                        let hk_rx = hostkey_rx.take().unwrap_or_else(|| channel().1);
                        match sftp_connect(&params, hk_rx, evt_tx.clone()) {
                            Ok(c) => {
                                conn = Some(Conn::Sftp(Box::new(c)));
                                let cwd = sftp_cwd(&conn);
                                let _ = evt_tx.send(RemoteEvent::Connected {
                                    cwd,
                                    proto: Protocol::Sftp.label(),
                                });
                            }
                            Err(e) => {
                                let _ = evt_tx.send(RemoteEvent::ConnectFailed(format!(
                                    "SFTP connect failed: {e}"
                                )));
                            }
                        }
                    }
                    Protocol::Ftp | Protocol::Ftps => {
                        match ftp_connect(&params) {
                            Ok(f) => {
                                let mut f = f;
                                let cwd = ftp_pwd(&mut f).unwrap_or_else(|_| "/".into());
                                conn = Some(Conn::Ftp(f));
                                let _ = evt_tx.send(RemoteEvent::Connected {
                                    cwd,
                                    proto: params.protocol.label(),
                                });
                            }
                            Err(e) => {
                                let _ = evt_tx.send(RemoteEvent::ConnectFailed(format!(
                                    "{} connect failed: {}",
                                    params.protocol.label(),
                                    e
                                )));
                            }
                        }
                    }
                }
            }
            RemoteCmd::ListDir(path) => {
                let Some(c) = conn.as_mut() else {
                    let _ = evt_tx.send(RemoteEvent::ListDir {
                        path,
                        result: Err("Not connected".into()),
                    });
                    continue;
                };
                let result = match c {
                    Conn::Sftp(s) => sftp_list(s, &path),
                    Conn::Ftp(f) => ftp_list(f, &path),
                };
                let _ = evt_tx.send(RemoteEvent::ListDir { path, result });
            }
            RemoteCmd::Mkdir(path) => {
                let result = with_conn(&mut conn, |c| remote_mkdir(c, &path));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("MKDIR {path}"),
                    result,
                });
            }
            RemoteCmd::Rename { from, to } => {
                let result = with_conn(&mut conn, |c| remote_rename(c, &from, &to));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("RENAME {from} -> {to}"),
                    result,
                });
            }
            RemoteCmd::Remove { path, is_dir } => {
                let result = with_conn(&mut conn, |c| remote_remove(c, &path, is_dir));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("DELETE {path}"),
                    result,
                });
            }
            RemoteCmd::Chmod { path, mode } => {
                let result = with_conn(&mut conn, |c| remote_chmod(c, &path, mode));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("CHMOD {mode:o} {path}"),
                    result,
                });
            }
            RemoteCmd::Download { remote, local } => {
                match &conn {
                    Some(Conn::Sftp(s)) => {
                        let sftp = Arc::clone(&s.sftp);
                        let evt = evt_tx.clone();
                        let name = PathBuf::from(&remote)
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| remote.clone());
                        s.rt.spawn(async move {
                            let r = sftp_download(&sftp, &remote, &local, &name, &evt).await;
                            let _ = evt.send(RemoteEvent::TransferDone {
                                name,
                                result: r,
                            });
                        });
                    }
                    Some(Conn::Ftp(_)) => {
                        if let Some(params) = &ftp_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            let name = PathBuf::from(&remote)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| remote.clone());
                            thread::spawn(move || {
                                let r = ftp_transfer_thread(&params, FtpTransfer::Download {
                                    remote,
                                    local,
                                    name: name.clone(),
                                }, evt.clone());
                                let _ = evt.send(RemoteEvent::TransferDone {
                                    name,
                                    result: r,
                                });
                            });
                        }
                    }
                    None => {
                        let _ = evt_tx.send(RemoteEvent::TransferDone {
                            name: remote.clone(),
                            result: Err("Not connected".into()),
                        });
                    }
                }
            }
            RemoteCmd::Upload { local, remote_dir } => {
                let name = local
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".into());
                let remote = join_remote(&remote_dir, &name);
                match &conn {
                    Some(Conn::Sftp(s)) => {
                        let sftp = Arc::clone(&s.sftp);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = sftp_upload(&sftp, &local, &remote, &name, &evt).await;
                            let _ = evt.send(RemoteEvent::TransferDone {
                                name,
                                result: r,
                            });
                        });
                    }
                    Some(Conn::Ftp(_)) => {
                        if let Some(params) = &ftp_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            thread::spawn(move || {
                                let r = ftp_transfer_thread(&params, FtpTransfer::Upload {
                                    local,
                                    remote,
                                    name: name.clone(),
                                }, evt.clone());
                                let _ = evt.send(RemoteEvent::TransferDone {
                                    name,
                                    result: r,
                                });
                            });
                        }
                    }
                    None => {
                        let _ = evt_tx.send(RemoteEvent::TransferDone {
                            name,
                            result: Err("Not connected".into()),
                        });
                    }
                }
            }
            RemoteCmd::Disconnect => {
                conn = None;
                ftp_params = None;
                let _ = evt_tx.send(RemoteEvent::Closed);
            }
        }
    }
}

fn with_conn<T>(
    conn: &mut Option<Conn>,
    f: impl FnOnce(&mut Conn) -> Result<T, String>,
) -> Result<T, String> {
    match conn.as_mut() {
        Some(c) => f(c),
        None => Err("Not connected".into()),
    }
}

fn join_remote(dir: &str, name: &str) -> String {
    let d = dir.trim_end_matches('/');
    if d.is_empty() {
        format!("/{name}")
    } else {
        format!("{d}/{name}")
    }
}

fn clone_connect_params(p: &ConnectParams) -> ConnectParams {
    ConnectParams {
        protocol: p.protocol,
        host: p.host.clone(),
        port: p.port,
        user: p.user.clone(),
        auth: p.auth.clone(),
    }
}

// ---------------- SFTP ----------------

fn sftp_connect(
    p: &ConnectParams,
    hostkey_rx: Receiver<bool>,
    evt_tx: Sender<RemoteEvent>,
) -> Result<SftpConn, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (handle, sftp) = rt.block_on(async {
        let config = std::sync::Arc::new(russh::client::Config::default());
        let addr = format!("{}:{}", p.host, p.port);
        let handler = ClientHandler {
            host: p.host.clone(),
            port: p.port,
            evt_tx: evt_tx.clone(),
            hostkey_rx: Some(hostkey_rx),
        };
        let mut session = russh::client::connect(config, addr, handler)
            .await
            .map_err(|e| format!("SSH connect: {e}"))?;

        // Authentication: password or private key.
        let authed = match &p.auth {
            AuthMethod::Password(password) => session
                .authenticate_password(&p.user, password)
                .await
                .map_err(|e| format!("auth: {e}"))?,
            AuthMethod::PrivateKey { path, passphrase } => {
                let key = russh::keys::load_secret_key(path, passphrase.as_deref())
                    .map_err(|e| format!("load key {path}: {e}"))?;
                let hash_alg = if key.algorithm().is_rsa() {
                    session
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .flatten()
                } else {
                    None
                };
                let key = russh::keys::PrivateKeyWithHashAlg::new(
                    Arc::new(key),
                    hash_alg,
                );
                session
                    .authenticate_publickey(&p.user, key)
                    .await
                    .map_err(|e| format!("pubkey auth: {e}"))?
            }
        };
        if !authed.success() {
            return Err("Authentication failed".to_string());
        }

        let channel = session
            .channel_open_session()
            .await
            .map_err(|e| format!("channel: {e}"))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| format!("sftp subsystem: {e}"))?;
        let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| format!("sftp init: {e}"))?;
        Ok::<_, String>((session, sftp))
    })?;
    Ok(SftpConn { rt, handle, sftp: Arc::new(sftp) })
}

fn sftp_cwd(conn: &Option<Conn>) -> String {
    if let Some(Conn::Sftp(s)) = conn {
        s.rt.block_on(async {
            s.sftp
                .canonicalize(".")
                .await
                .map(|p| p.to_string())
                .unwrap_or_else(|_| "/".into())
        })
    } else {
        "/".into()
    }
}

fn sftp_list(s: &SftpConn, path: &str) -> Result<Vec<RemoteEntry>, String> {
    s.rt.block_on(async {
        let dir = s
            .sftp
            .read_dir(path)
            .await
            .map_err(|e| format!("read_dir {path}: {e}"))?;
        let mut entries = Vec::new();
        for e in dir {
            let meta = e.metadata();
            entries.push(RemoteEntry {
                name: e.file_name().to_string(),
                is_dir: meta.is_dir(),
                size: meta.size.unwrap_or(0),
                modified: meta.mtime.map(u64::from),
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    })
}

async fn sftp_download(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    local: &std::path::Path,
    name: &str,
    evt: &Sender<RemoteEvent>,
) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    let total = sftp
        .metadata(remote)
        .await
        .ok()
        .and_then(|m| m.size)
        .unwrap_or(0);
    let mut reader = sftp
        .open(remote)
        .await
        .map_err(|e| format!("open {remote}: {e}"))?;
    let mut out = std::fs::File::create(local).map_err(|e| format!("create local: {e}"))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last_report = Instant::now();
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| format!("read {remote}: {e}"))?;
        if n == 0 {
            break;
        }
        std::io::Write::write_all(&mut out, &buf[..n])
            .map_err(|e| format!("write local: {e}"))?;
        done += n as u64;
        if last_report.elapsed() > Duration::from_millis(150) {
            last_report = Instant::now();
            let _ = evt.send(RemoteEvent::TransferProgress {
                name: name.to_string(),
                done,
                total,
            });
        }
    }
    let _ = evt.send(RemoteEvent::TransferProgress {
        name: name.to_string(),
        done,
        total,
    });
    Ok(())
}

async fn sftp_upload(
    sftp: &russh_sftp::client::SftpSession,
    local: &std::path::Path,
    remote: &str,
    name: &str,
    evt: &Sender<RemoteEvent>,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let total = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
    let mut reader = std::fs::File::open(local).map_err(|e| format!("open local: {e}"))?;
    let mut writer = sftp
        .create(remote)
        .await
        .map_err(|e| format!("create {remote}: {e}"))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last_report = Instant::now();
    loop {
        let n = std::io::Read::read(&mut reader, &mut buf)
            .map_err(|e| format!("read local: {e}"))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|e| format!("write {remote}: {e}"))?;
        done += n as u64;
        if last_report.elapsed() > Duration::from_millis(150) {
            last_report = Instant::now();
            let _ = evt.send(RemoteEvent::TransferProgress {
                name: name.to_string(),
                done,
                total,
            });
        }
    }
    writer
        .shutdown()
        .await
        .map_err(|e| format!("close {remote}: {e}"))?;
    let _ = evt.send(RemoteEvent::TransferProgress {
        name: name.to_string(),
        done,
        total,
    });
    Ok(())
}

// ---------------- FTP / FTPS ----------------

fn ftp_connect(p: &ConnectParams) -> Result<FtpConn, suppaftp::FtpError> {
    let addr = format!("{}:{}", p.host, p.port);
    let password = match &p.auth {
        AuthMethod::Password(pw) => pw.clone(),
        AuthMethod::PrivateKey { .. } => String::new(),
    };
    match p.protocol {
        Protocol::Ftps => {
            let ftp = suppaftp::NativeTlsFtpStream::connect(addr)?;
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| suppaftp::FtpError::SecureError(e.to_string()))?;
            let mut ftp = ftp.into_secure(
                suppaftp::NativeTlsConnector::from(connector),
                &p.host,
            )?;
            ftp.login(&p.user, &password)?;
            ftp.transfer_type(suppaftp::types::FileType::Binary)?;
            Ok(FtpConn::Tls(ftp))
        }
        _ => {
            let mut ftp = suppaftp::FtpStream::connect(addr)?;
            ftp.login(&p.user, &password)?;
            ftp.transfer_type(suppaftp::types::FileType::Binary)?;
            Ok(FtpConn::Plain(ftp))
        }
    }
}

fn ftp_pwd(f: &mut FtpConn) -> Result<String, suppaftp::FtpError> {
    match f {
        FtpConn::Plain(f) => f.pwd(),
        FtpConn::Tls(f) => f.pwd(),
    }
}

fn ftp_list(f: &mut FtpConn, path: &str) -> Result<Vec<RemoteEntry>, String> {
    use suppaftp::list::ListParser;
    let lines = match f {
        FtpConn::Plain(f) => f
            .list(Some(path))
            .map_err(|e| format!("LIST {path}: {e}"))?,
        FtpConn::Tls(f) => f
            .list(Some(path))
            .map_err(|e| format!("LIST {path}: {e}"))?,
    };
    let mut entries = Vec::new();
    for line in &lines {
        match ListParser::parse_posix(line) {
            Ok(f) => entries.push(RemoteEntry {
                name: f.name().to_string(),
                is_dir: f.is_directory(),
                size: f.size() as u64,
                modified: f
                    .modified()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs()),
            }),
            Err(_) => {
                // Some servers return bare names — keep them as files.
                let name = line.trim().to_string();
                if !name.is_empty() && name != "." && name != ".." {
                    entries.push(RemoteEntry {
                        name,
                        is_dir: false,
                        size: 0,
                        modified: None,
                    });
                }
            }
        }
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}

enum FtpTransfer {
    Download { remote: String, local: PathBuf, name: String },
    Upload { local: PathBuf, remote: String, name: String },
}

/// FTP transfers open their own control connection so the session
/// connection stays usable and several transfers can run at once.
fn ftp_transfer_thread(
    params: &ConnectParams,
    transfer: FtpTransfer,
    evt: Sender<RemoteEvent>,
) -> Result<(), String> {
    let ftp = ftp_connect(params).map_err(|e| e.to_string())?;
    match ftp {
        FtpConn::Plain(mut f) => ftp_transfer_on(&mut f, &transfer, &evt),
        FtpConn::Tls(mut f) => ftp_transfer_on(&mut f, &transfer, &evt),
    }
}

fn ftp_transfer_on<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    transfer: &FtpTransfer,
    evt: &Sender<RemoteEvent>,
) -> Result<(), String> {
    let (name, total) = match transfer {
        FtpTransfer::Download { remote, name, .. } => {
            let t = ftp.size(remote).map(|s| s as u64).unwrap_or(0);
            (name.clone(), t)
        }
        FtpTransfer::Upload { local, name, .. } => {
            let t = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
            (name.clone(), t)
        }
    };
    match transfer {
        FtpTransfer::Download { remote, local, .. } => {
            let mut reader = ftp
                .retr_as_stream(remote)
                .map_err(|e| format!("RETR {remote}: {e}"))?;
            let mut out = std::fs::File::create(local)
                .map_err(|e| format!("create local: {e}"))?;
            ftp_copy(&mut reader, &mut out, &name, total, evt)
        }
        FtpTransfer::Upload { local, remote, .. } => {
            let mut input = std::fs::File::open(local)
                .map_err(|e| format!("open local: {e}"))?;
            let mut writer = ftp
                .put_with_stream(remote)
                .map_err(|e| format!("STOR {remote}: {e}"))?;
            ftp_copy(&mut input, &mut writer, &name, total, evt)
        }
    }
}

fn ftp_copy<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    name: &str,
    total: u64,
    evt: &Sender<RemoteEvent>,
) -> Result<(), String> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last_report = Instant::now();
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        done += n as u64;
        if last_report.elapsed() > Duration::from_millis(150) {
            last_report = Instant::now();
            let _ = evt.send(RemoteEvent::TransferProgress {
                name: name.to_string(),
                done,
                total,
            });
        }
    }
    writer.flush().map_err(|e| e.to_string())?;
    let _ = evt.send(RemoteEvent::TransferProgress {
        name: name.to_string(),
        done,
        total,
    });
    Ok(())
}

// ---------------- Remote operations ----------------

fn remote_mkdir(c: &mut Conn, path: &str) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            s.sftp
                .create_dir(path)
                .await
                .map_err(|e| format!("MKDIR {path}: {e}"))
        }),
        Conn::Ftp(f) => match f {
            FtpConn::Plain(f) => f.mkdir(path).map(|_| ()).map_err(|e| e.to_string()),
            FtpConn::Tls(f) => f.mkdir(path).map(|_| ()).map_err(|e| e.to_string()),
        },
    }
}

fn remote_rename(c: &mut Conn, from: &str, to: &str) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            s.sftp
                .rename(from, to)
                .await
                .map_err(|e| format!("RENAME: {e}"))
        }),
        Conn::Ftp(f) => match f {
            FtpConn::Plain(f) => f.rename(from, to).map(|_| ()).map_err(|e| e.to_string()),
            FtpConn::Tls(f) => f.rename(from, to).map(|_| ()).map_err(|e| e.to_string()),
        },
    }
}

fn remote_remove(c: &mut Conn, path: &str, is_dir: bool) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            let r = if is_dir {
                s.sftp.remove_dir(path).await
            } else {
                s.sftp.remove_file(path).await
            };
            r.map_err(|e| format!("DELETE {path}: {e}"))
        }),
        Conn::Ftp(f) => match f {
            FtpConn::Plain(f) => {
                if is_dir {
                    f.rmdir(path).map(|_| ()).map_err(|e| e.to_string())
                } else {
                    f.rm(path).map(|_| ()).map_err(|e| e.to_string())
                }
            }
            FtpConn::Tls(f) => {
                if is_dir {
                    f.rmdir(path).map(|_| ()).map_err(|e| e.to_string())
                } else {
                    f.rm(path).map(|_| ()).map_err(|e| e.to_string())
                }
            }
        },
    }
}

fn remote_chmod(c: &mut Conn, path: &str, mode: u32) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            let mut md = s
                .sftp
                .metadata(path)
                .await
                .map_err(|e| format!("stat {path}: {e}"))?;
            // Keep the file-type bits, replace only the permission bits.
            let keep = md.permissions.unwrap_or(0) & !0o7777;
            md.permissions = Some(keep | (mode & 0o7777));
            s.sftp
                .set_metadata(path, md)
                .await
                .map_err(|e| format!("chmod {path}: {e}"))
        }),
        Conn::Ftp(f) => match f {
            FtpConn::Plain(f) => f
                .site(format!("CHMOD {mode:o} {path}"))
                .map(|_| ())
                .map_err(|e| e.to_string()),
            FtpConn::Tls(f) => f
                .site(format!("CHMOD {mode:o} {path}"))
                .map(|_| ())
                .map_err(|e| e.to_string()),
        },
    }
}
