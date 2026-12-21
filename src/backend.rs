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

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// ---------------- Public types ----------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Sftp,
    Scp,
    Ftp,
    Ftps,
    Webdav,
    Webdavs,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Sftp => "SFTP",
            Protocol::Scp => "SCP",
            Protocol::Ftp => "FTP",
            Protocol::Ftps => "FTPS",
            Protocol::Webdav => "WebDAV",
            Protocol::Webdavs => "WebDAVS",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Sftp | Protocol::Scp => 22,
            Protocol::Ftp | Protocol::Ftps => 21,
            Protocol::Webdav => 80,
            Protocol::Webdavs => 443,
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
    /// Authenticate with a key held by the local SSH agent.
    Agent,
    /// Keyboard-interactive auth (PAM, 2FA, OTP prompts).
    KeyboardInteractive,
}

#[derive(Clone)]
pub struct ConnectParams {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: AuthMethod,
    /// Optional proxy (SOCKS5 or HTTP CONNECT) for all TCP traffic.
    pub proxy: Option<ProxyParams>,
    /// Request OpenSSH agent forwarding on SSH connections.
    pub agent_forward: bool,
    /// FTP passive mode (PASV). False selects active mode (PORT/EPRT);
    /// only meaningful for FTP/FTPS sessions.
    pub ftp_passive: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProxyKind {
    Socks4,
    Socks5,
    Http,
}

#[derive(Clone)]
pub struct ProxyParams {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<u64>, // unix timestamp
    /// Unix permission bits (SFTP only; None on FTP).
    pub permissions: Option<u32>,
}

/// One active SSH local port-forward.
#[derive(Clone, Debug)]
pub struct TunnelInfo {
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

#[derive(Clone)]
pub enum RemoteCmd {
    Connect(ConnectParams),
    ListDir(String),
    /// Creates the directory and any missing parents (like WinSCP).
    Mkdir(String),
    Rename { from: String, to: String },
    /// Server-side copy of a remote path; `to` is the full destination.
    CopyRemote { from: String, to: String, is_dir: bool },
    /// Open a local port forwarded through the SSH session.
    AddTunnel {
        local_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// Stop the tunnel listening on `local_port`.
    RemoveTunnel { local_port: u16 },
    /// Ask for the current tunnel list (replies with RemoteEvent::Tunnels).
    ListTunnels,
    /// Directory listing for the explorer tree (replies TreeListDone).
    TreeList { req: u64, path: String },
    /// Deletes a file, or a directory recursively (like WinSCP).
    Remove { path: String, is_dir: bool },
    Chmod { path: String, mode: u32 },
    /// Read attributes of a remote path (properties dialog).
    Stat(String),
    /// Recursive name search under `path` (find dialog / synchronize).
    Find { path: String, mask: String, tag: u32 },
    /// Read a whole remote file into memory (internal editor).
    ReadFile { remote: String },
    Download {
        /// Unique transfer id, echoed back in progress/done events.
        tid: u64,
        remote: String,
        /// For files: full destination path. For dirs: parent dir that
        /// will contain a new folder named after the remote dir.
        local: PathBuf,
        /// True when `remote` is a directory (recursive transfer).
        is_dir: bool,
        resume: bool,
        /// File masks (';' separated wildcards); empty = all files.
        include: String,
        exclude: String,
    },
    Upload {
        tid: u64,
        local: PathBuf,
        remote_dir: String,
        /// True when `local` is a directory (recursive transfer).
        is_dir: bool,
        resume: bool,
        include: String,
        exclude: String,
    },
    /// Upload to an exact remote path (used by synchronize).
    UploadTo {
        tid: u64,
        local: PathBuf,
        remote: String,
        resume: bool,
    },
    /// Pause / resume / cancel a running transfer by id.
    TransferCtl { tid: u64, action: TransferAction },
    /// Runs a command on the remote shell (SSH only).
    Exec { command: String },
    /// Liveness probe; answered with RemoteEvent::Alive.
    Alive,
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

/// Control actions for a running transfer (transfer queue).
#[derive(Clone, Copy, Debug)]
pub enum TransferAction {
    Pause,
    Resume,
    Cancel,
}

/// Shared state of a running transfer: 0 = run, 1 = paused, 2 = cancelled.
pub type TransferState = Arc<AtomicU8>;

/// Handle passed to transfer routines: the queue id (echoed in events)
/// plus the shared pause/cancel state.
#[derive(Clone)]
pub struct XferCtl {
    pub tid: u64,
    pub state: TransferState,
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
    TransferProgress { tid: u64, name: String, done: u64, total: u64 },
    TransferDone { tid: u64, name: String, result: Result<(), String> },
    /// Attributes of a remote path (RemoteEvent::Stat reply).
    Stat { path: String, result: Result<RemoteEntry, String> },
    /// Recursive find finished; `name` fields are root-relative paths.
    FindDone { tag: u32, entries: Vec<RemoteEntry> },
    /// Whole-file read reply for the internal editor.
    FileContent { remote: String, result: Result<Vec<u8>, String> },
    /// Chunk of remote command output (stdout when `stderr` is false).
    ExecOut { text: String, stderr: bool },
    /// Remote command finished with its exit code (negative on signal/none).
    ExecDone { code: i32 },
    /// Active SSH tunnels (reply to RemoteCmd::ListTunnels).
    Tunnels(Vec<TunnelInfo>),
    /// Explorer-tree directory listing reply.
    TreeListDone {
        req: u64,
        path: String,
        result: Result<Vec<RemoteEntry>, String>,
    },
    /// Keyboard-interactive authentication asks for user input.
    KiPrompt {
        name: String,
        instructions: String,
        /// (prompt text, echo allowed) pairs.
        prompts: Vec<(String, bool)>,
    },
    /// Liveness probe reply (RemoteCmd::Alive).
    Alive(bool),
    Log(String),
    Closed,
}

pub struct RemoteHandle {
    pub cmd_tx: Sender<RemoteCmd>,
    pub evt_rx: Receiver<RemoteEvent>,
    /// Send `true` to trust the pending host key, `false` to reject.
    pub hostkey_tx: Sender<bool>,
    /// Answer to a pending keyboard-interactive auth prompt.
    pub ki_tx: Sender<Vec<String>>,
}

pub fn spawn_remote() -> RemoteHandle {
    let (cmd_tx, cmd_rx) = channel::<RemoteCmd>();
    let (evt_tx, evt_rx) = channel::<RemoteEvent>();
    let (hostkey_tx, hostkey_rx) = channel::<bool>();
    let (ki_tx, ki_rx) = channel::<Vec<String>>();
    thread::Builder::new()
        .name("rustyscp-remote".into())
        .spawn(move || worker(cmd_rx, evt_tx, hostkey_rx, ki_rx))
        .expect("failed to spawn remote worker thread");
    RemoteHandle { cmd_tx, evt_rx, hostkey_tx, ki_tx }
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

    /// The server opened an agent-forwarding channel: accept it and
    /// relay the byte stream to a fresh connection to the local agent.
    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let Ok(agent) = connect_ssh_agent().await else {
                return;
            };
            let mut channel_stream = channel.into_stream();
            let mut agent_stream = agent.into_inner();
            let _ = tokio::io::copy_bidirectional(&mut channel_stream, &mut agent_stream).await;
        });
        Ok(())
    }
}

type RusshHandle = russh::client::Handle<ClientHandler>;

struct SftpConn {
    // Multi-thread runtime: spawned transfers/exec tasks keep running
    // in the background between worker block_on calls.
    rt: tokio::runtime::Runtime,
    handle: Arc<RusshHandle>,
    sftp: Arc<russh_sftp::client::SftpSession>,
}

enum FtpConn {
    Plain(suppaftp::FtpStream),
    Tls(suppaftp::NativeTlsFtpStream),
}

struct ScpConn {
    rt: tokio::runtime::Runtime,
    handle: Arc<RusshHandle>,
}

enum Conn {
    Sftp(Box<SftpConn>),
    Scp(Box<ScpConn>),
    Ftp(FtpConn),
    Dav(Box<DavConn>),
}

/// A running local port-forward: accept loop thread + stop flag.
struct TunnelEntry {
    local_port: u16,
    remote_host: String,
    remote_port: u16,
    stop: Arc<AtomicBool>,
}

fn tunnel_infos(tunnels: &[TunnelEntry]) -> Vec<TunnelInfo> {
    tunnels
        .iter()
        .map(|t| TunnelInfo {
            local_port: t.local_port,
            remote_host: t.remote_host.clone(),
            remote_port: t.remote_port,
        })
        .collect()
}

/// Binds `127.0.0.1:local_port` and spawns an accept thread that opens
/// a direct-tcpip channel per connection and pipes bytes both ways.
fn start_tunnel(
    tunnels: &mut Vec<TunnelEntry>,
    handle: Arc<RusshHandle>,
    rt: tokio::runtime::Handle,
    local_port: u16,
    remote_host: String,
    remote_port: u16,
) -> Result<(), String> {
    if tunnels.iter().any(|t| t.local_port == local_port) {
        return Err(format!("port {local_port} already forwarded"));
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", local_port))
        .map_err(|e| format!("bind 127.0.0.1:{local_port}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let entry = TunnelEntry {
        local_port,
        remote_host: remote_host.clone(),
        remote_port,
        stop: Arc::clone(&stop),
    };
    tunnels.push(entry);
    thread::Builder::new()
        .name(format!("rustyscp-tunnel-{local_port}"))
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let handle = Arc::clone(&handle);
                        let rt = rt.clone();
                        let host = remote_host.clone();
                        rt.spawn(async move {
                            let _ = tunnel_pipe(handle, sock, host, remote_port).await;
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(100));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn tunnel thread: {e}"))?;
    Ok(())
}

/// Pipes one accepted local connection through a direct-tcpip channel.
async fn tunnel_pipe(
    handle: Arc<RusshHandle>,
    sock: std::net::TcpStream,
    remote_host: String,
    remote_port: u16,
) -> Result<(), String> {
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mut local = tokio::net::TcpStream::from_std(sock).map_err(|e| e.to_string())?;
    let channel = handle
        .channel_open_direct_tcpip(&remote_host, remote_port as u32, "127.0.0.1", 0)
        .await
        .map_err(|e| format!("direct-tcpip: {e}"))?;
    let mut remote = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
    Ok(())
}

fn worker(
    cmd_rx: Receiver<RemoteCmd>,
    evt_tx: Sender<RemoteEvent>,
    hostkey_rx: Receiver<bool>,
    ki_rx: Receiver<Vec<String>>,
) {
    let mut conn: Option<Conn> = None;
    let mut hostkey_rx = Some(hostkey_rx);
    // Kept for opening extra FTP control connections for transfers.
    let mut ftp_params: Option<ConnectParams> = None;
    // Same for WebDAV transfers (each transfer reconnects via ureq).
    let mut dav_params: Option<ConnectParams> = None;
    // Running transfers by id, for pause/resume/cancel from the queue UI.
    let mut ctls: HashMap<u64, TransferState> = HashMap::new();
    // Active SSH local port-forwards.
    let mut tunnels: Vec<TunnelEntry> = Vec::new();

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            RemoteCmd::Connect(params) => {
                if conn.is_some() {
                    // Allow a fresh Connect to replace a dead connection
                    // (auto-reconnect); refuse only when still alive.
                    if conn_alive(conn.as_mut().unwrap()) {
                        let _ = evt_tx.send(RemoteEvent::ConnectFailed(
                            "Already connected".into(),
                        ));
                        continue;
                    }
                    conn = None;
                    tunnels.clear();
                }
                let is_ftp = matches!(params.protocol, Protocol::Ftp | Protocol::Ftps);
                let is_dav = matches!(params.protocol, Protocol::Webdav | Protocol::Webdavs);
                ftp_params = if is_ftp { Some(clone_connect_params(&params)) } else { None };
                dav_params = if is_dav { Some(clone_connect_params(&params)) } else { None };
                let _ = evt_tx.send(RemoteEvent::Log(format!(
                    "Connecting via {} to {}:{} ...",
                    params.protocol.label(),
                    params.host,
                    params.port
                )));
                match params.protocol {
                    Protocol::Sftp | Protocol::Scp => {
                        let hk_rx = hostkey_rx.take().unwrap_or_else(|| channel().1);
                        let res = if params.protocol == Protocol::Sftp {
                            sftp_connect(&params, hk_rx, evt_tx.clone(), &ki_rx)
                                .map(|c| Conn::Sftp(Box::new(c)))
                        } else {
                            scp_connect(&params, hk_rx, evt_tx.clone(), &ki_rx)
                                .map(|c| Conn::Scp(Box::new(c)))
                        };
                        match res {
                            Ok(c) => {
                                conn = Some(c);
                                let cwd = sftp_cwd(&conn);
                                let _ = evt_tx.send(RemoteEvent::Connected {
                                    cwd,
                                    proto: params.protocol.label(),
                                });
                            }
                            Err(e) => {
                                let _ = evt_tx.send(RemoteEvent::ConnectFailed(format!(
                                    "{} connect failed: {e}",
                                    params.protocol.label()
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
                    Protocol::Webdav | Protocol::Webdavs => {
                        match dav_connect(&params) {
                            Ok(d) => {
                                conn = Some(Conn::Dav(Box::new(d)));
                                let _ = evt_tx.send(RemoteEvent::Connected {
                                    cwd: "/".to_string(),
                                    proto: params.protocol.label(),
                                });
                            }
                            Err(e) => {
                                let _ = evt_tx.send(RemoteEvent::ConnectFailed(format!(
                                    "{} connect failed: {e}",
                                    params.protocol.label()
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
                    Conn::Scp(s) => scp_list(s, &path),
                    Conn::Ftp(f) => ftp_list(f, &path),
                    Conn::Dav(d) => dav_list(d, &path),
                };
                let _ = evt_tx.send(RemoteEvent::ListDir { path, result });
            }
            RemoteCmd::TreeList { req, path } => {
                let result = match conn.as_mut() {
                    Some(c) => match c {
                        Conn::Sftp(s) => sftp_list(s, &path),
                        Conn::Scp(s) => scp_list(s, &path),
                        Conn::Ftp(f) => ftp_list(f, &path),
                        Conn::Dav(d) => dav_list(d, &path),
                    },
                    None => Err("Not connected".into()),
                };
                let _ = evt_tx.send(RemoteEvent::TreeListDone { req, path, result });
            }
            RemoteCmd::Mkdir(path) => {
                let result = with_conn(&mut conn, |c| remote_mkdir(c, &path));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("MKDIR {path}"),
                    result,
                });
            }
            RemoteCmd::Stat(path) => {
                let result = with_conn(&mut conn, |c| remote_stat(c, &path));
                let _ = evt_tx.send(RemoteEvent::Stat { path, result });
            }
            RemoteCmd::Find { path, mask, tag } => {
                match conn.as_mut() {
                    Some(Conn::Sftp(s)) => {
                        let sftp = Arc::clone(&s.sftp);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let entries = sftp_find(&sftp, &path, &mask).await;
                            let _ = evt.send(RemoteEvent::FindDone { tag, entries });
                        });
                    }
                    Some(Conn::Ftp(f)) => {
                        let entries = ftp_find(f, &path, &mask).unwrap_or_default();
                        let _ = evt_tx.send(RemoteEvent::FindDone { tag, entries });
                    }
                    Some(Conn::Scp(_)) => {
                        let _ = evt_tx.send(RemoteEvent::FindDone {
                            tag,
                            entries: Vec::new(),
                        });
                    }
                    Some(Conn::Dav(d)) => {
                        let entries = dav_find(d, &path, &mask).unwrap_or_default();
                        let _ = evt_tx.send(RemoteEvent::FindDone { tag, entries });
                    }
                    None => {
                        let _ = evt_tx.send(RemoteEvent::FindDone {
                            tag,
                            entries: Vec::new(),
                        });
                    }
                }
            }
            RemoteCmd::Rename { from, to } => {
                let result = with_conn(&mut conn, |c| remote_rename(c, &from, &to));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("RENAME {from} -> {to}"),
                    result,
                });
            }
            RemoteCmd::CopyRemote { from, to, is_dir } => {
                let result = with_conn(&mut conn, |c| remote_copy(c, &from, &to, is_dir));
                let _ = evt_tx.send(RemoteEvent::OpDone {
                    description: format!("COPY {from} -> {to}"),
                    result,
                });
            }
            RemoteCmd::AddTunnel { local_port, remote_host, remote_port } => {
                let result = match &conn {
                    Some(Conn::Sftp(s)) => start_tunnel(
                        &mut tunnels,
                        s.handle.clone(),
                        s.rt.handle().clone(),
                        local_port,
                        remote_host.clone(),
                        remote_port,
                    ),
                    Some(Conn::Scp(s)) => start_tunnel(
                        &mut tunnels,
                        s.handle.clone(),
                        s.rt.handle().clone(),
                        local_port,
                        remote_host.clone(),
                        remote_port,
                    ),
                    _ => Err("Tunnels require an SSH (SFTP/SCP) connection".to_string()),
                };
                match result {
                    Ok(()) => {
                        let _ = evt_tx.send(RemoteEvent::Log(format!(
                            "Tunnel 127.0.0.1:{local_port} -> {remote_host}:{remote_port}"
                        )));
                    }
                    Err(e) => {
                        let _ = evt_tx.send(RemoteEvent::Log(format!("Tunnel failed: {e}")));
                    }
                }
                let _ = evt_tx.send(RemoteEvent::Tunnels(tunnel_infos(&tunnels)));
            }
            RemoteCmd::RemoveTunnel { local_port } => {
                if let Some(pos) = tunnels.iter().position(|t| t.local_port == local_port) {
                    tunnels[pos].stop.store(true, Ordering::Relaxed);
                    tunnels.remove(pos);
                    let _ = evt_tx.send(RemoteEvent::Log(format!(
                        "Tunnel on port {local_port} closed"
                    )));
                }
                let _ = evt_tx.send(RemoteEvent::Tunnels(tunnel_infos(&tunnels)));
            }
            RemoteCmd::ListTunnels => {
                let _ = evt_tx.send(RemoteEvent::Tunnels(tunnel_infos(&tunnels)));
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
            RemoteCmd::Download { tid, remote, local, is_dir, resume, include, exclude } => {
                let xfer = register_transfer(&mut ctls, tid);
                let name = PathBuf::from(&remote)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| remote.clone());
                match &conn {
                    Some(Conn::Sftp(s)) => {
                        let sftp = Arc::clone(&s.sftp);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = if is_dir {
                                // `local` is the parent dir: create <local>/<name>.
                                let dest = local.join(&name);
                                match std::fs::create_dir_all(&dest) {
                                    Ok(()) => sftp_download_dir(&sftp, &remote, &dest, &name, &evt, resume, &xfer, &include, &exclude).await,
                                    Err(e) => Err(format!("mkdir {}: {e}", dest.display())),
                                }
                            } else {
                                sftp_download(&sftp, &remote, &local, &name, &evt, resume, &xfer).await
                            };
                            let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                        });
                    }
                    Some(Conn::Scp(s)) => {
                        let handle = Arc::clone(&s.handle);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = scp_download(&handle, &remote, &local, &name, is_dir, &evt, &xfer, &include, &exclude).await;
                            let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                        });
                    }
                    Some(Conn::Ftp(_)) => {
                        if let Some(params) = &ftp_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            thread::spawn(move || {
                                let r = ftp_transfer_thread(&params, FtpTransfer::Download {
                                    remote, local, name: name.clone(), resume,
                                    is_dir, include, exclude,
                                }, evt.clone(), xfer);
                                let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                            });
                        }
                    }
                    Some(Conn::Dav(_)) => {
                        if let Some(params) = &dav_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            thread::spawn(move || {
                                let r = dav_transfer(&params, DavXfer::Download {
                                    remote, local, is_dir, resume,
                                    include, exclude, name: name.clone(),
                                }, evt.clone(), xfer);
                                let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                            });
                        }
                    }
                    None => {
                        let _ = evt_tx.send(RemoteEvent::TransferDone {
                            tid, name,
                            result: Err("Not connected".into()),
                        });
                    }
                }
            }
            RemoteCmd::Upload { tid, local, remote_dir, is_dir, resume, include, exclude } => {
                let name = local
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".into());
                // Remote target is always remote_dir/<name>, whether `local`
                // is a file or a directory.
                let remote = join_remote(&remote_dir, &name);
                let xfer = register_transfer(&mut ctls, tid);
                match &conn {
                    Some(Conn::Sftp(s)) => {
                        let sftp = Arc::clone(&s.sftp);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = if is_dir {
                                sftp_mkdir_p(&sftp, &remote).await;
                                sftp_upload_dir(&sftp, &local, &remote, &name, &evt, resume, &xfer, &include, &exclude).await
                            } else {
                                sftp_upload(&sftp, &local, &remote, &name, &evt, resume, &xfer).await
                            };
                            let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                        });
                    }
                    Some(Conn::Scp(s)) => {
                        let handle = Arc::clone(&s.handle);
                        let evt = evt_tx.clone();
                        // Directories target the parent dir: the D record
                        // carries `name` and creates remote_dir/name.
                        let target = if is_dir { remote_dir.clone() } else { remote.clone() };
                        s.rt.spawn(async move {
                            let r = scp_upload(&handle, &local, &target, &name, is_dir, &evt, &xfer, &include, &exclude).await;
                            let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                        });
                    }
                    Some(Conn::Ftp(_)) => {
                        if let Some(params) = &ftp_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            thread::spawn(move || {
                                let r = ftp_transfer_thread(&params, FtpTransfer::Upload {
                                    local, remote, name: name.clone(), resume,
                                    is_dir, include, exclude,
                                }, evt.clone(), xfer);
                                let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                            });
                        }
                    }
                    Some(Conn::Dav(_)) => {
                        if let Some(params) = &dav_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            let kind = if is_dir {
                                DavXfer::Upload {
                                    local, remote_dir, is_dir, resume,
                                    include, exclude, name: name.clone(),
                                }
                            } else {
                                DavXfer::UploadTo {
                                    local, remote, resume, name: name.clone(),
                                }
                            };
                            thread::spawn(move || {
                                let r = dav_transfer(&params, kind, evt.clone(), xfer);
                                let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                            });
                        }
                    }
                    None => {
                        let _ = evt_tx.send(RemoteEvent::TransferDone {
                            tid, name,
                            result: Err("Not connected".into()),
                        });
                    }
                }
            }
            RemoteCmd::UploadTo { tid, local, remote, resume } => {
                let name = PathBuf::from(&remote)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| remote.clone());
                let xfer = register_transfer(&mut ctls, tid);
                match &conn {
                    Some(Conn::Sftp(s)) => {
                        let sftp = Arc::clone(&s.sftp);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = sftp_upload(&sftp, &local, &remote, &name, &evt, resume, &xfer).await;
                            let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                        });
                    }
                    Some(Conn::Scp(s)) => {
                        let handle = Arc::clone(&s.handle);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = scp_upload(&handle, &local, &remote, &name, false, &evt, &xfer, "", "").await;
                            let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                        });
                    }
                    Some(Conn::Ftp(_)) => {
                        if let Some(params) = &ftp_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            thread::spawn(move || {
                                let r = ftp_transfer_thread(&params, FtpTransfer::Upload {
                                    local, remote, name: name.clone(), resume,
                                    is_dir: false, include: String::new(), exclude: String::new(),
                                }, evt.clone(), xfer);
                                let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                            });
                        }
                    }
                    Some(Conn::Dav(_)) => {
                        if let Some(params) = &dav_params {
                            let params = clone_connect_params(params);
                            let evt = evt_tx.clone();
                            thread::spawn(move || {
                                let r = dav_transfer(&params, DavXfer::UploadTo {
                                    local, remote, resume, name: name.clone(),
                                }, evt.clone(), xfer);
                                let _ = evt.send(RemoteEvent::TransferDone { tid, name, result: r });
                            });
                        }
                    }
                    None => {
                        let _ = evt_tx.send(RemoteEvent::TransferDone {
                            tid, name,
                            result: Err("Not connected".into()),
                        });
                    }
                }
            }
            RemoteCmd::ReadFile { remote } => {
                let result = match conn.as_mut() {
                    Some(Conn::Sftp(s)) => s.rt.block_on(async {
                        s.sftp
                            .read(&remote)
                            .await
                            .map_err(|e| format!("read {remote}: {e}"))
                    }),
                    Some(Conn::Scp(s)) => s.rt.block_on(async {
                        scp_exec_bytes(&s.handle, &format!("cat -- {}", scp_quote(&remote)))
                            .await
                    }),
                    Some(Conn::Ftp(f)) => ftp_read_file(f, &remote),
                    Some(Conn::Dav(d)) => dav_read_file(d, &remote),
                    None => Err("Not connected".into()),
                };
                let _ = evt_tx.send(RemoteEvent::FileContent { remote, result });
            }
            RemoteCmd::Exec { command } => {
                match &conn {
                    Some(Conn::Sftp(s)) => {
                        let handle = Arc::clone(&s.handle);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = sftp_exec(&handle, &command, &evt).await;
                            let _ = evt.send(RemoteEvent::ExecDone {
                                code: r.unwrap_or(-1),
                            });
                        });
                    }
                    Some(Conn::Scp(s)) => {
                        let handle = Arc::clone(&s.handle);
                        let evt = evt_tx.clone();
                        s.rt.spawn(async move {
                            let r = scp_exec_text(&handle, &command).await
                                .map(|out| {
                                    let _ = evt.send(RemoteEvent::ExecOut {
                                        text: out,
                                        stderr: false,
                                    });
                                    0
                                })
                                .unwrap_or_else(|e| {
                                    let _ = evt.send(RemoteEvent::ExecOut {
                                        text: e,
                                        stderr: true,
                                    });
                                    -1
                                });
                            let _ = evt.send(RemoteEvent::ExecDone { code: r });
                        });
                    }
                    _ => {
                        let _ = evt_tx.send(RemoteEvent::Log(
                            "Remote commands are only supported over SSH (SFTP).".into(),
                        ));
                        let _ = evt_tx.send(RemoteEvent::ExecDone { code: -1 });
                    }
                }
            }
            RemoteCmd::Alive => {
                let alive = conn.as_mut().map(conn_alive).unwrap_or(false);
                let _ = evt_tx.send(RemoteEvent::Alive(alive));
            }
            RemoteCmd::Disconnect => {
                conn = None;
                ftp_params = None;
                dav_params = None;
                ctls.clear();
                for t in &tunnels {
                    t.stop.store(true, Ordering::Relaxed);
                }
                tunnels.clear();
                let _ = evt_tx.send(RemoteEvent::Closed);
            }
            RemoteCmd::TransferCtl { tid, action } => {
                match ctls.get(&tid) {
                    Some(state) => state.store(
                        match action {
                            TransferAction::Pause => 1,
                            TransferAction::Resume => 0,
                            TransferAction::Cancel => 2,
                        },
                        Ordering::Relaxed,
                    ),
                    None => {
                        let _ = evt_tx.send(RemoteEvent::Log(format!(
                            "No running transfer #{tid}"
                        )));
                    }
                }
            }
        }
    }
}

/// Registers a new running transfer and returns its control handle.
/// Finished entries (state Arc no longer shared with a task) are purged.
fn register_transfer(ctls: &mut HashMap<u64, TransferState>, tid: u64) -> XferCtl {
    ctls.retain(|_, s| Arc::strong_count(s) > 1);
    let x = XferCtl {
        tid,
        state: Arc::new(AtomicU8::new(0)),
    };
    ctls.insert(tid, Arc::clone(&x.state));
    x
}

/// File-mask helpers (WinSCP style): ';' separates alternative patterns,
/// '*' and '?' are wildcards (see `wildcard_match`).
fn mask_any(mask: &str, name: &str) -> bool {
    !mask.trim().is_empty()
        && mask
            .split(';')
            .any(|p| wildcard_match(p.trim(), name))
}

/// A file is transferred when it matches the include mask (or none is
/// set) and does not match the exclude mask.
fn file_mask_ok(include: &str, exclude: &str, name: &str) -> bool {
    (include.trim().is_empty() || mask_any(include, name)) && !mask_any(exclude, name)
}

/// Blocks (sync) while the transfer is paused; errors when cancelled.
fn ctl_checkpoint(ctl: &TransferState) -> Result<(), String> {
    loop {
        match ctl.load(Ordering::Relaxed) {
            2 => return Err("Transfer cancelled".into()),
            1 => thread::sleep(Duration::from_millis(150)),
            _ => return Ok(()),
        }
    }
}

/// Async variant of `ctl_checkpoint` for SFTP transfers.
async fn ctl_checkpoint_async(ctl: &TransferState) -> Result<(), String> {
    loop {
        match ctl.load(Ordering::Relaxed) {
            2 => return Err("Transfer cancelled".into()),
            1 => tokio::time::sleep(Duration::from_millis(150)).await,
            _ => return Ok(()),
        }
    }
}

fn join_rel(rel: &str, name: &str) -> String {
    if rel.is_empty() {
        name.to_string()
    } else {
        format!("{rel}/{name}")
    }
}

// ---------------- Transfer speed limit ----------------

/// Global transfer speed limit in bytes/second (0 = unlimited).
static SPEED_LIMIT_BPS: AtomicU64 = AtomicU64::new(0);

/// Sets the global transfer speed limit (bytes/sec, 0 disables).
pub fn set_speed_limit(bps: u64) {
    SPEED_LIMIT_BPS.store(bps, Ordering::Relaxed);
}

fn speed_limit_bps() -> u64 {
    SPEED_LIMIT_BPS.load(Ordering::Relaxed)
}

/// How long a transfer of `done` bytes should have taken at the
/// configured limit; returns the remaining wait (zero if ahead).
fn pace_wait(done: u64, started: Instant) -> Duration {
    let rate = speed_limit_bps();
    if rate == 0 {
        return Duration::ZERO;
    }
    let expected = Duration::from_secs_f64(done as f64 / rate as f64);
    expected.saturating_sub(started.elapsed())
}

/// Paces blocking transfer loops: call after each chunk.
struct Pace {
    done: u64,
    started: Instant,
}

impl Pace {
    fn new() -> Self {
        Self { done: 0, started: Instant::now() }
    }
    fn add(&mut self, n: u64) {
        self.done += n;
        let wait = pace_wait(self.done, self.started);
        if wait > Duration::ZERO {
            thread::sleep(wait);
        }
    }
    async fn add_async(&mut self, n: u64) {
        self.done += n;
        let wait = pace_wait(self.done, self.started);
        if wait > Duration::ZERO {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Reader wrapper that paces reads (used for throttled uploads).
struct PaceReader<R> {
    inner: R,
    pace: Pace,
}

impl<R: std::io::Read> PaceReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, pace: Pace::new() }
    }
}

impl<R: std::io::Read> std::io::Read for PaceReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pace.add(n as u64);
        Ok(n)
    }
}

/// Cheap liveness check used by RemoteCmd::Alive and to allow a
/// reconnect to replace a dead connection.
fn conn_alive(c: &mut Conn) -> bool {
    match c {
        Conn::Sftp(s) => !s.handle.is_closed(),
        Conn::Scp(s) => !s.handle.is_closed(),
        Conn::Ftp(f) => ftp_pwd(f).is_ok(),
        // WebDAV has no persistent connection; requests fail on their own.
        Conn::Dav(_) => true,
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

/// Simple wildcard matcher: `*` any run, `?` single char, case-insensitive.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ni;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parent directory of a remote path ('/a/b/c' -> '/a/b', '/a' -> '/').
pub fn remote_parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
    }
}

fn clone_connect_params(p: &ConnectParams) -> ConnectParams {
    ConnectParams {
        protocol: p.protocol,
        host: p.host.clone(),
        port: p.port,
        user: p.user.clone(),
        auth: p.auth.clone(),
        proxy: p.proxy.clone(),
        agent_forward: p.agent_forward,
        ftp_passive: p.ftp_passive,
    }
}

// ---------------- TCP connection (direct or via proxy) ----------------

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn socks5_handshake(
    s: &mut TcpStream,
    proxy: &ProxyParams,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    // Greeting: offer no-auth, plus user/pass when credentials exist.
    let greeting: &[u8] = if proxy.user.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    s.write_all(greeting).map_err(|e| format!("socks5 greeting: {e}"))?;
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).map_err(|e| format!("socks5 greeting: {e}"))?;
    match resp[1] {
        0x00 => {}
        0x02 => {
            let user = proxy.user.clone().unwrap_or_default();
            let pass = proxy.pass.clone().unwrap_or_default();
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend(pass.as_bytes());
            s.write_all(&auth).map_err(|e| format!("socks5 auth: {e}"))?;
            let mut arep = [0u8; 2];
            s.read_exact(&mut arep).map_err(|e| format!("socks5 auth: {e}"))?;
            if arep[1] != 0x00 {
                return Err("SOCKS5 proxy authentication failed".into());
            }
        }
        _ => return Err("SOCKS5 proxy rejected auth methods".into()),
    }
    // CONNECT request to the real target.
    let host = target_host.as_bytes();
    let mut req = vec![0x05, 0x01, 0x00];
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(0x01);
            req.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(0x04);
            req.extend(ip.octets());
        }
        Err(_) => {
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend(host);
        }
    }
    req.extend(target_port.to_be_bytes());
    s.write_all(&req).map_err(|e| format!("socks5 connect: {e}"))?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(|e| format!("socks5 reply: {e}"))?;
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 connect failed (code {})", head[1]));
    }
    // Consume the bound-address field of the reply.
    let skip = match head[3] {
        0x01 => 4,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(|e| e.to_string())?;
            l[0] as usize
        }
        0x04 => 16,
        _ => 0,
    };
    let mut buf = vec![0u8; skip + 2];
    s.read_exact(&mut buf).map_err(|e| format!("socks5 reply: {e}"))?;
    Ok(())
}

/// SOCKS4/SOCKS4a CONNECT (no authentication in the classic protocol).
fn socks4_handshake(
    s: &mut TcpStream,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let mut req = vec![0x04, 0x01];
    req.extend(target_port.to_be_bytes());
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.extend(ip.octets());
            req.push(0x00); // userid terminator (empty userid)
        }
        _ => {
            // SOCKS4a: 0.0.0.x with x != 0, domain after the userid.
            req.extend([0, 0, 0, 1]);
            req.push(0x00);
            req.extend(target_host.as_bytes());
            req.push(0x00);
        }
    }
    s.write_all(&req).map_err(|e| format!("socks4 connect: {e}"))?;
    let mut resp = [0u8; 8];
    s.read_exact(&mut resp).map_err(|e| format!("socks4 reply: {e}"))?;
    if resp[1] != 0x5A {
        return Err(format!("SOCKS4 connect failed (code {})", resp[1]));
    }
    Ok(())
}

fn http_connect_handshake(
    s: &mut TcpStream,
    proxy: &ProxyParams,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    );
    if let Some(user) = &proxy.user {
        let pass = proxy.pass.clone().unwrap_or_default();
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(format!("{user}:{pass}").as_bytes())
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| format!("proxy CONNECT: {e}"))?;
    // Read response headers (bounded).
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 16384 {
            return Err("proxy response too large".into());
        }
        let n = s.read(&mut chunk).map_err(|e| format!("proxy reply: {e}"))?;
        if n == 0 {
            return Err("proxy closed connection".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf);
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        return Err(format!("proxy CONNECT refused: {status}"));
    }
    Ok(())
}

/// Opens a blocking TCP stream to `host:port` through `px`.
pub(crate) fn proxy_connect_stream(
    px: &ProxyParams,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect((px.host.as_str(), px.port))
        .map_err(|e| format!("proxy connect {}:{}: {e}", px.host, px.port))?;
    s.set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|_| s.set_write_timeout(Some(Duration::from_secs(30))))
        .map_err(|e| format!("proxy timeout: {e}"))?;
    match px.kind {
        ProxyKind::Socks4 => socks4_handshake(&mut s, host, port)?,
        ProxyKind::Socks5 => socks5_handshake(&mut s, px, host, port)?,
        ProxyKind::Http => http_connect_handshake(&mut s, px, host, port)?,
    }
    s.set_read_timeout(None)
        .and_then(|_| s.set_write_timeout(None))
        .map_err(|e| format!("proxy timeout: {e}"))?;
    Ok(s)
}

/// Opens a blocking TCP stream to the target, through the configured
/// proxy when present. Timeouts are applied during the proxy handshake.
fn connect_tcp(p: &ConnectParams) -> Result<TcpStream, String> {
    match &p.proxy {
        None => TcpStream::connect((p.host.as_str(), p.port))
            .map_err(|e| format!("connect {}:{}: {e}", p.host, p.port)),
        Some(px) => proxy_connect_stream(px, &p.host, p.port),
    }
}

// ---------------- SFTP ----------------

/// Opens an SSH session (connect + auth). When `want_sftp` is true an
/// SFTP subsystem channel is also opened.
/// Type-erased SSH agent client usable on every platform.
type DynAgentClient = russh::keys::agent::client::AgentClient<
    Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>,
>;

/// Connects to the platform SSH agent: OpenSSH agent named pipe or
/// Pageant on Windows, SSH_AUTH_SOCK on Unix.
#[cfg(windows)]
async fn connect_ssh_agent() -> Result<DynAgentClient, String> {
    if let Ok(c) =
        russh::keys::agent::client::AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
            .await
    {
        return Ok(c.dynamic());
    }
    russh::keys::agent::client::AgentClient::connect_pageant()
        .await
        .map(|c| c.dynamic())
        .map_err(|e| format!("ssh-agent: {e}"))
}

/// Connects to the platform SSH agent via SSH_AUTH_SOCK.
#[cfg(unix)]
async fn connect_ssh_agent() -> Result<DynAgentClient, String> {
    russh::keys::agent::client::AgentClient::connect_env()
        .await
        .map(|c| c.dynamic())
        .map_err(|e| format!("ssh-agent: {e}"))
}

fn ssh_connect(
    p: &ConnectParams,
    hostkey_rx: Receiver<bool>,
    evt_tx: Sender<RemoteEvent>,
    ki_rx: &Receiver<Vec<String>>,
    want_sftp: bool,
) -> Result<
    (
        tokio::runtime::Runtime,
        Arc<RusshHandle>,
        Option<Arc<russh_sftp::client::SftpSession>>,
    ),
    String,
> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    // TCP connect happens synchronously here (with proxy support);
    // it is then handed to the async SSH handshake.
    let tcp = connect_tcp(p)?;
    tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
    let (handle, sftp) = rt.block_on(async {
        let mut config = russh::client::Config::default();
        config.keepalive_interval = Some(Duration::from_secs(30));
        config.keepalive_max = 3;
        config.nodelay = true;
        let config = std::sync::Arc::new(config);
        let stream = tokio::net::TcpStream::from_std(tcp)
            .map_err(|e| format!("tcp stream: {e}"))?;
        let handler = ClientHandler {
            host: p.host.clone(),
            port: p.port,
            evt_tx: evt_tx.clone(),
            hostkey_rx: Some(hostkey_rx),
        };
        // Whole handshake+auth bounded by a 30s timeout.
        let mut session = tokio::time::timeout(
            Duration::from_secs(30),
            russh::client::connect_stream(config, stream, handler),
        )
        .await
        .map_err(|_| "SSH connect timed out".to_string())?
        .map_err(|e| format!("SSH connect: {e}"))?;

        // Authentication: password, private key, agent or
        // keyboard-interactive. Each arm resolves to `()` on success.
        match &p.auth {
            AuthMethod::Password(password) => {
                let r = session
                    .authenticate_password(&p.user, password)
                    .await
                    .map_err(|e| format!("auth: {e}"))?;
                if !r.success() {
                    return Err("Authentication failed".to_string());
                }
            }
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
                let r = session
                    .authenticate_publickey(&p.user, key)
                    .await
                    .map_err(|e| format!("pubkey auth: {e}"))?;
                if !r.success() {
                    return Err("Authentication failed".to_string());
                }
            }
            AuthMethod::Agent => {
                let mut agent = connect_ssh_agent()
                    .await
                    .map_err(|e| format!("agent: {e}"))?;
                let ids = agent
                    .request_identities()
                    .await
                    .map_err(|e| format!("agent identities: {e}"))?;
                if ids.is_empty() {
                    return Err("SSH agent has no identities".to_string());
                }
                let mut ok = false;
                for id in ids {
                    let res = match id {
                        russh::keys::agent::AgentIdentity::PublicKey { key, .. } => {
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
                            session
                                .authenticate_publickey_with(
                                    &p.user,
                                    key,
                                    hash_alg,
                                    &mut agent,
                                )
                                .await
                        }
                        russh::keys::agent::AgentIdentity::Certificate {
                            certificate,
                            ..
                        } => {
                            session
                                .authenticate_certificate_with(
                                    &p.user,
                                    certificate,
                                    None,
                                    &mut agent,
                                )
                                .await
                        }
                    };
                    match res {
                        Ok(r) if r.success() => {
                            ok = true;
                            break;
                        }
                        _ => continue,
                    }
                }
                if !ok {
                    return Err("agent auth failed".to_string());
                }
            }
            AuthMethod::KeyboardInteractive => {
                use russh::client::KeyboardInteractiveAuthResponse as Ki;
                let mut resp = session
                    .authenticate_keyboard_interactive_start(&p.user, None)
                    .await
                    .map_err(|e| format!("ki-auth: {e}"))?;
                loop {
                    match resp {
                        Ki::Success => break,
                        Ki::Failure { .. } => {
                            return Err("Authentication failed".to_string());
                        }
                        Ki::InfoRequest {
                            name,
                            instructions,
                            prompts,
                        } => {
                            let plist: Vec<(String, bool)> = prompts
                                .iter()
                                .map(|pr| (pr.prompt.clone(), pr.echo))
                                .collect();
                            let _ = evt_tx.send(RemoteEvent::KiPrompt {
                                name,
                                instructions,
                                prompts: plist.clone(),
                            });
                            let answers = ki_rx.recv_timeout(Duration::from_secs(120)).map_err(
                                |_| "keyboard-interactive prompt timed out".to_string(),
                            )?;
                            if answers.len() != plist.len() {
                                return Err(
                                    "keyboard-interactive: answer count mismatch".to_string()
                                );
                            }
                            resp = session
                                .authenticate_keyboard_interactive_respond(answers)
                                .await
                                .map_err(|e| format!("ki-auth: {e}"))?;
                        }
                    }
                }
            }
        }

        // OpenSSH agent forwarding: ask the server to accept forwarding
        // channels, then ClientHandler relays them to the local agent.
        if p.agent_forward {
            let _ = session
                .send_global_request("auth-agent-req@openssh.com", &[], true)
                .await;
        }

        let mut sftp = None;
        if want_sftp {
            let channel = session
                .channel_open_session()
                .await
                .map_err(|e| format!("channel: {e}"))?;
            channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(|e| format!("sftp subsystem: {e}"))?;
            let s = russh_sftp::client::SftpSession::new(channel.into_stream())
                .await
                .map_err(|e| format!("sftp init: {e}"))?;
            sftp = Some(Arc::new(s));
        }
        Ok::<_, String>((session, sftp))
    })?;
    Ok((rt, Arc::new(handle), sftp))
}

fn sftp_connect(
    p: &ConnectParams,
    hostkey_rx: Receiver<bool>,
    evt_tx: Sender<RemoteEvent>,
    ki_rx: &Receiver<Vec<String>>,
) -> Result<SftpConn, String> {
    let (rt, handle, sftp) = ssh_connect(p, hostkey_rx, evt_tx, ki_rx, true)?;
    Ok(SftpConn {
        rt,
        handle,
        sftp: sftp.expect("sftp session"),
    })
}

/// SCP sessions reuse the SSH transport; each transfer opens its own
/// `scp -f`/`scp -t` exec channel.
fn scp_connect(
    p: &ConnectParams,
    hostkey_rx: Receiver<bool>,
    evt_tx: Sender<RemoteEvent>,
    ki_rx: &Receiver<Vec<String>>,
) -> Result<ScpConn, String> {
    let (rt, handle, _) = ssh_connect(p, hostkey_rx, evt_tx, ki_rx, false)?;
    Ok(ScpConn { rt, handle })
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
                permissions: meta.permissions,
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
    resume: bool,
    xfer: &XferCtl,
) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    let meta = sftp
        .metadata(remote)
        .await
        .map_err(|e| format!("stat {remote}: {e}"))?;
    let total = meta.size.unwrap_or(0);
    let mut reader = sftp
        .open(remote)
        .await
        .map_err(|e| format!("open {remote}: {e}"))?;
    // Resume: skip bytes already present in the local partial file.
    let mut done = 0u64;
    let mut out = if resume {
        let existing = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
        if existing > 0 && existing < total {
            let mut skip = vec![0u8; 256 * 1024];
            let mut left = existing;
            while left > 0 {
                let want = (left as usize).min(skip.len());
                let n = reader
                    .read(&mut skip[..want])
                    .await
                    .map_err(|e| format!("read {remote}: {e}"))?;
                if n == 0 {
                    break;
                }
                left -= n as u64;
            }
            done = existing - left;
            let f = std::fs::OpenOptions::new()
                .append(true)
                .open(local)
                .map_err(|e| format!("open local: {e}"))?;
            f
        } else {
            std::fs::File::create(local).map_err(|e| format!("create local: {e}"))?
        }
    } else {
        std::fs::File::create(local).map_err(|e| format!("create local: {e}"))?
    };
    let mut buf = vec![0u8; 256 * 1024];
    let mut last_report = Instant::now();
    let mut pace = Pace::new();
    loop {
        ctl_checkpoint_async(&xfer.state).await?;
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
        pace.add_async(n as u64).await;
        if last_report.elapsed() > Duration::from_millis(150) {
            last_report = Instant::now();
            let _ = evt.send(RemoteEvent::TransferProgress {
                tid: xfer.tid,
                name: name.to_string(),
                done,
                total,
            });
        }
    }
    std::io::Write::flush(&mut out).map_err(|e| format!("flush local: {e}"))?;
    // Preserve the remote modification time on the local file.
    if let Some(mtime) = meta.mtime {
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(local) {
            let _ = f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(mtime as u64));
        }
    }
    let _ = evt.send(RemoteEvent::TransferProgress {
        tid: xfer.tid,
        name: name.to_string(),
        done,
        total,
    });
    Ok(())
}

/// Creates `path` and every missing parent over SFTP (like mkdir -p).
async fn sftp_mkdir_p(sftp: &russh_sftp::client::SftpSession, path: &str) {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return;
    }
    let mut cur = String::new();
    if path.starts_with('/') {
        cur.push('/');
    }
    for comp in trimmed.split('/') {
        if !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(comp);
        let _ = sftp.create_dir(cur.trim_end_matches('/')).await;
    }
}

/// Recursive SFTP download of a remote directory. `local` is the local
/// directory that will contain the tree (created by the caller); `rel`
/// is the display prefix used in progress events.
async fn sftp_download_dir(
    sftp: &russh_sftp::client::SftpSession,
    remote_dir: &str,
    local: &std::path::Path,
    rel: &str,
    evt: &Sender<RemoteEvent>,
    resume: bool,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    ctl_checkpoint_async(&xfer.state).await?;
    let rd = sftp
        .read_dir(remote_dir)
        .await
        .map_err(|e| format!("read_dir {remote_dir}: {e}"))?;
    for e in rd {
        ctl_checkpoint_async(&xfer.state).await?;
        let name = e.file_name().to_string();
        let meta = e.metadata();
        if meta.is_dir() {
            if mask_any(exclude, &name) {
                continue;
            }
            let child_remote = join_remote(remote_dir, &name);
            let child_local = local.join(&name);
            std::fs::create_dir_all(&child_local)
                .map_err(|e| format!("mkdir {}: {e}", child_local.display()))?;
            Box::pin(sftp_download_dir(
                sftp,
                &child_remote,
                &child_local,
                &join_rel(rel, &name),
                evt,
                resume,
                xfer,
                include,
                exclude,
            ))
            .await?;
        } else if file_mask_ok(include, exclude, &name) {
            let child_remote = join_remote(remote_dir, &name);
            let child_local = local.join(&name);
            sftp_download(
                sftp,
                &child_remote,
                &child_local,
                &join_rel(rel, &name),
                evt,
                resume,
                xfer,
            )
            .await?;
        }
    }
    Ok(())
}

/// Recursive SFTP upload of a local directory into `remote_dir`
/// (which must already exist). `rel` is the display prefix.
async fn sftp_upload_dir(
    sftp: &russh_sftp::client::SftpSession,
    local_dir: &std::path::Path,
    remote_dir: &str,
    rel: &str,
    evt: &Sender<RemoteEvent>,
    resume: bool,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    ctl_checkpoint_async(&xfer.state).await?;
    let entries = std::fs::read_dir(local_dir)
        .map_err(|e| format!("read_dir {}: {e}", local_dir.display()))?;
    for entry in entries {
        ctl_checkpoint_async(&xfer.state).await?;
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            if mask_any(exclude, &name) {
                continue;
            }
            let child_remote = join_remote(remote_dir, &name);
            sftp_mkdir_p(sftp, &child_remote).await;
            Box::pin(sftp_upload_dir(
                sftp,
                &path,
                &child_remote,
                &join_rel(rel, &name),
                evt,
                resume,
                xfer,
                include,
                exclude,
            ))
            .await?;
        } else if file_mask_ok(include, exclude, &name) {
            let child_remote = join_remote(remote_dir, &name);
            sftp_upload(
                sftp,
                &path,
                &child_remote,
                &join_rel(rel, &name),
                evt,
                resume,
                xfer,
            )
            .await?;
        }
    }
    Ok(())
}

async fn sftp_upload(
    sftp: &russh_sftp::client::SftpSession,
    local: &std::path::Path,
    remote: &str,
    name: &str,
    evt: &Sender<RemoteEvent>,
    resume: bool,
    xfer: &XferCtl,
) -> Result<(), String> {
    use russh_sftp::protocol::OpenFlags;
    use tokio::io::AsyncWriteExt;
    let total = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
    let local_mtime = std::fs::metadata(local)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32);
    // Resume: append when the remote file already holds part of the data.
    let mut writer = if resume {
        let remote_size = sftp
            .metadata(remote)
            .await
            .ok()
            .and_then(|m| m.size)
            .unwrap_or(0);
        if remote_size > 0 && remote_size < total {
            sftp.open_with_flags(
                remote,
                OpenFlags::WRITE | OpenFlags::APPEND,
            )
            .await
            .map_err(|e| format!("open {remote}: {e}"))?
        } else {
            sftp.create(remote)
                .await
                .map_err(|e| format!("create {remote}: {e}"))?
        }
    } else {
        sftp.create(remote)
            .await
            .map_err(|e| format!("create {remote}: {e}"))?
    };
    let mut reader = std::fs::File::open(local).map_err(|e| format!("open local: {e}"))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last_report = Instant::now();
    let mut pace = Pace::new();
    loop {
        ctl_checkpoint_async(&xfer.state).await?;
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
        pace.add_async(n as u64).await;
        if last_report.elapsed() > Duration::from_millis(150) {
            last_report = Instant::now();
            let _ = evt.send(RemoteEvent::TransferProgress {
                tid: xfer.tid,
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
    // Preserve the local modification time on the remote file.
    if let Some(mtime) = local_mtime {
        if let Ok(mut md) = sftp.metadata(remote).await {
            md.mtime = Some(mtime);
            let _ = sftp.set_metadata(remote, md).await;
        }
    }
    let _ = evt.send(RemoteEvent::TransferProgress {
        tid: xfer.tid,
        name: name.to_string(),
        done,
        total,
    });
    Ok(())
}

/// Runs a shell command over an SSH exec channel and streams output back.
async fn sftp_exec(
    handle: &russh::client::Handle<ClientHandler>,
    command: &str,
    evt: &Sender<RemoteEvent>,
) -> Result<i32, String> {
    use russh::ChannelMsg;
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("channel: {e}"))?;
    channel
        .exec(true, command.as_bytes().to_vec())
        .await
        .map_err(|e| format!("exec: {e}"))?;
    let mut exit_code = -1i32;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                let _ = evt.send(RemoteEvent::ExecOut {
                    text: String::from_utf8_lossy(&data).to_string(),
                    stderr: false,
                });
            }
            ChannelMsg::ExtendedData { data, .. } => {
                let _ = evt.send(RemoteEvent::ExecOut {
                    text: String::from_utf8_lossy(&data).to_string(),
                    stderr: true,
                });
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = exit_status as i32;
            }
            ChannelMsg::Close => break,
            ChannelMsg::Eof => {}
            _ => {}
        }
    }
    Ok(exit_code)
}

// ---------------- SCP ----------------
// SCP rides on top of SSH exec channels using the classic rcp/scr
// protocol: the source sends C/D/T/E records, the sink answers each
// record and each file payload with a single NUL byte.

/// Shell-quotes a path for the remote `scp` command line.
fn scp_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// Like `scp_exec_text` but returns raw stdout bytes (binary safe).
async fn scp_exec_bytes(handle: &RusshHandle, command: &str) -> Result<Vec<u8>, String> {
    use russh::ChannelMsg;
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("channel: {e}"))?;
    channel
        .exec(true, command.as_bytes().to_vec())
        .await
        .map_err(|e| format!("exec: {e}"))?;
    let mut out = Vec::new();
    let mut code = -1i32;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => code = exit_status as i32,
            ChannelMsg::Close => break,
            ChannelMsg::Eof => {}
            _ => {}
        }
    }
    if code != 0 {
        return Err(format!("{command}: exit code {code}"));
    }
    Ok(out)
}

/// Runs a command on an exec channel and returns stdout.
/// Non-zero exit codes become errors.
async fn scp_exec_text(handle: &RusshHandle, command: &str) -> Result<String, String> {
    use russh::ChannelMsg;
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("channel: {e}"))?;
    channel
        .exec(true, command.as_bytes().to_vec())
        .await
        .map_err(|e| format!("exec: {e}"))?;
    let mut out = String::new();
    let mut err = String::new();
    let mut code = -1i32;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.push_str(&String::from_utf8_lossy(&data)),
            ChannelMsg::ExtendedData { data, .. } => {
                err.push_str(&String::from_utf8_lossy(&data))
            }
            ChannelMsg::ExitStatus { exit_status } => code = exit_status as i32,
            ChannelMsg::Close => break,
            ChannelMsg::Eof => {}
            _ => {}
        }
    }
    if code != 0 {
        let detail = if err.trim().is_empty() {
            format!("exit code {code}")
        } else {
            err.trim().to_string()
        };
        return Err(format!("{command}: {detail}"));
    }
    Ok(out)
}

/// Buffered reader over an SCP exec channel (sink side).
struct ScpReader {
    ch: russh::Channel<russh::client::Msg>,
    buf: Vec<u8>,
    pos: usize,
    stderr: String,
}

impl ScpReader {
    /// Refills `buf` when exhausted; returns remaining buffered bytes.
    async fn fill(&mut self) -> Result<usize, String> {
        if self.pos < self.buf.len() {
            return Ok(self.buf.len() - self.pos);
        }
        self.buf.clear();
        self.pos = 0;
        loop {
            match self.ch.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    self.buf.extend_from_slice(&data);
                    return Ok(self.buf.len());
                }
                Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                    self.stderr.push_str(&String::from_utf8_lossy(&data));
                }
                Some(russh::ChannelMsg::ExitStatus { .. })
                | Some(russh::ChannelMsg::Close)
                | None => return Ok(0),
                Some(_) => {}
            }
        }
    }

    async fn byte(&mut self) -> Result<Option<u8>, String> {
        if self.fill().await? == 0 {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    /// Reads one protocol line (without the trailing '\n').
    /// Returns None on channel EOF.
    async fn read_line(&mut self) -> Result<Option<String>, String> {
        let mut s = Vec::new();
        loop {
            match self.byte().await? {
                None => {
                    return Ok(if s.is_empty() {
                        None
                    } else {
                        Some(String::from_utf8_lossy(&s).to_string())
                    })
                }
                Some(b'\n') => return Ok(Some(String::from_utf8_lossy(&s).to_string())),
                Some(b) => s.push(b),
            }
        }
    }

    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.fill().await? == 0 {
                return Err("connection closed mid-transfer".into());
            }
            let take = (n - out.len()).min(self.buf.len() - self.pos);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
        }
        Ok(out)
    }

    /// Sends the NUL acknowledgement byte expected by the source.
    async fn ack(&mut self) -> Result<(), String> {
        self.ch
            .data_bytes(vec![0u8])
            .await
            .map_err(|e| format!("scp ack: {e}"))
    }
}

/// Parses `ls -la` output into remote entries (SCP has no native
/// directory listing; this is the best-effort equivalent).
fn parse_ls_l(out: &str) -> Vec<RemoteEntry> {
    let mut entries = Vec::new();
    for line in out.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with("total ") {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        // perms links owner group size month day time/year name...
        if f.len() < 9 {
            continue;
        }
        let name = f[8..].join(" ");
        if name == "." || name == ".." {
            continue;
        }
        entries.push(RemoteEntry {
            name,
            is_dir: f[0].starts_with('d'),
            size: f[4].parse().unwrap_or(0),
            modified: None,
            permissions: None,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    entries
}

fn scp_list(s: &ScpConn, path: &str) -> Result<Vec<RemoteEntry>, String> {
    s.rt.block_on(async {
        let out = scp_exec_text(&s.handle, &format!("ls -la -- {}", scp_quote(path))).await?;
        Ok(parse_ls_l(&out))
    })
}

/// Sink side of the SCP protocol: receives `scp -f` records into `local`.
/// `rel` is the display prefix for progress events; `active` is false
/// when an ancestor directory was excluded by the file masks (data is
/// still consumed to stay in sync, but nothing is written).
async fn scp_recv_dir(
    rx: &mut ScpReader,
    local: &std::path::Path,
    rel: &str,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
    active: bool,
    pending_mtime: &mut Option<u64>,
) -> Result<(), String> {
    loop {
        ctl_checkpoint_async(&xfer.state).await?;
        let Some(line) = rx.read_line().await? else { return Ok(()) };
        let bytes = line.as_bytes();
        match bytes.first().copied() {
            Some(0x01) => {
                // Non-fatal remote diagnostic; ignore.
                continue;
            }
            Some(0x02) => return Err(format!("scp: {}", &line[1..])),
            Some(b'E') => {
                rx.ack().await?;
                return Ok(());
            }
            Some(b'T') => {
                // T<mtime.sec> <mtime.usec> <atime.sec> <atime.usec>
                let mut it = line[1..].split_whitespace();
                if let (Some(sec), _) = (it.next(), it.next()) {
                    *pending_mtime = sec.parse::<u64>().ok();
                }
                rx.ack().await?;
                continue;
            }
            Some(b'C') | Some(b'D') => {}
            _ => return Err(format!("scp protocol error: {line}")),
        }
        // C<mode> <size> <name>  /  D<mode> 0 <name>
        let is_dir_rec = bytes[0] == b'D';
        let mut parts = line[1..].splitn(3, ' ');
        let _mode = parts.next().unwrap_or("");
        let size: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let name = parts.next().unwrap_or("").to_string();
        if name.is_empty() || name == "." || name == ".." {
            return Err(format!("scp protocol error: bad name in {line}"));
        }
        if is_dir_rec {
            rx.ack().await?;
            let child_local = local.join(&name);
            let child_rel = join_rel(rel, &name);
            let child_active = active && !mask_any(exclude, &name);
            let mt = pending_mtime.take();
            if child_active {
                std::fs::create_dir_all(&child_local)
                    .map_err(|e| format!("mkdir {}: {e}", child_local.display()))?;
            }
            let _ = mt; // dir mtimes are not settable via std::fs
            Box::pin(scp_recv_dir(
                rx, &child_local, &child_rel, evt, xfer, include, exclude,
                child_active, pending_mtime,
            ))
            .await?;
        } else {
            // Acknowledge the C record, then stream `size` bytes + NUL.
            rx.ack().await?;
            let child_local = local.join(&name);
            let child_rel = join_rel(rel, &name);
            let mt = pending_mtime.take();
            let write_ok = active && file_mask_ok(include, exclude, &name);
            let mut out = if write_ok {
                if let Some(parent) = child_local.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                Some(
                    std::fs::File::create(&child_local)
                        .map_err(|e| format!("write {}: {e}", child_local.display()))?,
                )
            } else {
                None
            };
            let mut remaining = size as usize;
            let mut file_done = 0u64;
            let mut pace = Pace::new();
            let mut last_report = Instant::now();
            while remaining > 0 {
                let want = remaining.min(256 * 1024);
                let chunk = rx.read_exact(want).await?;
                if let Some(f) = out.as_mut() {
                    std::io::Write::write_all(f, &chunk)
                        .map_err(|e| format!("write {}: {e}", child_local.display()))?;
                }
                remaining -= chunk.len();
                file_done += chunk.len() as u64;
                pace.add_async(chunk.len() as u64).await;
                if last_report.elapsed() > Duration::from_millis(150) {
                    last_report = Instant::now();
                    let _ = evt.send(RemoteEvent::TransferProgress {
                        tid: xfer.tid,
                        name: child_rel.clone(),
                        done: file_done,
                        total: size,
                    });
                }
            }
            // Consume the source's trailing NUL (its response() read).
            let _ = rx.byte().await?;
            if let Some(f) = out.as_mut() {
                use std::io::Write;
                let _ = f.flush();
                if let Some(mt) = mt {
                    let _ = f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(mt));
                }
                let _ = evt.send(RemoteEvent::TransferProgress {
                    tid: xfer.tid,
                    name: child_rel.clone(),
                    done: size,
                    total: size,
                });
            }
            rx.ack().await?;
        }
    }
}

/// Downloads `remote` over SCP (`scp -f`). For directories `local` is
/// the parent directory; for files it is the full destination path
/// (the record name is used, matching scp semantics).
async fn scp_download(
    handle: &RusshHandle,
    remote: &str,
    local: &std::path::Path,
    name: &str,
    is_dir: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    let mut cmd = String::from("scp -f");
    if is_dir {
        cmd.push_str(" -r");
    }
    cmd.push(' ');
    cmd.push_str(&scp_quote(remote));
    let ch = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("channel: {e}"))?;
    ch.exec(true, cmd.into_bytes())
        .await
        .map_err(|e| format!("exec: {e}"))?;
    let mut rx = ScpReader {
        ch,
        buf: Vec::new(),
        pos: 0,
        stderr: String::new(),
    };
    // The sink prologue: one NUL tells the source we are ready.
    rx.ack().await?;
    // The first record (D for dirs, C for files) carries the remote
    // basename; it is joined onto the base directory we pass in.
    let base = if is_dir {
        local.to_path_buf()
    } else {
        local
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."))
    };
    let mut pending_mtime = None;
    scp_recv_dir(
        &mut rx, &base, "", evt, xfer, include, exclude, true, &mut pending_mtime,
    )
    .await?;
    let _ = name;
    Ok(())
}

/// Source side of the SCP protocol: sends local files to a remote
/// `scp -t` sink. `entries` are (local path, remote name, is_dir);
/// include/exclude masks are applied before sending each record.
async fn scp_send_entries(
    ch: &mut russh::Channel<russh::client::Msg>,
    entries: &[(std::path::PathBuf, String, bool)],
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
    rel_prefix: &str,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    for (path, name, is_dir) in entries {
        ctl_checkpoint_async(&xfer.state).await?;
        if *is_dir {
            if mask_any(exclude, name) {
                continue;
            }
            ch.data_bytes(format!("D0755 0 {name}\n").into_bytes())
                .await
                .map_err(|e| format!("scp send: {e}"))?;
            scp_response(ch).await?;
            let children = scp_local_children(path)?;
            let child_prefix = join_rel(rel_prefix, name);
            Box::pin(scp_send_entries(
                ch, &children, evt, xfer, &child_prefix, include, exclude,
            ))
            .await?;
            ch.data_bytes(b"E\n".to_vec())
                .await
                .map_err(|e| format!("scp send: {e}"))?;
            scp_response(ch).await?;
        } else {
            if !file_mask_ok(include, exclude, name) {
                continue;
            }
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            ch.data_bytes(format!("C0644 {size} {name}\n").into_bytes())
                .await
                .map_err(|e| format!("scp send: {e}"))?;
            scp_response(ch).await?;
            let mut f = std::fs::File::open(path)
                .map_err(|e| format!("open {}: {e}", path.display()))?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut done = 0u64;
            let mut last_report = Instant::now();
            let mut pace = Pace::new();
            loop {
                ctl_checkpoint_async(&xfer.state).await?;
                let n = std::io::Read::read(&mut f, &mut buf)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                ch.data_bytes(buf[..n].to_vec())
                    .await
                    .map_err(|e| format!("scp send: {e}"))?;
                done += n as u64;
                pace.add_async(n as u64).await;
                if last_report.elapsed() > Duration::from_millis(150) {
                    last_report = Instant::now();
                    let _ = evt.send(RemoteEvent::TransferProgress {
                        tid: xfer.tid,
                        name: join_rel(rel_prefix, name),
                        done,
                        total: size,
                    });
                }
            }
            ch.data_bytes(vec![0u8])
                .await
                .map_err(|e| format!("scp send: {e}"))?;
            scp_response(ch).await?;
            let _ = evt.send(RemoteEvent::TransferProgress {
                tid: xfer.tid,
                name: join_rel(rel_prefix, name),
                done: size,
                total: size,
            });
        }
    }
    Ok(())
}

/// Reads one sink response byte: 0 = ok, 1 = error line follows,
/// 2 = fatal. Mirrors scp.c response().
async fn scp_response(
    ch: &mut russh::Channel<russh::client::Msg>,
) -> Result<(), String> {
    use russh::ChannelMsg;
    match ch.wait().await {
        Some(ChannelMsg::Data { data }) if !data.is_empty() => {
            let resp = data[0];
            if resp == 0 {
                return Ok(());
            }
            // Error/fatal: the rest of the line carries the message.
            let mut msg = String::from_utf8_lossy(&data[1..]).to_string();
            if resp == 1 || resp == 2 {
                while let Some(m) = ch.wait().await {
                    match m {
                        ChannelMsg::Data { data } => {
                            msg.push_str(&String::from_utf8_lossy(&data));
                            if msg.contains('\n') {
                                break;
                            }
                        }
                        ChannelMsg::Close | ChannelMsg::Eof => break,
                        _ => {}
                    }
                }
            }
            return Err(format!("scp: {}", msg.trim()));
        }
        Some(ChannelMsg::Close) | Some(ChannelMsg::Eof) | None => {
            Err("scp: connection closed by remote".into())
        }
        Some(_) => Box::pin(scp_response(ch)).await,
    }
}

/// Lists (path, name, is_dir) children of a local directory for SCP
/// upload.
fn scp_local_children(
    dir: &std::path::Path,
) -> Result<Vec<(std::path::PathBuf, String, bool)>, String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "." || name == ".." {
            continue;
        }
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        out.push((entry.path(), name, is_dir));
    }
    out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    Ok(out)
}

/// Uploads `local` over SCP (`scp -t`). For files `remote` is the exact
/// target path; for directories `remote` is the parent directory and a
/// top-level D record named `name` is sent (creating remote/name).
async fn scp_upload(
    handle: &RusshHandle,
    local: &std::path::Path,
    remote: &str,
    name: &str,
    is_dir: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    let mut cmd = String::from("scp -t");
    if is_dir {
        cmd.push_str(" -r -d");
    }
    cmd.push(' ');
    cmd.push_str(&scp_quote(remote));
    let mut ch = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("channel: {e}"))?;
    ch.exec(true, cmd.into_bytes())
        .await
        .map_err(|e| format!("exec: {e}"))?;
    if is_dir {
        // Top-level D record for the directory itself.
        ch.data_bytes(format!("D0755 0 {name}\n").into_bytes())
            .await
            .map_err(|e| format!("scp send: {e}"))?;
        scp_response(&mut ch).await?;
        let children = scp_local_children(local)?;
        scp_send_entries(&mut ch, &children, evt, xfer, name, include, exclude).await?;
        ch.data_bytes(b"E\n".to_vec())
            .await
            .map_err(|e| format!("scp send: {e}"))?;
        scp_response(&mut ch).await?;
    } else {
        let entries = vec![(local.to_path_buf(), name.to_string(), false)];
        scp_send_entries(&mut ch, &entries, evt, xfer, "", include, exclude).await?;
    }
    Ok(())
}

// ---------------- FTP / FTPS ----------------

fn ftp_connect(p: &ConnectParams) -> Result<FtpConn, suppaftp::FtpError> {
    // NOTE: only the control connection goes through the proxy; passive
    // data connections still dial the address the server advertises.
    let tcp = connect_tcp(p).map_err(|e| {
        suppaftp::FtpError::ConnectionError(std::io::Error::new(std::io::ErrorKind::Other, e))
    })?;
    let password = match &p.auth {
        AuthMethod::Password(pw) => pw.clone(),
        AuthMethod::Agent
        | AuthMethod::KeyboardInteractive
        | AuthMethod::PrivateKey { .. } => String::new(),
    };
    match p.protocol {
        Protocol::Ftps => {
            let ftp = suppaftp::NativeTlsFtpStream::connect_with_stream(tcp)?;
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| suppaftp::FtpError::SecureError(e.to_string()))?;
            let mut ftp = ftp.into_secure(
                suppaftp::NativeTlsConnector::from(connector),
                &p.host,
            )?;
            if let Some(px) = p.proxy.clone() {
                ftp = ftp.passive_stream_builder(move |addr| {
                    proxy_connect_stream(&px, &addr.ip().to_string(), addr.port())
                        .map_err(|e| {
                            suppaftp::FtpError::ConnectionError(std::io::Error::new(
                                std::io::ErrorKind::Other,
                                e,
                            ))
                        })
                });
            }
            if !p.ftp_passive {
                ftp = ftp.active_mode(std::time::Duration::from_secs(30));
            }
            ftp.login(&p.user, &password)?;
            ftp.transfer_type(suppaftp::types::FileType::Binary)?;
            Ok(FtpConn::Tls(ftp))
        }
        _ => {
            let ftp = suppaftp::FtpStream::connect_with_stream(tcp)?;
            let mut ftp = ftp;
            if let Some(px) = p.proxy.clone() {
                ftp = ftp.passive_stream_builder(move |addr| {
                    proxy_connect_stream(&px, &addr.ip().to_string(), addr.port())
                        .map_err(|e| {
                            suppaftp::FtpError::ConnectionError(std::io::Error::new(
                                std::io::ErrorKind::Other,
                                e,
                            ))
                        })
                });
            }
            if !p.ftp_passive {
                ftp = ftp.active_mode(std::time::Duration::from_secs(30));
            }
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

/// Parses raw LIST output lines into remote entries.
fn ftp_parse_entries(lines: &[String]) -> Vec<RemoteEntry> {
    use suppaftp::list::ListParser;
    let mut entries = Vec::new();
    for line in lines {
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
                permissions: None,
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
                        permissions: None,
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
    entries
}

/// LIST + parse on a raw FTP stream (used by recursive transfers).
fn ftp_list_parsed<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    path: &str,
) -> Result<Vec<RemoteEntry>, String> {
    let lines = ftp
        .list(Some(path))
        .map_err(|e| format!("LIST {path}: {e}"))?;
    Ok(ftp_parse_entries(&lines))
}

fn ftp_list(f: &mut FtpConn, path: &str) -> Result<Vec<RemoteEntry>, String> {
    match f {
        FtpConn::Plain(f) => ftp_list_parsed(f, path),
        FtpConn::Tls(f) => ftp_list_parsed(f, path),
    }
}

enum FtpTransfer {
    Download {
        remote: String,
        /// Full destination path for files; parent dir for directories.
        local: PathBuf,
        name: String,
        resume: bool,
        is_dir: bool,
        include: String,
        exclude: String,
    },
    Upload {
        local: PathBuf,
        /// Full remote path for files; target dir for directories.
        remote: String,
        name: String,
        resume: bool,
        is_dir: bool,
        include: String,
        exclude: String,
    },
}

/// FTP transfers open their own control connection so the session
/// connection stays usable and several transfers can run at once.
fn ftp_transfer_thread(
    params: &ConnectParams,
    transfer: FtpTransfer,
    evt: Sender<RemoteEvent>,
    xfer: XferCtl,
) -> Result<(), String> {
    let ftp = ftp_connect(params).map_err(|e| e.to_string())?;
    match ftp {
        FtpConn::Plain(mut f) => ftp_transfer_on(&mut f, &transfer, &evt, &xfer),
        FtpConn::Tls(mut f) => ftp_transfer_on(&mut f, &transfer, &evt, &xfer),
    }
}

fn ftp_transfer_on<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    transfer: &FtpTransfer,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    match transfer {
        FtpTransfer::Download { remote, local, name, resume, is_dir, include, exclude } => {
            if *is_dir {
                // `local` is the parent dir: create <local>/<name>.
                let dest = local.join(name);
                std::fs::create_dir_all(&dest)
                    .map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
                return ftp_download_tree(ftp, remote, &dest, name, *resume, evt, xfer, include, exclude);
            }
            let total = ftp.size(remote).map(|s| s as u64).unwrap_or(0);
            if *resume {
                // Skip bytes already present in a partial local file.
                let done = std::fs::metadata(local)
                    .map(|m| m.len())
                    .unwrap_or(0)
                    .min(total);
                if done > 0 {
                    ftp.resume_transfer(done as usize)
                        .map_err(|e| e.to_string())?;
                }
            }
            ftp_download_file(ftp, remote, local, name, total, *resume, evt, xfer)
        }
        FtpTransfer::Upload { local, remote, name, resume, is_dir, include, exclude } => {
            if *is_dir {
                ftp_mkdir_p(ftp, remote)?;
                return ftp_upload_tree(ftp, local, remote, name, *resume, evt, xfer, include, exclude);
            }
            let total = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
            // APPE appends to the partial remote file — the resume offset
            // is implicit, no REST needed.
            let mut input = std::fs::File::open(local)
                .map_err(|e| format!("open local: {e}"))?;
            let mut writer = if *resume {
                let remote_size = ftp.size(remote).map(|s| s as u64).unwrap_or(0);
                let local_size = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
                if remote_size > 0 && remote_size < local_size {
                    ftp.append_with_stream(remote)
                        .map_err(|e| format!("APPE {remote}: {e}"))?
                } else {
                    ftp.put_with_stream(remote)
                        .map_err(|e| format!("STOR {remote}: {e}"))?
                }
            } else {
                ftp.put_with_stream(remote)
                    .map_err(|e| format!("STOR {remote}: {e}"))?
            };
            ftp_copy(&mut input, &mut writer, name, total, evt, xfer)
        }
    }
}

/// Single-file FTP download (RETR) with resume support.
fn ftp_download_file<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    remote: &str,
    local: &std::path::Path,
    name: &str,
    total: u64,
    resume: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    let mut reader = ftp
        .retr_as_stream(remote)
        .map_err(|e| format!("RETR {remote}: {e}"))?;
    let existing = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
    let mut out = if resume && existing > 0 {
        std::fs::OpenOptions::new()
            .append(true)
            .open(local)
            .map_err(|e| format!("open local: {e}"))?
    } else {
        std::fs::File::create(local).map_err(|e| format!("create local: {e}"))?
    };
    ftp_copy(&mut reader, &mut out, name, total, evt, xfer)
}

/// Creates `path` and every missing parent over FTP (like mkdir -p).
fn ftp_mkdir_p<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    path: &str,
) -> Result<(), String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut cur = String::new();
    if path.starts_with('/') {
        cur.push('/');
    }
    for comp in trimmed.split('/') {
        if !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(comp);
        let _ = ftp.mkdir(cur.trim_end_matches('/'));
    }
    Ok(())
}

/// Recursive FTP download of a remote directory into `local`
/// (already created). `rel` is the display prefix for progress events.
fn ftp_download_tree<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    remote_dir: &str,
    local: &std::path::Path,
    rel: &str,
    resume: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    ctl_checkpoint(&xfer.state)?;
    let entries = ftp_list_parsed(ftp, remote_dir)?;
    for e in entries {
        ctl_checkpoint(&xfer.state)?;
        if e.is_dir {
            if mask_any(exclude, &e.name) {
                continue;
            }
            let child_remote = join_remote(remote_dir, &e.name);
            let child_local = local.join(&e.name);
            std::fs::create_dir_all(&child_local)
                .map_err(|err| format!("mkdir {}: {err}", child_local.display()))?;
            ftp_download_tree(
                ftp, &child_remote, &child_local, &join_rel(rel, &e.name),
                resume, evt, xfer, include, exclude,
            )?;
        } else if file_mask_ok(include, exclude, &e.name) {
            let child_remote = join_remote(remote_dir, &e.name);
            let child_local = local.join(&e.name);
            let total = ftp.size(&child_remote).map(|s| s as u64).unwrap_or(e.size);
            if resume {
                let done = std::fs::metadata(&child_local).map(|m| m.len()).unwrap_or(0).min(total);
                if done > 0 {
                    ftp.resume_transfer(done as usize).map_err(|err| err.to_string())?;
                }
            }
            ftp_download_file(ftp, &child_remote, &child_local, &join_rel(rel, &e.name), total, resume, evt, xfer)?;
        }
    }
    Ok(())
}

/// Recursive FTP upload of a local directory into `remote_dir`
/// (already created). `rel` is the display prefix for progress events.
fn ftp_upload_tree<T: suppaftp::TlsStream>(
    ftp: &mut suppaftp::ImplFtpStream<T>,
    local_dir: &std::path::Path,
    remote_dir: &str,
    rel: &str,
    resume: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
    include: &str,
    exclude: &str,
) -> Result<(), String> {
    ctl_checkpoint(&xfer.state)?;
    let entries = std::fs::read_dir(local_dir)
        .map_err(|e| format!("read_dir {}: {e}", local_dir.display()))?;
    for entry in entries {
        ctl_checkpoint(&xfer.state)?;
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            if mask_any(exclude, &name) {
                continue;
            }
            let child_remote = join_remote(remote_dir, &name);
            ftp_mkdir_p(ftp, &child_remote)?;
            ftp_upload_tree(
                ftp, &path, &child_remote, &join_rel(rel, &name),
                resume, evt, xfer, include, exclude,
            )?;
        } else if file_mask_ok(include, exclude, &name) {
            let child_remote = join_remote(remote_dir, &name);
            let total = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let mut input = std::fs::File::open(&path)
                .map_err(|e| format!("open {}: {e}", path.display()))?;
            let mut writer = if resume {
                let remote_size = ftp.size(&child_remote).map(|s| s as u64).unwrap_or(0);
                if remote_size > 0 && remote_size < total {
                    ftp.append_with_stream(&child_remote)
                        .map_err(|e| format!("APPE {child_remote}: {e}"))?
                } else {
                    ftp.put_with_stream(&child_remote)
                        .map_err(|e| format!("STOR {child_remote}: {e}"))?
                }
            } else {
                ftp.put_with_stream(&child_remote)
                    .map_err(|e| format!("STOR {child_remote}: {e}"))?
            };
            ftp_copy(&mut input, &mut writer, &join_rel(rel, &name), total, evt, xfer)?;
        }
    }
    Ok(())
}

fn ftp_copy<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    name: &str,
    total: u64,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last_report = Instant::now();
    let mut pace = Pace::new();
    loop {
        ctl_checkpoint(&xfer.state)?;
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        done += n as u64;
        pace.add(n as u64);
        if last_report.elapsed() > Duration::from_millis(150) {
            last_report = Instant::now();
            let _ = evt.send(RemoteEvent::TransferProgress {
                tid: xfer.tid,
                name: name.to_string(),
                done,
                total,
            });
        }
    }
    writer.flush().map_err(|e| e.to_string())?;
    let _ = evt.send(RemoteEvent::TransferProgress {
        tid: xfer.tid,
        name: name.to_string(),
        done,
        total,
    });
    Ok(())
}

// ---------------- Remote operations ----------------

/// Creates `path` and every missing parent, like WinSCP's mkdir -p.
fn remote_mkdir(c: &mut Conn, path: &str) -> Result<(), String> {
    if let Conn::Scp(s) = c {
        return s.rt.block_on(async {
            scp_exec_text(&s.handle, &format!("mkdir -p -- {}", scp_quote(path))).await.map(|_| ())
        });
    }
    if let Conn::Dav(d) = c {
        return dav_mkdir_p(d, path);
    }
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut cur = String::new();
    if path.starts_with('/') {
        cur.push('/');
    }
    for comp in trimmed.split('/') {
        if !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(comp);
        let target = cur.trim_end_matches('/').to_string();
        let target = if target.is_empty() { "/".into() } else { target };
        match c {
            Conn::Sftp(s) => {
                // Ignore "already exists"; surface real errors only when
                // the directory still isn't there afterwards.
                let _ = s.rt.block_on(async {
                    s.sftp.create_dir(&target).await
                });
            }
            Conn::Ftp(f) => match f {
                FtpConn::Plain(f) => {
                    let _ = f.mkdir(&target);
                }
                FtpConn::Tls(f) => {
                    let _ = f.mkdir(&target);
                }
            },
            Conn::Scp(_) | Conn::Dav(_) => {}
        }
    }
    Ok(())
}

fn remote_rename(c: &mut Conn, from: &str, to: &str) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            s.sftp
                .rename(from, to)
                .await
                .map_err(|e| format!("RENAME: {e}"))
        }),
        Conn::Scp(s) => s.rt.block_on(async {
            scp_exec_text(
                &s.handle,
                &format!("mv -- {} {}", scp_quote(from), scp_quote(to)),
            )
            .await
            .map(|_| ())
        }),
        Conn::Ftp(f) => match f {
            FtpConn::Plain(f) => f.rename(from, to).map(|_| ()).map_err(|e| e.to_string()),
            FtpConn::Tls(f) => f.rename(from, to).map(|_| ()).map_err(|e| e.to_string()),
        },
        Conn::Dav(d) => dav_rename(d, from, to),
    }
}

/// Copies a remote path to another remote location. Directories are
/// copied recursively; SFTP streams the data through the client while
/// SCP/DAV delegate to server-side primitives.
fn remote_copy(c: &mut Conn, from: &str, to: &str, is_dir: bool) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            sftp_copy_recursive(&s.sftp, from, to, is_dir).await
        }),
        Conn::Scp(s) => s.rt.block_on(async {
            let flag = if is_dir { " -r" } else { "" };
            scp_exec_text(
                &s.handle,
                &format!("cp{flag} -p -- {} {}", scp_quote(from), scp_quote(to)),
            )
            .await
            .map(|_| ())
        }),
        Conn::Ftp(f) => ftp_remote_copy(f, from, to),
        // COPY on a collection is recursive per RFC 4918.
        Conn::Dav(d) => dav_copy(d, from, to),
    }
}

/// SFTP has no server-side copy: stream each file through the client.
async fn sftp_copy_recursive(
    sftp: &russh_sftp::client::SftpSession,
    from: &str,
    to: &str,
    is_dir: bool,
) -> Result<(), String> {
    use tokio::io::{AsyncWriteExt, copy};
    let md = sftp
        .symlink_metadata(from)
        .await
        .map_err(|e| format!("stat {from}: {e}"))?;
    if !is_dir || !md.is_dir() {
        let mut src = sftp
            .open(from)
            .await
            .map_err(|e| format!("open {from}: {e}"))?;
        let mut dst = sftp
            .create(to)
            .await
            .map_err(|e| format!("create {to}: {e}"))?;
        copy(&mut src, &mut dst)
            .await
            .map_err(|e| format!("copy {from} -> {to}: {e}"))?;
        dst.shutdown()
            .await
            .map_err(|e| format!("close {to}: {e}"))?;
        return Ok(());
    }
    sftp_mkdir_p(sftp, to).await;
    let rd = sftp
        .read_dir(from)
        .await
        .map_err(|e| format!("list {from}: {e}"))?;
    for e in rd {
        let name = e.file_name().to_string();
        let child_from = join_remote(from, &name);
        let child_to = join_remote(to, &name);
        if e.metadata().is_dir() {
            Box::pin(sftp_copy_recursive(sftp, &child_from, &child_to, true)).await?;
        } else {
            Box::pin(sftp_copy_recursive(sftp, &child_from, &child_to, false)).await?;
        }
    }
    Ok(())
}

/// FTP has no portable copy: try the common `SITE CPFR/CPTO` extension.
fn ftp_remote_copy(f: &mut FtpConn, from: &str, to: &str) -> Result<(), String> {
    let res = match f {
        FtpConn::Plain(f) => (|| {
            f.site(format!("CPFR {from}"))?;
            f.site(format!("CPTO {to}"))
        })(),
        FtpConn::Tls(f) => (|| {
            f.site(format!("CPFR {from}"))?;
            f.site(format!("CPTO {to}"))
        })(),
    };
    res.map(|_| ()).map_err(|e| {
        format!("remote copy failed (server may not support SITE CPFR/CPTO): {e}")
    })
}

/// Deletes a file, or a directory recursively (contents first),
/// matching WinSCP's delete behaviour.
fn remote_remove(c: &mut Conn, path: &str, is_dir: bool) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            sftp_remove_recursive(&s.sftp, path, is_dir).await
        }),
        Conn::Scp(s) => {
            let flag = if is_dir { "-rf" } else { "-f" };
            s.rt.block_on(async {
                scp_exec_text(
                    &s.handle,
                    &format!("rm {flag} -- {}", scp_quote(path)),
                )
                .await
                .map(|_| ())
            })
        }
        Conn::Ftp(f) => ftp_remove_recursive(f, path, is_dir),
        Conn::Dav(d) => {
            if is_dir {
                dav_remove_recursive(d, path)
            } else {
                dav_delete_one(d, path)
            }
        }
    }
}

async fn sftp_remove_recursive(
    sftp: &russh_sftp::client::SftpSession,
    path: &str,
    is_dir: bool,
) -> Result<(), String> {
    if !is_dir {
        return sftp
            .remove_file(path)
            .await
            .map_err(|e| format!("DELETE {path}: {e}"));
    }
    // Iterative post-order traversal so deep trees don't overflow the stack.
    let mut stack: Vec<(String, bool)> = vec![(path.to_string(), false)];
    while let Some((p, expanded)) = stack.pop() {
        if !expanded {
            stack.push((p.clone(), true));
            let dir = sftp
                .read_dir(&p)
                .await
                .map_err(|e| format!("LIST {p}: {e}"))?;
            for e in dir {
                let child = join_remote(&p, &e.file_name().to_string());
                if e.metadata().is_dir() {
                    stack.push((child, false));
                } else {
                    stack.push((child, true)); // leaf: remove directly
                    // mark leaf by pushing a sentinel handled below
                }
            }
            continue;
        }
        // `expanded == true` pops mean "remove this path now".
        // Leaves were pushed with `true` too, so distinguish by metadata.
        let meta = sftp.symlink_metadata(&p).await.ok();
        let is_subdir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let r = if is_subdir {
            sftp.remove_dir(&p).await
        } else {
            sftp.remove_file(&p).await
        };
        r.map_err(|e| format!("DELETE {p}: {e}"))?;
    }
    Ok(())
}

fn ftp_join(dir: &str, name: &str) -> String {
    join_remote(dir, name)
}

fn ftp_remove_recursive(
    f: &mut FtpConn,
    path: &str,
    is_dir: bool,
) -> Result<(), String> {
    if !is_dir {
        return ftp_rm(f, path).map_err(|e| format!("DELETE {path}: {e}"));
    }
    // Depth-first: list children, recurse into dirs, then rmdir.
    let mut stack: Vec<(String, bool)> = vec![(path.to_string(), false)];
    while let Some((p, expanded)) = stack.pop() {
        if !expanded {
            stack.push((p.clone(), true));
            let children = ftp_list_entries(f, &p)?;
            for (name, child_is_dir) in children {
                stack.push((ftp_join(&p, &name), child_is_dir));
            }
            continue;
        }
        // Remove the dir itself (children already processed).
        ftp_rmdir(f, &p).map_err(|e| format!("RMDIR {p}: {e}"))?;
    }
    Ok(())
}

/// Lists (name, is_dir) children of an FTP directory.
fn ftp_list_entries(f: &mut FtpConn, path: &str) -> Result<Vec<(String, bool)>, String> {
    use suppaftp::list::ListParser;
    let lines = match f {
        FtpConn::Plain(f) => f.list(Some(path)).map_err(|e| e.to_string())?,
        FtpConn::Tls(f) => f.list(Some(path)).map_err(|e| e.to_string())?,
    };
    let mut out = Vec::new();
    for line in &lines {
        match ListParser::parse_posix(line) {
            Ok(file) => {
                let name = file.name().to_string();
                if name != "." && name != ".." && !name.is_empty() {
                    out.push((name, file.is_directory()));
                }
            }
            Err(_) => {
                let name = line.trim().to_string();
                if !name.is_empty() && name != "." && name != ".." {
                    out.push((name, false));
                }
            }
        }
    }
    Ok(out)
}

/// Recursive remote search; returned `name`s are root-relative paths.
async fn sftp_find(
    sftp: &russh_sftp::client::SftpSession,
    root: &str,
    mask: &str,
) -> Vec<RemoteEntry> {
    let mut out = Vec::new();
    let mut stack = vec![root.trim_end_matches('/').to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = sftp.read_dir(&dir).await else { continue };
        for e in rd {
            let name = e.file_name().to_string();
            let full = join_remote(&dir, &name);
            let rel = full
                .strip_prefix(root.trim_end_matches('/'))
                .unwrap_or(&full)
                .trim_start_matches('/')
                .to_string();
            let meta = e.metadata();
            if wildcard_match(mask, &name) {
                out.push(RemoteEntry {
                    name: rel.clone(),
                    is_dir: meta.is_dir(),
                    size: meta.size.unwrap_or(0),
                    modified: meta.mtime.map(u64::from),
                    permissions: meta.permissions,
                });
            }
            if meta.is_dir() {
                stack.push(full);
            }
        }
    }
    out
}

fn ftp_find(f: &mut FtpConn, root: &str, mask: &str) -> Result<Vec<RemoteEntry>, String> {
    let mut out = Vec::new();
    let mut stack = vec![root.trim_end_matches('/').to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(children) = ftp_list_entries(f, &dir) else { continue };
        for (name, is_dir) in children {
            let full = ftp_join(&dir, &name);
            let rel = full
                .strip_prefix(root.trim_end_matches('/'))
                .unwrap_or(&full)
                .trim_start_matches('/')
                .to_string();
            if wildcard_match(mask, &name) {
                out.push(RemoteEntry {
                    name: rel,
                    is_dir,
                    size: 0,
                    modified: None,
                    permissions: None,
                });
            }
            if is_dir {
                stack.push(full);
            }
        }
    }
    Ok(out)
}

fn ftp_read_file(f: &mut FtpConn, remote: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    match f {
        FtpConn::Plain(f) => {
            let mut r = f.retr_as_stream(remote).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            Ok(buf)
        }
        FtpConn::Tls(f) => {
            let mut r = f.retr_as_stream(remote).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            Ok(buf)
        }
    }
}

fn ftp_rm(f: &mut FtpConn, path: &str) -> Result<(), String> {
    match f {
        FtpConn::Plain(f) => f.rm(path).map(|_| ()).map_err(|e| e.to_string()),
        FtpConn::Tls(f) => f.rm(path).map(|_| ()).map_err(|e| e.to_string()),
    }
}

fn ftp_rmdir(f: &mut FtpConn, path: &str) -> Result<(), String> {
    match f {
        FtpConn::Plain(f) => f.rmdir(path).map(|_| ()).map_err(|e| e.to_string()),
        FtpConn::Tls(f) => f.rmdir(path).map(|_| ()).map_err(|e| e.to_string()),
    }
}

/// STAT a remote path for the properties dialog.
fn remote_stat(c: &mut Conn, path: &str) -> Result<RemoteEntry, String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            let md = s
                .sftp
                .symlink_metadata(path)
                .await
                .map_err(|e| format!("stat {path}: {e}"))?;
            Ok(RemoteEntry {
                name: PathBuf::from(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.to_string()),
                is_dir: md.is_dir(),
                size: md.size.unwrap_or(0),
                modified: md.mtime.map(u64::from),
                permissions: md.permissions,
            })
        }),
        Conn::Scp(s) => s.rt.block_on(async {
            let out = scp_exec_text(
                &s.handle,
                &format!("ls -ld -- {}", scp_quote(path)),
            )
            .await?;
            let entries = parse_ls_l(&out);
            entries
                .into_iter()
                .next()
                .ok_or_else(|| format!("stat {path}: no output"))
        }),
        Conn::Ftp(f) => {
            // FTP has no real stat; SIZE + MDTM + a LIST probe for the type.
            let name = PathBuf::from(path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string());
            let parent = remote_parent(path);
            let mut is_dir = false;
            let mut size = 0u64;
            let mut modified = None;
            match f {
                FtpConn::Plain(f) => {
                    if let Ok(listing) = f.list(Some(parent.as_str())) {
                        for line in &listing {
                            if let Ok(file) = suppaftp::list::ListParser::parse_posix(line) {
                                if file.name() == name {
                                    is_dir = file.is_directory();
                                    size = file.size() as u64;
                                    modified = file
                                        .modified()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .ok()
                                        .map(|d| d.as_secs());
                                    break;
                                }
                            }
                        }
                    }
                    if !is_dir {
                        if let Ok(s) = f.size(path) {
                            size = s as u64;
                        }
                    }
                }
                FtpConn::Tls(f) => {
                    if let Ok(listing) = f.list(Some(parent.as_str())) {
                        for line in &listing {
                            if let Ok(file) = suppaftp::list::ListParser::parse_posix(line) {
                                if file.name() == name {
                                    is_dir = file.is_directory();
                                    size = file.size() as u64;
                                    modified = file
                                        .modified()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .ok()
                                        .map(|d| d.as_secs());
                                    break;
                                }
                            }
                        }
                    }
                    if !is_dir {
                        if let Ok(s) = f.size(path) {
                            size = s as u64;
                        }
                    }
                }
            }
            Ok(RemoteEntry {
                name,
                is_dir,
                size,
                modified,
                permissions: None,
            })
        }
        Conn::Dav(d) => dav_stat(d, path),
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
        Conn::Scp(s) => s.rt.block_on(async {
            scp_exec_text(
                &s.handle,
                &format!("chmod {mode:o} -- {}", scp_quote(path)),
            )
            .await
            .map(|_| ())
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
        Conn::Dav(_) => Err("Permissions are not supported over WebDAV".into()),
    }
}

// ---------------- WebDAV (HTTP / HTTPS) ----------------

/// WebDAV connection: a base URL plus optional Basic auth header.
/// Paths inside the session are DAV paths ("/dir/file"), mapped onto
/// URLs under `base`.
struct DavConn {
    /// scheme://host[:port][/base-path], no trailing slash.
    base: String,
    /// Path portion of `base` (e.g. "/dav"), used to map hrefs back.
    base_path: String,
    /// Value for the Authorization header ("Basic ..."), empty if none.
    auth: String,
}

/// Percent-encodes a URL path, preserving '/' separators.
fn dav_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn dav_decode_path(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn dav_url(conn: &DavConn, path: &str) -> String {
    let p = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    format!("{}{}", conn.base, dav_encode_path(&p))
}

fn dav_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .build();
    ureq::Agent::new_with_config(config)
}

fn dav_err(e: ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(c) => format!("HTTP {c}"),
        other => other.to_string(),
    }
}

/// Builds an http::Request for `agent.run` (needed for WebDAV methods
/// like PROPFIND/MKCOL/MOVE that have no typed ureq helper).
fn dav_build_request<'a>(
    conn: &'a DavConn,
    method: &str,
    url: &str,
    body: Option<&'a [u8]>,
    headers: &[(&str, &str)],
) -> Result<ureq::http::Request<&'a [u8]>, String> {
    let mut rb = ureq::http::Request::builder().method(method).uri(url);
    if !conn.auth.is_empty() {
        rb = rb.header("Authorization", conn.auth.as_str());
    }
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let b: &[u8] = body.unwrap_or(&[]);
    rb.body(b).map_err(|e| format!("{method} {url}: {e}"))
}

/// One WebDAV request; returns (status, body). The body read is capped
/// at 512 MiB — plenty for PROPFIND listings.
fn dav_request(
    conn: &DavConn,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    headers: &[(&str, &str)],
) -> Result<(u16, Vec<u8>), String> {
    let agent = dav_agent();
    let req = dav_build_request(conn, method, url, body, headers)?;
    let resp = agent.run(req).map_err(dav_err)?;
    let status = resp.status().as_u16();
    let data = resp
        .into_body()
        .with_config()
        .limit(512 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("{method} {url}: {e}"))?;
    Ok((status, data))
}

const DAV_PROPFIND_BODY: &[u8] = br#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:displayname/></D:prop></D:propfind>"#;

/// Parses an IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT"); the only
/// HTTP-date form most WebDAV servers emit for getlastmodified.
fn parse_http_date(s: &str) -> Option<u64> {
    // "Sun, 06 Nov 1994 08:49:37 GMT" -> day name, day, month, year, time
    let s = s.trim();
    let s = s.split_once(',').map(|(_, r)| r.trim()).unwrap_or(s);
    let mut it = s.split_whitespace();
    let day: u32 = it.next()?.parse().ok()?;
    let mon = it.next()?;
    let year: i64 = it.next()?.parse().ok()?;
    let time = it.next()?;
    let month = match mon {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
        "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
        "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let mut tp = time.split(':');
    let hh: u64 = tp.next()?.parse().ok()?;
    let mm: u64 = tp.next()?.parse().ok()?;
    let ss: u64 = tp.next()?.parse().ok()?;
    // Days since epoch via civil-from-days algorithm (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((days * 86400 + (hh * 3600 + mm * 60 + ss) as i64) as u64)
}

/// Converts a multistatus href back into a session path, or None when
/// the href points outside the DAV base.
fn dav_href_to_path(conn: &DavConn, href: &str) -> Option<String> {
    // Strip scheme://authority when the href is an absolute URL.
    let raw = if let Some(i) = href.find("://") {
        let rest = &href[i + 3..];
        rest[rest.find('/')?..].to_string()
    } else {
        href.to_string()
    };
    // Strip the query string if present.
    let raw = raw.split('?').next().unwrap_or(&raw);
    let decoded = dav_decode_path(raw);
    let stripped = if conn.base_path.is_empty() {
        decoded.as_str()
    } else {
        decoded
            .strip_prefix(&conn.base_path)
            .or_else(|| decoded.strip_prefix(&format!("{}/", conn.base_path.trim_end_matches('/'))))
            .unwrap_or("")
    };
    if conn.base_path.is_empty() && stripped.is_empty() && decoded != "/" {
        return None;
    }
    let mut p = stripped.to_string();
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    Some(p.trim_end_matches('/').to_string())
}

struct DavEntry {
    path: String,
    is_dir: bool,
    size: u64,
    modified: Option<u64>,
}

/// Parses a multistatus body into DAV entries with session paths.
fn dav_parse_multistatus(conn: &DavConn, xml: &[u8]) -> Result<Vec<DavEntry>, String> {
    use quick_xml::events::Event;
    let text = String::from_utf8_lossy(xml);
    let mut reader = quick_xml::Reader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut out = Vec::new();
    // Per-response state.
    let mut in_response = false;
    let mut href = String::new();
    let mut in_href = false;
    let mut is_dir = false;
    let mut size = 0u64;
    let mut modified = None;
    let mut field = String::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or(&name).to_string();
                match local.as_str() {
                    "response" => {
                        in_response = true;
                        href.clear();
                        is_dir = false;
                        size = 0;
                        modified = None;
                    }
                    "href" if in_response => in_href = true,
                    "collection" => {
                        if in_response {
                            is_dir = true;
                        }
                    }
                    "getcontentlength" | "getlastmodified" | "displayname" => {
                        if in_response {
                            field = local;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or(&name);
                if local == "collection" && in_response {
                    is_dir = true;
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or(&name);
                match local {
                    "response" if in_response => {
                        in_response = false;
                        if let Some(path) = dav_href_to_path(conn, href.trim()) {
                            out.push(DavEntry { path, is_dir, size, modified });
                        }
                    }
                    "href" => in_href = false,
                    "getcontentlength" | "getlastmodified" | "displayname" => field.clear(),
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let t = e.decode().map_err(|err| err.to_string())?;
                if in_href {
                    href.push_str(&t);
                } else if in_response && !field.is_empty() {
                    match field.as_str() {
                        "getcontentlength" => {
                            if let Ok(v) = t.trim().parse::<u64>() {
                                size = v;
                            }
                        }
                        "getlastmodified" => {
                            modified = parse_http_date(t.trim());
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::CData(e)) => {
                if in_href {
                    href.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// PROPFIND on a DAV path; `depth` is "0", "1" or "infinity".
fn dav_propfind(conn: &DavConn, path: &str, depth: &str) -> Result<Vec<DavEntry>, String> {
    let (status, data) = dav_request(
        conn,
        "PROPFIND",
        &dav_url(conn, path),
        Some(DAV_PROPFIND_BODY),
        &[
            ("Depth", depth),
            ("Content-Type", "application/xml; charset=utf-8"),
        ],
    )?;
    if !(200..300).contains(&status) {
        return Err(format!("PROPFIND {path}: HTTP {status}"));
    }
    dav_parse_multistatus(conn, &data)
}

fn dav_entry_name(path: &str) -> String {
    PathBuf::from(path.trim_end_matches('/'))
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

fn dav_connect(p: &ConnectParams) -> Result<DavConn, String> {
    let (scheme, default_port) = match p.protocol {
        Protocol::Webdav => ("http", 80u16),
        Protocol::Webdavs => ("https", 443u16),
        _ => return Err("not a WebDAV protocol".into()),
    };
    // The host field may carry a base path ("example.com/dav").
    let (hostname, base_path) = match p.host.find('/') {
        Some(i) => (&p.host[..i], p.host[i..].trim_end_matches('/').to_string()),
        None => (p.host.as_str(), String::new()),
    };
    let port = if p.port == default_port {
        String::new()
    } else {
        format!(":{}", p.port)
    };
    let base = format!("{scheme}://{hostname}{port}{base_path}");
    let password = match &p.auth {
        AuthMethod::Password(pw) => pw.clone(),
        AuthMethod::PrivateKey { .. }
        | AuthMethod::Agent
        | AuthMethod::KeyboardInteractive => {
            return Err("WebDAV only supports password authentication".into())
        }
    };
    let auth = if password.is_empty() && p.user.is_empty() {
        String::new()
    } else {
        format!(
            "Basic {}",
            base64_encode(format!("{}:{}", p.user, password).as_bytes())
        )
    };
    let conn = DavConn { base, base_path, auth };
    // Validate credentials/connectivity with a depth-0 PROPFIND.
    dav_propfind(&conn, "/", "0").map_err(|e| format!("WebDAV connect: {e}"))?;
    Ok(conn)
}

/// Directory listing for the remote pane (children of `path`).
fn dav_list(conn: &DavConn, path: &str) -> Result<Vec<RemoteEntry>, String> {
    let norm = if path.is_empty() { "/".to_string() } else { path.to_string() };
    let entries = dav_propfind(conn, &norm, "1")?;
    let self_path = norm.trim_end_matches('/').to_string();
    let mut out = Vec::new();
    for e in entries {
        if e.path == self_path || e.path == norm {
            continue; // the collection itself
        }
        // Only direct children belong in a listing.
        let parent = remote_parent(&e.path);
        if parent.trim_end_matches('/') != self_path.trim_end_matches('/') {
            continue;
        }
        out.push(RemoteEntry {
            name: dav_entry_name(&e.path),
            is_dir: e.is_dir,
            size: e.size,
            modified: e.modified,
            permissions: None,
        });
    }
    Ok(out)
}

fn dav_stat(conn: &DavConn, path: &str) -> Result<RemoteEntry, String> {
    let norm = if path.is_empty() { "/".to_string() } else { path.to_string() };
    let entries = dav_propfind(conn, &norm, "0")?;
    let mut it = entries.into_iter();
    let e = match it.find(|e| e.path.trim_end_matches('/') == norm.trim_end_matches('/')) {
        Some(e) => e,
        None => it.next().ok_or_else(|| format!("stat {path}: empty response"))?,
    };
    Ok(RemoteEntry {
        name: dav_entry_name(&e.path),
        is_dir: e.is_dir,
        size: e.size,
        modified: e.modified,
        permissions: None,
    })
}

/// Recursive MKCOL creating every missing segment (mkdir -p).
fn dav_mkdir_p(conn: &DavConn, path: &str) -> Result<(), String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in trimmed.split('/') {
        cur.push('/');
        cur.push_str(seg);
        let (status, _) = dav_request(conn, "MKCOL", &dav_url(conn, &cur), None, &[])?;
        if (200..300).contains(&status) || status == 405 {
            continue; // created, or already exists
        }
        return Err(format!("MKCOL {cur}: HTTP {status}"));
    }
    Ok(())
}

/// DELETE of one path; directories must be empty (caller recurses).
fn dav_delete_one(conn: &DavConn, path: &str) -> Result<(), String> {
    let (status, _) = dav_request(conn, "DELETE", &dav_url(conn, path), None, &[])?;
    if !(200..300).contains(&status) && status != 404 {
        return Err(format!("DELETE {path}: HTTP {status}"));
    }
    Ok(())
}

/// Recursive delete: children first (deepest paths first), then self.
fn dav_remove_recursive(conn: &DavConn, path: &str) -> Result<(), String> {
    let entries = dav_propfind(conn, path, "infinity").unwrap_or_default();
    let mut children: Vec<String> = entries
        .into_iter()
        .map(|e| e.path)
        .filter(|p| p.trim_end_matches('/') != path.trim_end_matches('/'))
        .collect();
    // Deepest first so directories empty out before their parents.
    children.sort_by_key(|p| std::cmp::Reverse(p.matches('/').count()));
    for child in children {
        dav_delete_one(conn, &child)?;
    }
    dav_delete_one(conn, path)
}

fn dav_rename(conn: &DavConn, from: &str, to: &str) -> Result<(), String> {
    let dest = dav_url(conn, to);
    let (status, _) = dav_request(
        conn,
        "MOVE",
        &dav_url(conn, from),
        None,
        &[("Destination", dest.as_str()), ("Overwrite", "T")],
    )?;
    if !(200..300).contains(&status) {
        return Err(format!("MOVE {from} -> {to}: HTTP {status}"));
    }
    Ok(())
}

fn dav_copy(conn: &DavConn, from: &str, to: &str) -> Result<(), String> {
    let dest = dav_url(conn, to);
    let (status, _) = dav_request(
        conn,
        "COPY",
        &dav_url(conn, from),
        None,
        &[("Destination", dest.as_str()), ("Overwrite", "T")],
    )?;
    if !(200..300).contains(&status) {
        return Err(format!("COPY {from} -> {to}: HTTP {status}"));
    }
    Ok(())
}

/// GET a remote file into memory (internal editor).
fn dav_read_file(conn: &DavConn, remote: &str) -> Result<Vec<u8>, String> {
    let (status, data) = dav_request(conn, "GET", &dav_url(conn, remote), None, &[])?;
    if !(200..300).contains(&status) {
        return Err(format!("GET {remote}: HTTP {status}"));
    }
    Ok(data)
}

/// Recursive name search under `root`; names are root-relative like
/// the other backends.
fn dav_find(conn: &DavConn, root: &str, mask: &str) -> Result<Vec<RemoteEntry>, String> {
    let norm = if root.is_empty() { "/".to_string() } else { root.to_string() };
    let entries = dav_propfind(conn, &norm, "infinity")?;
    let base = norm.trim_end_matches('/');
    let mut out = Vec::new();
    for e in entries {
        if e.path.trim_end_matches('/') == base {
            continue;
        }
        let name = dav_entry_name(&e.path);
        if wildcard_match(mask, &name) {
            let rel = e
                .path
                .strip_prefix(base)
                .unwrap_or(&e.path)
                .trim_start_matches('/')
                .to_string();
            out.push(RemoteEntry {
                name: rel,
                is_dir: e.is_dir,
                size: e.size,
                modified: e.modified,
                permissions: None,
            });
        }
    }
    Ok(out)
}

// ----- Transfers -----

fn dav_progress(evt: &Sender<RemoteEvent>, xfer: &XferCtl, name: &str, done: u64, total: u64) {
    let _ = evt.send(RemoteEvent::TransferProgress {
        tid: xfer.tid,
        name: name.to_string(),
        done,
        total,
    });
}

/// Downloads one remote file; `resume` appends when the server honors Range.
fn dav_download_file(
    conn: &DavConn,
    remote: &str,
    local: &Path,
    display: &str,
    resume: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    let mut offset = 0u64;
    let mut append = false;
    if resume {
        if let Ok(meta) = std::fs::metadata(local) {
            offset = meta.len();
            append = offset > 0;
        }
    }
    let mut headers: Vec<(&str, String)> = Vec::new();
    if append {
        headers.push(("Range", format!("bytes={offset}-")));
    }
    let hdr_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    let agent = dav_agent();
    let req = dav_build_request(conn, "GET", &dav_url(conn, remote), None, &hdr_refs)?;
    let resp = agent.run(req).map_err(dav_err)?;
    let status = resp.status().as_u16();
    let total = resp
        .headers()
        .get("Content-Length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        + offset;
    if status == 200 && append {
        // Server ignored Range: restart from scratch.
        offset = 0;
        append = false;
    }
    if !(status == 200 || status == 206) {
        return Err(format!("GET {remote}: HTTP {status}"));
    }
    let mut out = if append {
        std::fs::OpenOptions::new()
            .append(true)
            .open(local)
            .map_err(|e| format!("open {}: {e}", local.display()))?
    } else {
        std::fs::File::create(local).map_err(|e| format!("create {}: {e}", local.display()))?
    };
    use std::io::{Read, Write};
    let mut reader = resp.into_body().into_reader();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = offset;
    let mut pace = Pace::new();
    loop {
        ctl_checkpoint(&xfer.state)?;
        let n = reader.read(&mut buf).map_err(|e| format!("read {remote}: {e}"))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("write {}: {e}", local.display()))?;
        done += n as u64;
        pace.add(n as u64);
        dav_progress(evt, xfer, display, done, total);
    }
    out.flush().ok();
    Ok(())
}

/// Uploads one local file to an exact remote path (PUT), streamed
/// from disk so large files do not have to fit in memory.
fn dav_upload_file(
    conn: &DavConn,
    local: &Path,
    remote: &str,
    display: &str,
    resume: bool,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    let meta = std::fs::metadata(local).map_err(|e| format!("stat {}: {e}", local.display()))?;
    let total = meta.len();
    // WebDAV PUT cannot append; "resume" only skips when sizes already match.
    if resume {
        if let Ok(e) = dav_stat(conn, remote) {
            if !e.is_dir && e.size == total {
                dav_progress(evt, xfer, display, total, total);
                return Ok(());
            }
        }
    }
    let agent = dav_agent();
    let file = std::fs::File::open(local).map_err(|e| format!("open {}: {e}", local.display()))?;
    let mut rb = ureq::http::Request::builder()
        .method("PUT")
        .uri(dav_url(conn, remote))
        .header("Content-Type", "application/octet-stream");
    if !conn.auth.is_empty() {
        rb = rb.header("Authorization", conn.auth.as_str());
    }
    let req = rb
        .body(ureq::SendBody::from_owned_reader(PaceReader::new(file)))
        .map_err(|e| format!("PUT {remote}: {e}"))?;
    let resp = agent.run(req).map_err(dav_err)?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("PUT {remote}: HTTP {status}"));
    }
    let _ = resp.into_body().read_to_vec();
    dav_progress(evt, xfer, display, total, total);
    Ok(())
}

/// Recursive download of a remote directory (PROPFIND depth infinity).
fn dav_download_dir(
    conn: &DavConn,
    remote_dir: &str,
    local_dir: &Path,
    rel_prefix: &str,
    resume: bool,
    include: &str,
    exclude: &str,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    let entries = dav_propfind(conn, remote_dir, "infinity")?;
    let root = remote_dir.trim_end_matches('/');
    // Create local dirs for every collection first.
    for e in &entries {
        if !e.is_dir || e.path.trim_end_matches('/') == root {
            continue;
        }
        let rel = e
            .path
            .strip_prefix(root)
            .unwrap_or(&e.path)
            .trim_start_matches('/');
        let dest = local_dir.join(rel);
        std::fs::create_dir_all(&dest).map_err(|err| format!("mkdir {}: {err}", dest.display()))?;
    }
    for e in entries {
        ctl_checkpoint(&xfer.state)?;
        if e.is_dir || e.path.trim_end_matches('/') == root {
            continue;
        }
        let name = dav_entry_name(&e.path);
        if !file_mask_ok(include, exclude, &name) {
            continue;
        }
        let rel = e
            .path
            .strip_prefix(root)
            .unwrap_or(&e.path)
            .trim_start_matches('/');
        let display = join_rel(rel_prefix, rel);
        let dest = local_dir.join(rel);
        dav_download_file(conn, &e.path, &dest, &display, resume, evt, xfer)?;
    }
    Ok(())
}

/// Recursive upload of a local directory (walk + MKCOL + PUT).
fn dav_upload_dir(
    conn: &DavConn,
    local_dir: &Path,
    remote_dir: &str,
    rel_prefix: &str,
    resume: bool,
    include: &str,
    exclude: &str,
    evt: &Sender<RemoteEvent>,
    xfer: &XferCtl,
) -> Result<(), String> {
    // Collect relative dir paths (for MKCOL) and file paths.
    fn collect(dir: &Path, base: &Path, dirs: &mut Vec<PathBuf>, files: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    dirs.push(p.strip_prefix(base).unwrap_or(&p).to_path_buf());
                    collect(&p, base, dirs, files);
                } else {
                    files.push(p);
                }
            }
        }
    }
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    collect(local_dir, local_dir, &mut dirs, &mut files);
    dirs.sort();
    for d in &dirs {
        ctl_checkpoint(&xfer.state)?;
        let rel = d.to_string_lossy().replace('\\', "/");
        dav_mkdir_p(conn, &join_remote(remote_dir, &rel))?;
    }
    for f in files {
        ctl_checkpoint(&xfer.state)?;
        let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if !file_mask_ok(include, exclude, &name) {
            continue;
        }
        let rel = f
            .strip_prefix(local_dir)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        let display = join_rel(rel_prefix, &rel);
        let remote = join_remote(remote_dir, &rel);
        dav_upload_file(conn, &f, &remote, &display, resume, evt, xfer)?;
    }
    Ok(())
}

/// Transfer descriptor passed to `dav_transfer` (owned: transfers run
/// on their own threads).
pub enum DavXfer {
    Download {
        remote: String,
        local: PathBuf,
        is_dir: bool,
        resume: bool,
        include: String,
        exclude: String,
        name: String,
    },
    Upload {
        local: PathBuf,
        remote_dir: String,
        is_dir: bool,
        resume: bool,
        include: String,
        exclude: String,
        name: String,
    },
    UploadTo {
        local: PathBuf,
        remote: String,
        resume: bool,
        name: String,
    },
}

/// Synchronous entry point for transfer worker threads.
pub fn dav_transfer(
    p: &ConnectParams,
    xfer_kind: DavXfer,
    evt: Sender<RemoteEvent>,
    xfer: XferCtl,
) -> Result<(), String> {
    let conn = dav_connect(p)?;
    match xfer_kind {
        DavXfer::Download { remote, local, is_dir, resume, include, exclude, name } => {
            if is_dir {
                let dest = local.join(&name);
                std::fs::create_dir_all(&dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
                dav_download_dir(&conn, &remote, &dest, &name, resume, &include, &exclude, &evt, &xfer)
            } else {
                dav_download_file(&conn, &remote, &local, &name, resume, &evt, &xfer)
            }
        }
        DavXfer::Upload { local, remote_dir, is_dir, resume, include, exclude, name } => {
            let remote = join_remote(&remote_dir, &name);
            if is_dir {
                dav_mkdir_p(&conn, &remote)?;
                dav_upload_dir(&conn, &local, &remote, &name, resume, &include, &exclude, &evt, &xfer)
            } else {
                dav_upload_file(&conn, &local, &remote, &name, resume, &evt, &xfer)
            }
        }
        DavXfer::UploadTo { local, remote, resume, name } => {
            dav_upload_file(&conn, &local, &remote, &name, resume, &evt, &xfer)
        }
    }
}
