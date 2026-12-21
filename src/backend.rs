// ============================================================
// Remote backends: SSH/SFTP via russh + russh-sftp,
// FTP/FTPS via suppaftp.
//
// Each session owns a worker thread that owns the connection.
// The UI talks to it through command/event channels so the
// GUI thread never blocks on network I/O.
// ============================================================

use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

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

pub struct ConnectParams {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

#[derive(Clone, Debug)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<u64>, // unix timestamp
}

pub enum RemoteCmd {
    Connect(ConnectParams),
    ListDir(String),
    Disconnect,
}

pub enum RemoteEvent {
    Connected { cwd: String, proto: &'static str },
    ConnectFailed(String),
    ListDir {
        path: String,
        result: Result<Vec<RemoteEntry>, String>,
    },
    Log(String),
    Closed,
}

pub struct RemoteHandle {
    pub cmd_tx: Sender<RemoteCmd>,
    pub evt_rx: Receiver<RemoteEvent>,
}

pub fn spawn_remote() -> RemoteHandle {
    let (cmd_tx, cmd_rx) = channel::<RemoteCmd>();
    let (evt_tx, evt_rx) = channel::<RemoteEvent>();
    thread::Builder::new()
        .name("rustyscp-remote".into())
        .spawn(move || worker(cmd_rx, evt_tx))
        .expect("failed to spawn remote worker thread");
    RemoteHandle { cmd_tx, evt_rx }
}

// ---------------- Worker internals ----------------

struct ClientHandler;

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Accept any host key for now; host key pinning comes later.
        Ok(true)
    }
}

type RusshHandle = russh::client::Handle<ClientHandler>;

struct SftpConn {
    rt: tokio::runtime::Runtime,
    // Held only to keep the SSH connection alive for the session lifetime.
    #[allow(dead_code)]
    handle: RusshHandle,
    sftp: russh_sftp::client::SftpSession,
}

enum FtpConn {
    Plain(suppaftp::FtpStream),
    Tls(suppaftp::NativeTlsFtpStream),
}

enum Conn {
    Sftp(Box<SftpConn>),
    Ftp(FtpConn),
}

fn worker(cmd_rx: Receiver<RemoteCmd>, evt_tx: Sender<RemoteEvent>) {
    let mut conn: Option<Conn> = None;

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            RemoteCmd::Connect(params) => {
                if conn.is_some() {
                    let _ = evt_tx.send(RemoteEvent::ConnectFailed(
                        "Already connected".into(),
                    ));
                    continue;
                }
                let _ = evt_tx.send(RemoteEvent::Log(format!(
                    "Connecting via {} to {}:{} ...",
                    params.protocol.label(),
                    params.host,
                    params.port
                )));
                match params.protocol {
                    Protocol::Sftp => {
                        match sftp_connect(&params) {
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
                            Ok(mut f) => {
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
            RemoteCmd::Disconnect => {
                conn = None;
                let _ = evt_tx.send(RemoteEvent::Closed);
            }
        }
    }
}

// ---------------- SFTP ----------------

fn sftp_connect(p: &ConnectParams) -> Result<SftpConn, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (handle, sftp) = rt.block_on(async {
        let config = std::sync::Arc::new(russh::client::Config::default());
        let addr = format!("{}:{}", p.host, p.port);
        let mut session = russh::client::connect(config, addr, ClientHandler)
            .await
            .map_err(|e| format!("SSH connect: {e}"))?;
        let auth = session
            .authenticate_password(&p.user, &p.password)
            .await
            .map_err(|e| format!("auth: {e}"))?;
        if !auth.success() {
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
    Ok(SftpConn { rt, handle, sftp })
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

// ---------------- FTP / FTPS ----------------

fn ftp_connect(p: &ConnectParams) -> Result<FtpConn, suppaftp::FtpError> {
    let addr = format!("{}:{}", p.host, p.port);
    match p.protocol {
        Protocol::Ftps => {
            let ftp = suppaftp::NativeTlsFtpStream::connect(addr)?;
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| suppaftp::FtpError::SecureError(e.to_string()))?;
            let mut ftp = ftp.into_secure(
                suppaftp::NativeTlsConnector::from(connector),
                &p.host,
            )?;
            ftp.login(&p.user, &p.password)?;
            ftp.transfer_type(suppaftp::types::FileType::Binary)?;
            Ok(FtpConn::Tls(ftp))
        }
        _ => {
            let mut ftp = suppaftp::FtpStream::connect(addr)?;
            ftp.login(&p.user, &p.password)?;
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
    let mut unparsed = 0usize;
    for line in &lines {
        match ListParser::parse_posix(line) {
            Ok(f) => entries.push(RemoteEntry {
                name: f.name().to_string(),
                is_dir: f.is_directory(),
                size: f.size() as u64,
                modified: f.modified().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()),
            }),
            Err(_) => {
                // Some servers return bare names — keep them as files.
                unparsed += 1;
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
    let _ = unparsed;
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}
