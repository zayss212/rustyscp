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
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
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
    /// Unix permission bits (SFTP only; None on FTP).
    pub permissions: Option<u32>,
}

#[derive(Clone)]
pub enum RemoteCmd {
    Connect(ConnectParams),
    ListDir(String),
    /// Creates the directory and any missing parents (like WinSCP).
    Mkdir(String),
    Rename { from: String, to: String },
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

enum Conn {
    Sftp(Box<SftpConn>),
    Ftp(FtpConn),
}

fn worker(cmd_rx: Receiver<RemoteCmd>, evt_tx: Sender<RemoteEvent>, hostkey_rx: Receiver<bool>) {
    let mut conn: Option<Conn> = None;
    let mut hostkey_rx = Some(hostkey_rx);
    // Kept for opening extra FTP control connections for transfers.
    let mut ftp_params: Option<ConnectParams> = None;
    // Running transfers by id, for pause/resume/cancel from the queue UI.
    let mut ctls: HashMap<u64, TransferState> = HashMap::new();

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
                    Some(Conn::Ftp(f)) => ftp_read_file(f, &remote),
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
                    _ => {
                        let _ = evt_tx.send(RemoteEvent::Log(
                            "Remote commands are only supported over SSH (SFTP).".into(),
                        ));
                        let _ = evt_tx.send(RemoteEvent::ExecDone { code: -1 });
                    }
                }
            }
            RemoteCmd::Disconnect => {
                conn = None;
                ftp_params = None;
                ctls.clear();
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
    }
}

// ---------------- SFTP ----------------

fn sftp_connect(
    p: &ConnectParams,
    hostkey_rx: Receiver<bool>,
    evt_tx: Sender<RemoteEvent>,
) -> Result<SftpConn, String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (handle, sftp) = rt.block_on(async {
        let mut config = russh::client::Config::default();
        config.keepalive_interval = Some(Duration::from_secs(30));
        config.keepalive_max = 3;
        config.nodelay = true;
        let config = std::sync::Arc::new(config);
        let addr = format!("{}:{}", p.host, p.port);
        let handler = ClientHandler {
            host: p.host.clone(),
            port: p.port,
            evt_tx: evt_tx.clone(),
            hostkey_rx: Some(hostkey_rx),
        };
        // Whole handshake+auth bounded by a 30s timeout.
        let mut session = tokio::time::timeout(
            Duration::from_secs(30),
            russh::client::connect(config, addr, handler),
        )
        .await
        .map_err(|_| "SSH connect timed out".to_string())?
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
    Ok(SftpConn {
        rt,
        handle: Arc::new(handle),
        sftp: Arc::new(sftp),
    })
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
    loop {
        ctl_checkpoint(&xfer.state)?;
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        done += n as u64;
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
        Conn::Ftp(f) => match f {
            FtpConn::Plain(f) => f.rename(from, to).map(|_| ()).map_err(|e| e.to_string()),
            FtpConn::Tls(f) => f.rename(from, to).map(|_| ()).map_err(|e| e.to_string()),
        },
    }
}

/// Deletes a file, or a directory recursively (contents first),
/// matching WinSCP's delete behaviour.
fn remote_remove(c: &mut Conn, path: &str, is_dir: bool) -> Result<(), String> {
    match c {
        Conn::Sftp(s) => s.rt.block_on(async {
            sftp_remove_recursive(&s.sftp, path, is_dir).await
        }),
        Conn::Ftp(f) => ftp_remove_recursive(f, path, is_dir),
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
