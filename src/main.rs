mod backend;
mod i18n;
mod site_manager;

use backend::{
    AuthMethod, ConnectParams, HostKeyQuery, Protocol, ProxyKind, ProxyParams, RemoteCmd,
    RemoteEntry, RemoteEvent, RemoteHandle, wildcard_match,
};
use eframe::egui;
use i18n::{Lang, tr, trf};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// ============================================================
// RustySCP - WinSCP reimplementation in Rust / egui
// Faithful WinSCP-style UI: menus, toolbar, session tabs,
// local/remote dual panes, console, status bar.
// ============================================================

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 760.0])
            .with_min_inner_size([900.0, 500.0])
            .with_title("RustySCP"),
        ..Default::default()
    };
    eframe::run_native(
        "RustySCP",
        options,
        Box::new(|_cc| Ok(Box::new(RustyScpApp::new()))),
    )
}

// ---------------- Data model ----------------

#[derive(Clone, Debug)]
struct FileItem {
    name: String,
    is_dir: bool,
    size: u64,
    modified: Option<String>,
    /// Raw unix timestamp for sorting (display uses `modified`).
    sort_ts: Option<u64>,
    /// Unix permission bits (remote items only).
    permissions: Option<u32>,
}

struct Session {
    name: String,
    local_path: PathBuf,
    remote_path: String,
    connected: bool,
    remote: Option<RemoteHandle>,
    remote_proto: String,
    /// Parameters of the active connection (for Generate URL, etc.).
    conn_params: Option<ConnectParams>,
    /// WinSCP-style tab colour, taken from the site definition.
    tab_color: Option<egui::Color32>,
    remote_loading: bool,
    pending_hostkey: Option<HostKeyQuery>,
    /// Pending keyboard-interactive auth prompts.
    pending_ki: Option<KiPrompt>,
    /// Active SSH tunnels reported by the backend.
    tunnels: Vec<backend::TunnelInfo>,
    /// Explorer-mode directory tree nodes keyed by remote path.
    remote_tree: HashMap<String, TreeNode>,
    /// Monotonic id for tree listing requests.
    next_tree_req: u64,
    /// Directory to cd into right after connecting (CLI URL path).
    pending_cd: Option<String>,
    /// Next scheduled liveness probe (RemoteCmd::Alive).
    alive_next: std::time::Instant,
    /// Auto-reconnect: resend Connect once `reconnect_at` is reached.
    reconnect_pending: bool,
    reconnect_at: Option<std::time::Instant>,
    /// The in-flight connect was auto-triggered (retry on failure).
    auto_reconnecting: bool,
    // Left pane = local, right pane = remote
    local_items: Vec<FileItem>,
    remote_items: Vec<FileItem>,
    /// Last STAT result, for the properties dialog.
    last_remote_stat: Option<RemoteEntry>,
}

impl Session {
    fn new(name: &str) -> Self {
        let local_path = PathBuf::from(".");
        let local_items = read_local_dir(&local_path);
        Self {
            name: name.to_string(),
            local_path,
            remote_path: String::new(),
            connected: false,
            remote: None,
            remote_proto: String::new(),
            conn_params: None,
            tab_color: None,
            remote_loading: false,
            pending_hostkey: None,
            pending_ki: None,
            tunnels: Vec::new(),
            remote_tree: HashMap::new(),
            next_tree_req: 1,
            pending_cd: None,
            alive_next: std::time::Instant::now(),
            reconnect_pending: false,
            reconnect_at: None,
            auto_reconnecting: false,
            local_items,
            remote_items: Vec::new(),
            last_remote_stat: None,
        }
    }

    fn refresh_local(&mut self) {
        self.local_items = read_local_dir(&self.local_path);
    }

    fn connect_remote(&mut self, params: ConnectParams) {
        self.remote = Some(backend::spawn_remote());
        self.remote_proto = params.protocol.label().to_string();
        self.conn_params = Some(params.clone());
        self.connected = false;
        self.remote_loading = true;
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::Connect(params));
        }
    }

    /// Drops the current connection and reconnects with the stored
    /// parameters (WinSCP "Reconnect" command).
    fn reconnect(&mut self) {
        let Some(p) = self.conn_params.clone() else {
            return;
        };
        self.disconnect_remote();
        self.connect_remote(p);
    }

    fn disconnect_remote(&mut self) {
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::Disconnect);
        }
        self.remote = None;
        self.connected = false;
        self.remote_items.clear();
        self.remote_path.clear();
        self.conn_params = None;
        self.pending_hostkey = None;
        self.pending_ki = None;
        self.reconnect_pending = false;
        self.reconnect_at = None;
        self.auto_reconnecting = false;
        self.tunnels.clear();
        self.remote_tree.clear();
    }

    fn tunnel_add(&self, local_port: u16, remote_host: &str, remote_port: u16) {
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::AddTunnel {
                local_port,
                remote_host: remote_host.to_string(),
                remote_port,
            });
        }
    }

    fn tunnel_remove(&self, local_port: u16) {
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::RemoveTunnel { local_port });
        }
    }

    fn tunnel_list(&self) {
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::ListTunnels);
        }
    }

    /// Toggles a tree node; expanding an unloaded node requests its
    /// directory listing from the backend.
    fn tree_toggle(&mut self, path: &str) {
        let node = self.remote_tree.entry(path.to_string()).or_insert(TreeNode {
            expanded: false,
            loading: false,
            dirs: Vec::new(),
            req: None,
        });
        node.expanded = !node.expanded;
        if node.expanded && node.dirs.is_empty() && node.req.is_none() {
            node.loading = true;
            let req = self.next_tree_req;
            self.next_tree_req += 1;
            node.req = Some(req);
            if let Some(r) = &self.remote {
                let _ = r.cmd_tx.send(RemoteCmd::TreeList {
                    req,
                    path: path.to_string(),
                });
            }
        }
    }

    /// Applies a TreeListDone reply to the matching tree node.
    fn tree_apply(&mut self, req: u64, path: &str, entries: &[RemoteEntry]) {
        if let Some(node) = self.remote_tree.get_mut(path) {
            if node.req == Some(req) {
                node.dirs = entries
                    .iter()
                    .filter(|e| e.is_dir)
                    .map(|e| e.name.clone())
                    .collect();
                node.dirs.sort_by_key(|n| n.to_lowercase());
                node.loading = false;
                node.req = None;
            }
        }
    }

    fn remote_send(&self, cmd: RemoteCmd) {
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(cmd);
        }
    }

    fn remote_list_dir(&mut self, path: &str) {
        self.remote_path = path.to_string();
        self.remote_loading = true;
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::ListDir(path.to_string()));
        }
    }

    fn remote_connected(&self) -> bool {
        self.remote.is_some() && self.connected
    }

    /// Drain pending events; the app handles them with full state access.
    fn drain_remote_events(&mut self) -> Vec<RemoteEvent> {
        let mut events = Vec::new();
        if let Some(remote) = &self.remote {
            while let Ok(evt) = remote.evt_rx.try_recv() {
                events.push(evt);
            }
        }
        events
    }
}

fn remote_entry_to_item(e: &RemoteEntry) -> FileItem {
    FileItem {
        name: e.name.clone(),
        is_dir: e.is_dir,
        size: e.size,
        modified: e.modified.map(fmt_date),
        sort_ts: e.modified,
        permissions: e.permissions,
    }
}

/// Renders Unix permission bits as `rwxr-xr-x` (WinSCP attributes).
fn fmt_permissions(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        s.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        s.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        s.push(if bits & 0o1 != 0 { 'x' } else { '-' });
    }
    s
}

fn read_local_dir(path: &Path) -> Vec<FileItem> {
    let mut items = Vec::new();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry.metadata().ok();
            let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let size = if is_dir { 0 } else { meta.as_ref().map(|m| m.len()).unwrap_or(0) };
            let sort_ts = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            let modified = sort_ts.map(fmt_date).unwrap_or_default();
            items.push(FileItem { name, is_dir, size, modified: Some(modified), sort_ts, permissions: None });
        }
    }
    items.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    items
}

/// Sorts a file listing: directories first, then by the chosen
/// column (0=name, 1=size, 2=modified, 3=attributes).
fn sort_file_items(items: &mut [FileItem], col: usize, asc: bool) {
    items.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match col {
                1 => a.size.cmp(&b.size),
                2 => a.sort_ts.cmp(&b.sort_ts),
                3 => a.permissions.cmp(&b.permissions),
                _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            };
            if asc { ord } else { ord.reverse() }
        })
    });
}

fn fmt_date(unix: u64) -> String {
    // WinSCP format: DD/MM/YYYY HH:MM
    let days = unix / 86400;
    let secs = unix % 86400;
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    // Approximate civil date conversion (Howard Hinnant algorithm)
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{:02}/{:02}/{:04} {:02}:{:02}", d, mo, y, h, m)
}

fn format_size(size: u64) -> String {
    if size < 1024 {
        format!("{} B", size)
    } else if size < 1024 * 1024 {
        format!("{:.1} KB", size as f64 / 1024.0)
    } else if size < 1024 * 1024 * 1024 {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", size as f64 / (1024.0 * 1024.0 * 1024.0))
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

/// Last path component of a remote ('/'-separated) path.
fn remote_base_name(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_string()
}

/// Recursive filesystem copy used by local-to-local paste.
fn fs_copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    if src.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            fs_copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

fn click_select(selected: &mut Vec<String>, name: &str, ctrl: bool) {
    if ctrl {
        if let Some(pos) = selected.iter().position(|n| n == name) {
            selected.remove(pos);
        } else {
            selected.push(name.to_string());
        }
    } else {
        *selected = vec![name.to_string()];
    }
}

fn remote_parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
    }
}

// ----- Persisted string lists (custom commands, bookmarks) -----

/// Loads `<prefix>.0..N` values; `<prefix>.count` bounds the range so
/// stale keys from older longer lists are ignored.
fn load_named_list(prefix: &str) -> Vec<String> {
    let count: usize = i18n::load_pref(&format!("{prefix}.count"))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    (0..count)
        .filter_map(|i| i18n::load_pref(&format!("{prefix}.{i}")))
        .collect()
}

fn save_named_list(prefix: &str, items: &[String]) {
    i18n::save_pref(&format!("{prefix}.count"), &items.len().to_string());
    for (i, item) in items.iter().enumerate() {
        i18n::save_pref(&format!("{prefix}.{i}"), item);
    }
}

/// Bookmarks are stored as `name|path` pairs under `bookmark.N`.
fn load_bookmarks() -> Vec<(String, String)> {
    load_named_list("bookmark")
        .into_iter()
        .filter_map(|line| {
            line.split_once('|')
                .map(|(n, p)| (n.to_string(), p.to_string()))
        })
        .collect()
}

fn save_bookmarks(bookmarks: &[(String, String)]) {
    let items: Vec<String> = bookmarks
        .iter()
        .map(|(n, p)| format!("{n}|{p}"))
        .collect();
    save_named_list("bookmark", &items);
}

/// Percent-encodes a URL path for Generate URL (keeps '/').
fn url_encode_path(path: &str) -> String {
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

/// Maps a WinSCP-style colour name to an egui colour for tab labels.
fn site_color(name: &str) -> Option<egui::Color32> {
    let c = match name.to_ascii_lowercase().as_str() {
        "red" => egui::Color32::from_rgb(0xC0, 0x39, 0x2B),
        "green" => egui::Color32::from_rgb(0x1E, 0x7A, 0x34),
        "blue" => egui::Color32::from_rgb(0x1D, 0x4E, 0xD8),
        "yellow" => egui::Color32::from_rgb(0xB4, 0x86, 0x0B),
        "purple" => egui::Color32::from_rgb(0x7C, 0x3A, 0xED),
        "orange" => egui::Color32::from_rgb(0xEA, 0x58, 0x0C),
        "teal" => egui::Color32::from_rgb(0x0D, 0x94, 0x88),
        "gray" | "grey" => egui::Color32::from_rgb(0x6B, 0x72, 0x80),
        "pink" => egui::Color32::from_rgb(0xDB, 0x27, 0x7A),
        "brown" => egui::Color32::from_rgb(0x92, 0x4E, 0x0E),
        _ => return None,
    };
    Some(c)
}

/// Parsed `protocol://[user[:pass]@]host[:port]/path` session URL
/// (WinSCP accepts the same format on its command line).
struct SessionUrl {
    proto: Protocol,
    user: String,
    password: Option<String>,
    host: String,
    port: u16,
    path: String,
}

/// Single-quotes a path for `sh -c` (external editor commands).
#[cfg(not(windows))]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn parse_session_url(url: &str) -> Option<SessionUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let proto = match scheme.to_ascii_lowercase().as_str() {
        "sftp" => Protocol::Sftp,
        "scp" => Protocol::Scp,
        "ftp" => Protocol::Ftp,
        "ftps" => Protocol::Ftps,
        "http" => Protocol::Webdav,
        "https" => Protocol::Webdavs,
        _ => return None,
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], format!("/{}", &rest[i + 1..])),
        None => (rest, String::new()),
    };
    let (creds, hostport) = match authority.rsplit_once('@') {
        Some((c, h)) => (Some(c), h),
        None => (None, authority),
    };
    let (user, password) = match creds {
        Some(c) => match c.split_once(':') {
            Some((u, p)) => (u.to_string(), Some(p.to_string())),
            None => (c.to_string(), None),
        },
        None => (String::new(), None),
    };
    // Split host:port — IPv6 literals keep their brackets.
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        match h.split_once(']') {
            Some((h6, tail)) => {
                let port = tail
                    .strip_prefix(':')
                    .and_then(|p| p.parse().ok())
                    .unwrap_or_else(|| proto.default_port());
                (format!("[{h6}]"), port)
            }
            None => (hostport.to_string(), proto.default_port()),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse().unwrap_or_else(|_| proto.default_port()),
            ),
            None => (hostport.to_string(), proto.default_port()),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(SessionUrl {
        proto,
        user,
        password,
        host,
        port,
        path,
    })
}

fn drive_letters() -> Vec<(String, PathBuf)> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for letter in b'C'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", letter as char));
            if root.exists() {
                drives.push((format!("{}:", letter as char), root));
            }
        }
        drives
    }
    #[cfg(not(windows))]
    {
        vec![("/".to_string(), PathBuf::from("/"))]
    }
}

// ---------------- Application ----------------

struct RustyScpApp {
    lang: Lang,
    sessions: Vec<Session>,
    active: usize,
    show_console: bool,
    console_lines: Vec<String>,
    console_input: String,
    local_selected: Vec<String>,
    remote_selected: Vec<String>,
    active_transfers: Vec<ActiveTransfer>,
    /// Recently finished transfers kept for the queue panel (retry/remove).
    finished_transfers: Vec<FinishedTransfer>,
    /// Transfer commands by tid, kept so finished items can be retried.
    queued_cmds: HashMap<u64, RemoteCmd>,
    next_tid: u64,
    // Transfer settings (WinSCP "transfer settings" dialog)
    xfer_dialog: bool,
    xfer_resume: bool,
    xfer_include: String,
    xfer_exclude: String,
    // Preferences dialog (persisted in config.ini)
    prefs_open: bool,
    pref_theme: egui::ThemePreference,
    pref_show_hidden: bool,
    pref_confirm_delete: bool,
    /// WinSCP interface mode: dual-pane commander vs explorer tree.
    pref_explorer: bool,
    /// Session log file path (WinSCP logging); empty = disabled.
    log_file: String,
    op_dialog: Option<OpDialog>,
    path_edit: String,
    remote_edit: String,
    open_session_dialog: bool,
    session_name_input: String,
    host_input: String,
    user_input: String,
    pass_input: String,
    proto_sel: Protocol,
    port_input: String,
    auth_kind: AuthKind,
    key_path_input: String,
    key_pass_input: String,
    proxy_sel: usize,
    proxy_host_input: String,
    proxy_port_input: String,
    proxy_user_input: String,
    proxy_pass_input: String,
    agent_forward_input: bool,
    /// FTP passive mode checkbox (FTP/FTPS sessions only).
    ftp_passive_input: bool,
    /// Synchronized browse: remote directory follows the local one.
    sync_browse: bool,
    /// WinSCP-style clipboard: copied files waiting for a paste.
    clipboard: Option<Clipboard>,
    /// Pane that currently owns the keyboard focus (copy/paste target).
    pane_focus: PaneFocus,
    /// Sort state for the local/remote grids (column + direction).
    local_sort_col: usize,
    local_sort_asc: bool,
    remote_sort_col: usize,
    remote_sort_asc: bool,
    /// SSH tunnel setup dialog state.
    tunnel_dialog: bool,
    tunnel_local: String,
    tunnel_remote_host: String,
    tunnel_remote_port: String,
    /// Seconds between remote directory refreshes (0 = off).
    auto_refresh_secs: u64,
    /// External editor command (WinSCP "Editor" preference).
    external_editor: String,
    /// PuTTY executable path (empty = "putty" on PATH).
    putty_path: String,
    /// Transfer speed limit in KiB/s (0 = unlimited, WinSCP "Limit transfer speed").
    speed_limit_kb: u64,
    last_auto_refresh: std::time::Instant,
    /// Session URL passed on the command line (winscp:// style),
    /// consumed on the first frame.
    cli_url: Option<String>,
    /// Remote path from a CLI session URL, applied on connect.
    cli_remote_path: Option<String>,
    status_message: String,
    // Site Manager
    sites: Vec<site_manager::Site>,
    site_manager_open: bool,
    site_dialog: Option<SiteDialog>,
    /// Index into `sites` picked in the session dialog combo (usize::MAX = none).
    site_pick: usize,
    /// Selected site in the Site Manager tree.
    site_sel: Option<usize>,
    // File operations UI
    find_open: bool,
    find_name_mask: String,
    find_results: Vec<String>,
    find_searching: bool,
    props: Option<PropsDialog>,
    remote_console_open: bool,
    remote_console_lines: Vec<String>,
    /// Generate URL dialog (shows the session URL, copy to clipboard).
    url_dialog: Option<String>,
    /// Custom remote commands (Commands menu), persisted in config.
    custom_cmds: Vec<String>,
    custom_cmds_open: bool,
    custom_cmd_input: String,
    custom_cmd_edit: Option<usize>,
    /// Remote-directory bookmarks (name, path), persisted in config.
    bookmarks: Vec<(String, String)>,
    bookmarks_open: bool,
    bookmark_name_input: String,
    /// Remote-to-remote copy/move dialog.
    remote_copy_dlg: Option<RemoteCopyDlg>,
    /// Pending delete confirmation (local or remote paths).
    confirm_delete: Option<ConfirmDelete>,
    /// Remote path currently being STATted for the properties dialog.
    props_pending: Option<String>,
    // Synchronize dialog
    sync_open: bool,
    sync_local_dir: String,
    sync_remote_dir: String,
    sync_comparing: bool,
    sync_local_entries: Vec<backend::RemoteEntry>,
    sync_remote_entries: Option<Vec<backend::RemoteEntry>>,
    sync_diffs: Vec<SyncDiff>,
    // Internal editor (WinSCP-style)
    editor: Option<EditorState>,
    /// Remote path whose content is being fetched for the editor.
    editor_pending: Option<String>,
    /// Remote file being fetched for the external editor: (session idx,
    /// remote path, temp working copy, display name).
    ext_pending: Option<(usize, String, PathBuf, String)>,
    /// Temp files opened in the external editor; auto-uploaded on change.
    ext_watch: Vec<ExtWatch>,
}

/// A temp file opened in an external editor, watched for modifications.
struct ExtWatch {
    tmp: PathBuf,
    session: usize,
    remote: String,
    last_mtime: Option<std::time::SystemTime>,
}

/// Internal editor state. `remote` is Some((remote_path)) when the file
/// lives on the server — saving uploads it back via a temp local copy.
struct EditorState {
    title: String,
    /// Local file path when editing a local file.
    local_path: Option<PathBuf>,
    /// Remote path + owning session index when editing a remote file.
    remote: Option<(usize, String)>,
    /// Temp file used as the working copy for remote files.
    temp_path: Option<PathBuf>,
    content: String,
    dirty: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncDir {
    Upload,
    Download,
    Identical,
}

struct SyncDiff {
    /// Path relative to the synchronized root ('/'-separated).
    rel: String,
    is_dir: bool,
    size_local: u64,
    size_remote: u64,
    time_local: Option<u64>,
    time_remote: Option<u64>,
    direction: SyncDir,
    selected: bool,
}

struct PropsDialog {
    title: String,
    /// (label, value) rows shown read-only.
    rows: Vec<(String, String)>,
    /// Remote chmod mode as octal string when editable.
    chmod: Option<String>,
    /// Remote path the chmod applies to.
    chmod_path: Option<String>,
}

struct ConfirmDelete {
    remote: bool,
    /// (path, is_dir) pairs — remote paths or local paths.
    paths: Vec<(String, bool)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    Password,
    PrivateKey,
    Agent,
    KeyboardInteractive,
}

/// Pending keyboard-interactive authentication prompts.
struct KiPrompt {
    name: String,
    instructions: String,
    /// (prompt text, echo allowed) pairs.
    prompts: Vec<(String, bool)>,
    answers: Vec<String>,
}

/// One node of the explorer-mode remote directory tree.
struct TreeNode {
    expanded: bool,
    loading: bool,
    /// Child directory names (files are not shown in the tree).
    dirs: Vec<String>,
    /// Pending TreeList request id, if any.
    req: Option<u64>,
}

/// Which pane currently receives copy/paste commands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PaneFocus {
    Local,
    Remote,
}

/// Files copied with Ctrl+C, resolved to absolute locations.
#[derive(Clone)]
enum Clipboard {
    /// Absolute local paths.
    Local(Vec<PathBuf>),
    /// (full remote path, is_dir) pairs.
    Remote(Vec<(String, bool)>),
}

struct ActiveTransfer {
    tid: u64,
    /// Session that owns the transfer (for control commands).
    sess: usize,
    name: String,
    done: u64,
    total: u64,
    paused: bool,
    /// Transfer start time, for the speed display.
    started: std::time::Instant,
}

/// A finished transfer kept in the queue panel; `cmd` can be resent
/// (with resume enabled) by the Retry button.
struct FinishedTransfer {
    tid: u64,
    sess: usize,
    name: String,
    ok: bool,
    err: String,
    cmd: RemoteCmd,
}

#[derive(Clone, Copy)]
enum OpKind {
    Mkdir,
    Rename,
    Chmod,
    /// Create a directory in the local pane.
    LocalMkdir,
}

struct OpDialog {
    kind: OpKind,
    /// Remote path the operation applies to (dir for Mkdir, file for Rename/Chmod).
    path: String,
    input: String,
}

/// Site Manager edit dialog state (new or existing site).
enum SiteAction {
    Login(usize),
    New,
    Edit(usize),
    Duplicate(usize),
    Delete(usize),
    Import,
}

/// Remote-to-remote copy/move dialog state.
struct RemoteCopyDlg {
    /// true = move (rename), false = copy.
    mv: bool,
    /// (full source path, display name, is_dir) for each selected item.
    items: Vec<(String, String, bool)>,
    target_dir: String,
}

struct SiteDialog {
    /// Index into `sites` when editing; None when creating.
    index: Option<usize>,
    name: String,
    folder: String,
    proto_sel: Protocol,
    port_input: String,
    host_input: String,
    user_input: String,
    auth_kind: AuthKind,
    pass_input: String,
    key_path_input: String,
    key_pass_input: String,
    local_dir_input: String,
    desc_input: String,
    color_input: String,
    proxy_kind: String,
    proxy_host_input: String,
    proxy_port_input: String,
    proxy_user_input: String,
    proxy_pass_input: String,
    ftp_passive: bool,
}

impl SiteDialog {
    fn blank(name: &str) -> Self {
        Self {
            index: None,
            name: name.to_string(),
            folder: String::new(),
            proto_sel: Protocol::Sftp,
            port_input: Protocol::Sftp.default_port().to_string(),
            host_input: String::new(),
            user_input: String::new(),
            auth_kind: AuthKind::Password,
            pass_input: String::new(),
            key_path_input: String::new(),
            key_pass_input: String::new(),
            local_dir_input: String::new(),
            desc_input: String::new(),
            color_input: String::new(),
            proxy_kind: String::new(),
            proxy_host_input: String::new(),
            proxy_port_input: "1080".to_string(),
            proxy_user_input: String::new(),
            proxy_pass_input: String::new(),
            ftp_passive: true,
        }
    }

    fn from_site(index: usize, site: &site_manager::Site) -> Self {
        Self {
            index: Some(index),
            name: site.name.clone(),
            folder: site.folder.clone(),
            proto_sel: site.protocol,
            port_input: site.port.to_string(),
            host_input: site.host.clone(),
            user_input: site.user.clone(),
            auth_kind: match site.auth {
                site_manager::SiteAuth::Password => AuthKind::Password,
                site_manager::SiteAuth::PrivateKey => AuthKind::PrivateKey,
                site_manager::SiteAuth::Agent => AuthKind::Agent,
                site_manager::SiteAuth::KeyboardInteractive => AuthKind::KeyboardInteractive,
            },
            pass_input: site.password.clone().unwrap_or_default(),
            key_path_input: site.key_path.clone(),
            key_pass_input: site.key_passphrase.clone().unwrap_or_default(),
            local_dir_input: site.local_dir.clone(),
            desc_input: site.description.clone(),
            color_input: site.color.clone(),
            proxy_kind: site.proxy_kind.clone(),
            proxy_host_input: site.proxy_host.clone(),
            proxy_port_input: site.proxy_port.to_string(),
            proxy_user_input: site.proxy_user.clone(),
            proxy_pass_input: site.proxy_password.clone().unwrap_or_default(),
            ftp_passive: site.ftp_passive,
        }
    }

    fn to_site(&self) -> site_manager::Site {
        site_manager::Site {
            name: self.name.trim().to_string(),
            folder: self.folder.trim().replace('\\', "/"),
            protocol: self.proto_sel,
            host: self.host_input.trim().to_string(),
            port: self.port_input.trim().parse().unwrap_or_else(|_| self.proto_sel.default_port()),
            user: self.user_input.trim().to_string(),
            auth: match self.auth_kind {
                AuthKind::Password => site_manager::SiteAuth::Password,
                AuthKind::PrivateKey => site_manager::SiteAuth::PrivateKey,
                AuthKind::Agent => site_manager::SiteAuth::Agent,
                AuthKind::KeyboardInteractive => site_manager::SiteAuth::KeyboardInteractive,
            },
            password: if self.pass_input.is_empty() { None } else { Some(self.pass_input.clone()) },
            key_path: self.key_path_input.trim().to_string(),
            key_passphrase: if self.key_pass_input.is_empty() { None } else { Some(self.key_pass_input.clone()) },
            local_dir: self.local_dir_input.trim().to_string(),
            description: self.desc_input.trim().to_string(),
            color: self.color_input.trim().to_string(),
            proxy_kind: self.proxy_kind.clone(),
            proxy_host: self.proxy_host_input.trim().to_string(),
            proxy_port: self
                .proxy_port_input
                .trim()
                .parse()
                .unwrap_or(1080),
            proxy_user: self.proxy_user_input.trim().to_string(),
            proxy_password: if self.proxy_pass_input.is_empty() {
                None
            } else {
                Some(self.proxy_pass_input.clone())
            },
            ftp_passive: self.ftp_passive,
        }
    }
}

impl RustyScpApp {
    fn new() -> Self {
        let lang = i18n::load_lang();
        let s = Session::new(&tr(lang, "general.session_local"));
        let speed_limit_kb = i18n::load_pref("SpeedLimitKBs")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0u64);
        backend::set_speed_limit(speed_limit_kb.saturating_mul(1024));
        Self {
            lang,
            sessions: vec![s],
            active: 0,
            show_console: false,
            console_lines: vec![tr(lang, "general.console_banner")],
            console_input: String::new(),
            local_selected: Vec::new(),
            remote_selected: Vec::new(),
            active_transfers: Vec::new(),
            finished_transfers: Vec::new(),
            queued_cmds: HashMap::new(),
            next_tid: 1,
            xfer_dialog: false,
            xfer_resume: i18n::load_pref("XferResume").as_deref() != Some("0"),
            xfer_include: i18n::load_pref("XferInclude").unwrap_or_default(),
            xfer_exclude: i18n::load_pref("XferExclude").unwrap_or_default(),
            prefs_open: false,
            pref_theme: match i18n::load_pref("Theme").as_deref() {
                Some("dark") => egui::ThemePreference::Dark,
                Some("light") => egui::ThemePreference::Light,
                _ => egui::ThemePreference::System,
            },
            pref_show_hidden: i18n::load_pref("ShowHidden").as_deref() != Some("0"),
            pref_confirm_delete: i18n::load_pref("ConfirmDelete").as_deref() != Some("0"),
            pref_explorer: i18n::load_pref("InterfaceMode").as_deref() == Some("explorer"),
            log_file: i18n::load_pref("LogFile").unwrap_or_default(),
            op_dialog: None,
            path_edit: String::new(),
            remote_edit: String::new(),
            open_session_dialog: false,
            session_name_input: String::new(),
            host_input: String::new(),
            user_input: String::new(),
            pass_input: String::new(),
            proto_sel: Protocol::Sftp,
            port_input: Protocol::Sftp.default_port().to_string(),
            auth_kind: AuthKind::Password,
            key_path_input: String::new(),
            key_pass_input: String::new(),
            proxy_sel: 0,
            proxy_host_input: String::new(),
            proxy_port_input: "1080".to_string(),
            proxy_user_input: String::new(),
            proxy_pass_input: String::new(),
            agent_forward_input: false,
            ftp_passive_input: true,
            sync_browse: i18n::load_pref("SyncBrowse").as_deref() == Some("1"),
            clipboard: None,
            pane_focus: PaneFocus::Remote,
            local_sort_col: 0,
            local_sort_asc: true,
            remote_sort_col: 0,
            remote_sort_asc: true,
            tunnel_dialog: false,
            tunnel_local: String::new(),
            tunnel_remote_host: String::new(),
            tunnel_remote_port: String::new(),
            auto_refresh_secs: i18n::load_pref("AutoRefreshSecs")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            external_editor: i18n::load_pref("ExternalEditor").unwrap_or_default(),
            putty_path: i18n::load_pref("PuttyPath").unwrap_or_default(),
            speed_limit_kb,
            last_auto_refresh: std::time::Instant::now(),
            cli_url: std::env::args().nth(1),
            cli_remote_path: None,
            status_message: tr(lang, "general.status_ready"),
            sites: site_manager::load_sites(),
            site_manager_open: false,
            site_dialog: None,
            site_pick: usize::MAX,
            site_sel: None,
            find_open: false,
            find_name_mask: String::from("*"),
            find_results: Vec::new(),
            find_searching: false,
            props: None,
            remote_console_open: false,
            remote_console_lines: Vec::new(),
            url_dialog: None,
            custom_cmds: load_named_list("customcmd"),
            custom_cmds_open: false,
            custom_cmd_input: String::new(),
            custom_cmd_edit: None,
            bookmarks: load_bookmarks(),
            bookmarks_open: false,
            bookmark_name_input: String::new(),
            remote_copy_dlg: None,
            confirm_delete: None,
            props_pending: None,
            sync_open: false,
            sync_local_dir: String::new(),
            sync_remote_dir: String::new(),
            sync_comparing: false,
            sync_local_entries: Vec::new(),
            sync_remote_entries: None,
            sync_diffs: Vec::new(),
            editor: None,
            editor_pending: None,
            ext_pending: None,
            ext_watch: Vec::new(),
        }
    }

    fn poll_remote_events(&mut self) {
        for i in 0..self.sessions.len() {
            let events = self.sessions[i].drain_remote_events();
            for evt in events {
                match evt {
                    RemoteEvent::Connected { cwd, proto } => {
                        let name = self.sessions[i].name.clone();
                        {
                            let s = &mut self.sessions[i];
                            s.connected = true;
                            s.remote_loading = false;
                            s.remote_proto = proto.to_string();
                            s.remote_path = cwd;
                            s.remote_items.clear();
                            s.pending_hostkey = None;
                            s.reconnect_pending = false;
                            s.reconnect_at = None;
                            s.auto_reconnecting = false;
                            if let Some(cd) = s.pending_cd.take() {
                                s.remote_path = cd;
                            }
                        }
                        self.log(self.tf("log.connected", &[("proto", &proto), ("name", &name)]));
                        let p = self.sessions[i].remote_path.clone();
                        self.sessions[i].remote_list_dir(&p);
                    }
                    RemoteEvent::ConnectFailed(err) => {
                        self.sessions[i].remote_loading = false;
                        if self.sessions[i].auto_reconnecting {
                            // Auto-reconnect failed: retry with backoff.
                            self.sessions[i].reconnect_pending = true;
                            self.sessions[i].reconnect_at = Some(
                                std::time::Instant::now()
                                    + std::time::Duration::from_secs(15),
                            );
                            self.log(self.tf("log.reconnect_retry", &[("err", &err)]));
                        } else {
                            self.sessions[i].disconnect_remote();
                            self.log(self.tf("log.conn_failed", &[("err", &err)]));
                        }
                    }
                    RemoteEvent::Alive(alive) => {
                        if !alive
                            && self.sessions[i].conn_params.is_some()
                            && !self.sessions[i].reconnect_pending
                        {
                            let name = self.sessions[i].name.clone();
                            {
                                let s = &mut self.sessions[i];
                                s.connected = false;
                                s.reconnect_pending = true;
                                s.auto_reconnecting = true;
                                s.reconnect_at = Some(
                                    std::time::Instant::now()
                                        + std::time::Duration::from_secs(5),
                                );
                            }
                            self.log(self.tf(
                                "log.conn_lost_reconnecting",
                                &[("name", &name)],
                            ));
                        }
                    }
                    RemoteEvent::ListDir { path, result } => {
                        self.sessions[i].remote_loading = false;
                        match result {
                            Ok(entries) => {
                                self.sessions[i].remote_items =
                                    entries.iter().map(remote_entry_to_item).collect();
                                if !path.is_empty() {
                                    self.sessions[i].remote_path = path;
                                }
                            }
                            Err(err) => self.log(self.tf("log.list_failed", &[("err", &err)])),
                        }
                    }
                    RemoteEvent::HostKeyQuery(q) => {
                        self.sessions[i].pending_hostkey = Some(q);
                    }
                    RemoteEvent::KiPrompt { name, instructions, prompts } => {
                        self.sessions[i].pending_ki = Some(KiPrompt {
                            name,
                            instructions,
                            prompts,
                            answers: Vec::new(),
                        });
                    }
                    RemoteEvent::Tunnels(list) => {
                        self.sessions[i].tunnels = list;
                    }
                    RemoteEvent::TreeListDone { req, path, result } => match result {
                        Ok(entries) => self.sessions[i].tree_apply(req, &path, &entries),
                        Err(err) => {
                            if let Some(node) =
                                self.sessions[i].remote_tree.get_mut(&path)
                            {
                                if node.req == Some(req) {
                                    node.loading = false;
                                    node.req = None;
                                }
                            }
                            self.log(self.tf("log.list_failed", &[("err", &err)]));
                        }
                    },
                    RemoteEvent::OpDone { description, result } => {
                        match result {
                            Ok(()) => {
                                self.log(self.tf("log.op_ok", &[("description", &description)]));
                                // Refresh the listing after a successful op.
                                let p = self.sessions[i].remote_path.clone();
                                if !p.is_empty() {
                                    self.sessions[i].remote_list_dir(&p);
                                }
                            }
                            Err(err) => self.log(self.tf("log.op_err", &[("description", &description), ("err", &err)])),
                        }
                    }
                    RemoteEvent::TransferProgress { tid, name, done, total } => {
                        if let Some(t) =
                            self.active_transfers.iter_mut().find(|t| t.tid == tid)
                        {
                            t.name = name;
                            t.done = done;
                            t.total = total;
                        } else {
                            self.active_transfers.push(ActiveTransfer {
                                tid,
                                sess: self.active,
                                name,
                                done,
                                total,
                                paused: false,
                                started: std::time::Instant::now(),
                            });
                        }
                    }
                    RemoteEvent::TransferDone { tid, name, result } => {
                        // Internal ops (editor save) use tid 0: log only.
                        if tid == 0 {
                            match result {
                                Ok(()) => self.log(self.tf("log.transfer_done", &[("name", &name)])),
                                Err(err) => self.log(self.tf("log.transfer_failed", &[("name", &name), ("err", &err)])),
                            }
                            self.active_transfers.retain(|t| t.tid != tid);
                            continue;
                        }
                        let sess = self
                            .active_transfers
                            .iter()
                            .find(|t| t.tid == tid)
                            .map(|t| t.sess)
                            .unwrap_or(self.active);
                        self.active_transfers.retain(|t| t.tid != tid);
                        let cmd = self
                            .queued_cmds
                            .remove(&tid)
                            .unwrap_or(RemoteCmd::Disconnect);
                        match result {
                            Ok(()) => {
                                self.log(self.tf("log.transfer_done", &[("name", &name)]));
                                self.finished_transfers.push(FinishedTransfer {
                                    tid, sess, name: name.clone(), ok: true,
                                    err: String::new(), cmd,
                                });
                            }
                            Err(err) => {
                                self.log(self.tf("log.transfer_failed", &[("name", &name), ("err", &err)]));
                                self.finished_transfers.push(FinishedTransfer {
                                    tid, sess, name: name.clone(), ok: false,
                                    err: err.clone(), cmd,
                                });
                            }
                        }
                        if self.finished_transfers.len() > 100 {
                            self.finished_transfers.remove(0);
                        }
                    }
                    RemoteEvent::Log(msg) => self.log(msg),
                    RemoteEvent::Stat { path, result } => {
                        match result {
                            Ok(entry) => {
                                // Open the properties dialog if this STAT was
                                // requested via F9.
                                if self.props_pending.as_deref() == Some(path.as_str()) {
                                    self.props_pending = None;
                                    self.open_props_remote(&path, &entry);
                                } else {
                                    self.sessions[i].last_remote_stat = Some(entry);
                                }
                            }
                            Err(err) => {
                                self.props_pending = None;
                                self.log(format!("STAT {path}: {err}"));
                            }
                        }
                    }
                    RemoteEvent::ExecOut { text, stderr } => {
                        // Stream remote command output into the remote console.
                        if !text.is_empty() {
                            self.remote_console_lines.push(text);
                            if self.remote_console_lines.len() > 2000 {
                                let excess = self.remote_console_lines.len() - 2000;
                                self.remote_console_lines.drain(..excess);
                            }
                        }
                        let _ = stderr;
                    }
                    RemoteEvent::ExecDone { code } => {
                        self.remote_console_lines
                            .push(self.tf("console.exec_done", &[("code", &code.to_string())]));
                        self.log(self.tf("console.exec_done", &[("code", &code.to_string())]));
                    }
                    RemoteEvent::FindDone { tag, entries } => {
                        if tag == 1 {
                            // Synchronize comparison result.
                            self.sync_remote_entries = Some(entries);
                            self.compute_sync_diffs();
                        } else {
                            for e in entries {
                                self.find_results.push(e.name);
                            }
                            self.find_results.sort();
                            self.find_results.dedup();
                        }
                    }
                    RemoteEvent::FileContent { remote, result } => {
                        if self.ext_pending.as_ref().map(|e| &e.1) == Some(&remote) {
                            let (sess_idx, _, tmp, name) =
                                self.ext_pending.take().unwrap();
                            match &result {
                                Ok(bytes) => {
                                    if let Some(dir) = tmp.parent() {
                                        let _ = std::fs::create_dir_all(dir);
                                    }
                                    if std::fs::write(&tmp, &bytes).is_ok() {
                                        match self.spawn_editor(&tmp) {
                                            Ok(()) => {
                                                let mtime = std::fs::metadata(&tmp)
                                                    .and_then(|m| m.modified())
                                                    .ok();
                                                self.ext_watch.push(ExtWatch {
                                                    tmp: tmp.clone(),
                                                    session: sess_idx,
                                                    remote: remote.clone(),
                                                    last_mtime: mtime,
                                                });
                                                self.log(self.tf(
                                                    "log.ext_editor_opened",
                                                    &[("name", &name)],
                                                ));
                                            }
                                            Err(err) => self.log(format!(
                                                "{}: {err}",
                                                self.t("log.ext_editor_failed")
                                            )),
                                        }
                                    }
                                }
                                Err(err) => self.log(format!("Read {remote}: {err}")),
                            }
                        }
                        if self.editor_pending.as_deref() == Some(remote.as_str()) {
                            self.editor_pending = None;
                            match result {
                                Ok(bytes) => {
                                    let content = String::from_utf8_lossy(&bytes).to_string();
                                    let name = remote
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or(&remote)
                                        .to_string();
                                    self.editor = Some(EditorState {
                                        title: name,
                                        local_path: None,
                                        remote: Some((self.active, remote.clone())),
                                        temp_path: None,
                                        content,
                                        dirty: false,
                                    });
                                }
                                Err(err) => self.log(format!("Read {remote}: {err}")),
                            }
                        }
                    }
                    RemoteEvent::Closed => {
                        self.sessions[i].disconnect_remote();
                    }
                }
            }
        }
    }
}

impl eframe::App for RustyScpApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui.ctx().set_theme(self.pref_theme);
        if let Some(url) = self.cli_url.take() {
            self.open_cli_url(&url);
        }
        self.poll_remote_events();
        self.poll_external_editors();
        // Liveness probes + auto-reconnect for dropped sessions.
        {
            let now = std::time::Instant::now();
            for i in 0..self.sessions.len() {
                if self.sessions[i].remote_connected()
                    && self.sessions[i].conn_params.is_some()
                    && now >= self.sessions[i].alive_next
                {
                    self.sessions[i].alive_next = now + std::time::Duration::from_secs(10);
                    self.sessions[i].remote_send(RemoteCmd::Alive);
                }
                if self.sessions[i].reconnect_pending
                    && self.sessions[i]
                        .reconnect_at
                        .map(|t| now >= t)
                        .unwrap_or(false)
                {
                    if let Some(p) = self.sessions[i].conn_params.clone() {
                        self.sessions[i].reconnect_pending = false;
                        self.sessions[i].reconnect_at = None;
                        self.sessions[i].auto_reconnecting = true;
                        self.sessions[i].remote_loading = true;
                        self.sessions[i].remote_send(RemoteCmd::Connect(p));
                    }
                }
            }
        }
        // "Keep remote directory up to date": periodic re-listing.
        if self.auto_refresh_secs > 0
            && self.last_auto_refresh.elapsed()
                >= std::time::Duration::from_secs(self.auto_refresh_secs)
        {
            self.last_auto_refresh = std::time::Instant::now();
            for i in 0..self.sessions.len() {
                if self.sessions[i].remote_connected()
                    && !self.sessions[i].remote_path.is_empty()
                {
                    let p = self.sessions[i].remote_path.clone();
                    self.sessions[i].remote_list_dir(&p);
                }
            }
        }
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
        self.keyboard_shortcuts(ui);
        self.menu_bar(ui);
        self.toolbar(ui);
        self.session_tabs(ui);
        egui::Panel::top("path_bars").show(ui, |ui| {
            ui.add_space(4.0);
            self.path_bars(ui);
            ui.add_space(4.0);
        });
        egui::Panel::top("drives_bar").show(ui, |ui| {
            self.drives_bar(ui);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            self.file_panes(ui);
        });
        if !self.active_transfers.is_empty() || !self.finished_transfers.is_empty() {
            egui::Panel::bottom("transfers").show(ui, |ui| {
                self.transfers_panel(ui);
            });
        }
        if self.show_console {
            egui::Panel::bottom("console").show(ui, |ui| {
                self.console_panel(ui);
            });
        }
        if self.remote_console_open {
            egui::Panel::bottom("remote_console").show(ui, |ui| {
                self.remote_console_panel(ui);
            });
        }
        egui::Panel::bottom("status").show(ui, |ui| {
            self.status_bar(ui);
        });
        self.dialogs(ui.ctx());
    }
}

impl RustyScpApp {
    // ----- Menu bar (WinSCP-style) -----
    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("menu").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button(&self.t("menu.file"), |ui| {
                    if ui.button(&self.t("file_menu.new_session")).clicked() {
                        self.open_session_dialog = true;
                        ui.close();
                    }
                    if ui.button(&self.t("file_menu.duplicate_tab")).clicked() {
                        let src = &self.sessions[self.active];
                        let mut clone = Session::new(&format!("{} (copie)", src.name));
                        clone.local_path = src.local_path.clone();
                        clone.local_items = src.local_items.clone();
                        self.sessions.push(clone);
                        self.active = self.sessions.len() - 1;
                        ui.close();
                    }
                    if ui.button(&self.t("file_menu.close_tab")).clicked() {
                        if self.sessions.len() > 1 {
                            self.sessions[self.active].disconnect_remote();
                            self.sessions.remove(self.active);
                            self.active = self.active.min(self.sessions.len() - 1);
                        }
                        ui.close();
                    }
                    ui.separator();
                    if ui.button(&self.t("file_menu.quit")).clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button(&self.t("menu.commands"), |ui| {
                    if ui.button(&self.t("commands_menu.refresh")).clicked() {
                        self.sessions[self.active].refresh_local();
                        self.log(self.t("log.refresh_local"));
                        ui.close();
                    }
                    if ui.button(&self.t("commands_menu.rename")).clicked() {
                        self.log(self.t("log.rename_stub"));
                        ui.close();
                    }
                    if ui.button(&self.t("commands_menu.find")).clicked() {
                        self.find_open = true;
                        ui.close();
                    }
                    let rc_label = self.t("commands_menu.remote_console");
                    if ui
                        .checkbox(&mut self.remote_console_open, rc_label)
                        .clicked()
                    {
                        ui.close();
                    }
                    if ui.button(&self.t("commands_menu.synchronize")).clicked() {
                        self.open_sync_dialog();
                        ui.close();
                    }
                    let sync_label = self.t("commands_menu.sync_browse");
                    if ui.checkbox(&mut self.sync_browse, sync_label).changed() {
                        i18n::save_pref("SyncBrowse", if self.sync_browse { "1" } else { "0" });
                        ui.close();
                    }
                    if ui.button(&self.t("xfer.settings")).clicked() {
                        self.xfer_dialog = true;
                        ui.close();
                    }
                    ui.separator();
                    let connected = self.sessions[self.active].remote_connected();
                    if ui
                        .add_enabled(connected, egui::Button::new(self.t("commands_menu.generate_url")))
                        .clicked()
                    {
                        self.url_dialog = self.session_url();
                        ui.close();
                    }
                    if ui.button(&self.t("commands_menu.bookmarks")).clicked() {
                        self.bookmarks_open = true;
                        ui.close();
                    }
                    if ui.button(&self.t("commands_menu.custom_commands")).clicked() {
                        self.custom_cmds_open = true;
                        ui.close();
                    }
                    let mut copy_kind = None;
                    if ui
                        .add_enabled(connected, egui::Button::new(self.t("commands_menu.copy_remote")))
                        .clicked()
                    {
                        copy_kind = Some(false);
                    }
                    if ui
                        .add_enabled(connected, egui::Button::new(self.t("commands_menu.move_remote")))
                        .clicked()
                    {
                        copy_kind = Some(true);
                    }
                    if let Some(mv) = copy_kind {
                        self.open_remote_copy_dialog(mv);
                        ui.close();
                    }
                    if ui
                        .add_enabled(connected, egui::Button::new(self.t("commands_menu.tunnel")))
                        .clicked()
                    {
                        self.tunnel_dialog = true;
                        self.sessions[self.active].tunnel_list();
                        ui.close();
                    }
                    let ssh_conn = self.sessions[self.active]
                        .conn_params
                        .as_ref()
                        .map(|p| matches!(p.protocol, Protocol::Sftp | Protocol::Scp))
                        .unwrap_or(false);
                    if ui
                        .add_enabled(ssh_conn, egui::Button::new(self.t("commands_menu.open_putty")))
                        .clicked()
                    {
                        let active = self.active;
                        self.open_in_putty(active);
                        ui.close();
                    }
                    let has_sel = !self.remote_selected.is_empty()
                        || !self.local_selected.is_empty();
                    if ui
                        .add_enabled(has_sel, egui::Button::new(self.t("commands_menu.external_editor")))
                        .clicked()
                    {
                        let active = self.active;
                        self.open_external_editor(active);
                        ui.close();
                    }
                    if !self.custom_cmds.is_empty() {
                        ui.separator();
                        let cmds = self.custom_cmds.clone();
                        for cmd in cmds {
                            if ui.button(&cmd).clicked() {
                                let cmd = cmd.clone();
                                self.run_custom_command(&cmd);
                                ui.close();
                            }
                        }
                    }
                    ui.separator();
                    let console_label = self.t("commands_menu.console");
                    let checked = ui.checkbox(&mut self.show_console, console_label).clicked();
                    if checked {
                        ui.close();
                    }
                });
                ui.menu_button(&self.t("menu.session"), |ui| {
                    if ui.button(&self.t("session_menu.reopen")).clicked() {
                        self.open_session_dialog = true;
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            self.sessions[self.active].conn_params.is_some(),
                            egui::Button::new(self.t("session_menu.reconnect")),
                        )
                        .clicked()
                    {
                        let active = self.active;
                        self.sessions[active].reconnect();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button(&self.t("session_menu.site_manager")).clicked() {
                        self.site_manager_open = true;
                        ui.close();
                    }
                    if ui.button(&self.t("session_menu.import_sites")).clicked() {
                        ui.close();
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("WinSCP.ini", &["ini"])
                            .pick_file()
                        {
                            match site_manager::import_winscp_ini(&path) {
                                Ok(imported) => {
                                    let n = imported.len();
                                    site_manager::merge_sites(&mut self.sites, imported);
                                    site_manager::save_sites(&self.sites);
                                    self.log(self.tf("log.sites_imported", &[("n", &n.to_string()), ("path", &path.display().to_string())]));
                                }
                                Err(err) => self.log(format!("Import failed: {err}")),
                            }
                        }
                    }
                    ui.separator();
                    if ui.button(&self.t("session_menu.save_workspace")).clicked() {
                        self.save_workspace();
                        ui.close();
                    }
                    if ui.button(&self.t("session_menu.open_workspace")).clicked() {
                        self.open_workspace();
                        ui.close();
                    }
                });
                ui.menu_button(&self.t("menu.options"), |ui| {
                    ui.menu_button(&self.t("menu.language"), |ui| {
                        for l in Lang::all() {
                            if ui
                                .selectable_label(self.lang == l, l.label())
                                .clicked()
                            {
                                self.lang = l;
                                i18n::save_lang(l);
                                ui.close();
                            }
                        }
                    });
                    ui.separator();
                    if ui.button(&self.t("options_menu.preferences")).clicked() {
                        self.prefs_open = true;
                        ui.close();
                    }
                });
                ui.menu_button(&self.t("menu.help"), |ui| {
                    if ui.button(&self.t("help_menu.about")).clicked() {
                        self.log(self.t("log.about"));
                        ui.close();
                    }
                });
            });
        });
    }

    // ----- Toolbar -----
    fn toolbar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().button_padding = egui::vec2(6.0, 4.0);
                if ui.button(&self.t("toolbar.new_session")).clicked() {
                    self.open_session_dialog = true;
                }
                if ui.button(&self.t("toolbar.save_session")).clicked() {
                    self.log(self.t("log.session_saved"));
                }
                if ui.button(&self.t("toolbar.open")).clicked() {
                    self.log(self.t("log.open_stub"));
                }
                ui.separator();
                if ui.button(&self.t("toolbar.refresh")).clicked() {
                    self.sessions[self.active].refresh_local();
                }
                if ui.button(&self.t("toolbar.parent_dir")).clicked() {
                    let s = &mut self.sessions[self.active];
                    if s.local_path.pop() {
                        s.refresh_local();
                    }
                }
                if ui.button(&self.t("toolbar.search")).clicked() {
                    self.log(self.t("log.search_stub"));
                }
            });
        });
    }

    // ----- Session tabs -----
    fn session_tabs(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                for i in 0..self.sessions.len() {
                    let s = &mut self.sessions[i];
                    let label = format!(" {} {} ", if s.connected { "●" } else { "○" }, s.name);
                    let mut text = egui::RichText::new(label).monospace();
                    if let Some(c) = s.tab_color {
                        text = text.color(c);
                    }
                    if ui
                        .selectable_label(self.active == i, text)
                        .clicked()
                    {
                        self.active = i;
                    }
                    if ui.small_button("×").clicked() && self.sessions.len() > 1 {
                        self.sessions[i].disconnect_remote();
                        self.sessions.remove(i);
                        self.active = self.active.min(self.sessions.len() - 1);
                        break;
                    }
                }
                if ui.button("+").clicked() {
                    let n = self.sessions.len() + 1;
                    self.sessions.push(Session::new(&self.tf("general.session_numbered", &[("n", &n.to_string())])));
                    self.active = self.sessions.len() - 1;
                }
            });
        });
    }

    /// Synchronized browse: mirror the local directory on the remote
    /// side. The local path is normalized (drive letter stripped,
    /// separators converted to '/') and used as the remote path.
    fn sync_browse_remote(&mut self, active: usize) {
        if !self.sync_browse || !self.sessions[active].remote_connected() {
            return;
        }
        let local = self.sessions[active].local_path.clone();
        let mut s = local.to_string_lossy().replace('\\', "/");
        if s.len() >= 2 && s.as_bytes()[1] == b':' {
            s = s[2..].to_string();
        }
        if !s.starts_with('/') {
            s = format!("/{s}");
        }
        self.log(self.tf("log.sync_browse", &[("path", &s)]));
        self.sessions[active].remote_list_dir(&s);
    }

    // ----- Path bars -----
    fn path_bars(&mut self, ui: &mut egui::Ui) {
        let active = self.active;
        let session_name = self.sessions[active].name.clone();
        let local_path = self.sessions[active].local_path.clone();
        let remote_path = self.sessions[active].remote_path.clone();

        ui.horizontal(|ui| {
            // Left pane: local
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(self.t("pane.local")).strong());
                    ui.add_space(8.0);
                    if ui.button("⬆").clicked() {
                        let s = &mut self.sessions[active];
                        if s.local_path.pop() {
                            s.refresh_local();
                            self.sync_browse_remote(active);
                        }
                    }
                    self.path_edit = local_path.to_string_lossy().to_string();
                    let hint = self.t("pathbar.hint_local");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.path_edit)
                            .desired_width(320.0)
                            .hint_text(hint),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let new_path = PathBuf::from(self.path_edit.trim());
                        let s = &mut self.sessions[active];
                        if new_path.is_dir() {
                            s.local_path = new_path;
                            s.refresh_local();
                            self.sync_browse_remote(active);
                        } else {
                            self.log(self.tf("log.invalid_path", &[("path", self.path_edit.trim())]));
                        }
                    }
                });
            });
            ui.separator();
            // Right pane: remote
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(self.tf("pane.remote_prefix", &[("name", &session_name)])).strong(),
                    );
                    ui.add_space(8.0);
                    self.remote_edit = remote_path.clone();
                    let hint = self.t("pathbar.hint_remote");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.remote_edit)
                            .desired_width(320.0)
                            .hint_text(hint),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let target = self.remote_edit.trim().to_string();
                        if !target.is_empty() {
                            self.sessions[active].remote_list_dir(&target);
                            self.log(self.tf("log.cd", &[("path", &target)]));
                        }
                    }
                    if ui
                        .add_enabled(
                            self.sessions[active].remote_connected(),
                            egui::Button::new("★"),
                        )
                        .on_hover_text(self.t("bookmarks.title"))
                        .clicked()
                    {
                        self.bookmarks_open = true;
                        self.bookmark_name_input.clear();
                    }
                });
            });
        });
    }

    // ----- Drives bar (local) -----
    fn drives_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(self.t("pane.drives_label"));
            for (letter, root) in drive_letters() {
                if ui.button(&letter).clicked() {
                    let s = &mut self.sessions[self.active];
                    s.local_path = root;
                    s.refresh_local();
                    self.sync_browse_remote(self.active);
                }
            }
            ui.separator();
            ui.label(self.t("pane.sync_label"));
            if ui.button(&self.t("pane.sync_to_remote")).clicked() {
                self.open_sync_dialog();
            }
            if ui.button(&self.t("pane.sync_to_local")).clicked() {
                self.open_sync_dialog();
            }
        });
    }

    // ----- The two file panes -----
    fn file_panes(&mut self, ui: &mut egui::Ui) {
        if self.pref_explorer {
            // WinSCP Explorer interface: local files on the bottom,
            // remote directory tree on the left, remote files center.
            egui::Panel::bottom("local_panel_exp")
                .resizable(true)
                .default_size(260.0)
                .size_range(120.0..=800.0)
                .show(ui, |ui| self.local_pane(ui));
            egui::Panel::left("remote_tree")
                .resizable(true)
                .default_size(220.0)
                .size_range(120.0..=500.0)
                .show(ui, |ui| self.remote_tree(ui));
            egui::CentralPanel::no_frame().show(ui, |ui| self.remote_pane(ui));
            return;
        }
        let half = ui.available_width() * 0.5;
        egui::Panel::left("local_pane")
            .resizable(true)
            .default_size(half)
            .size_range(250.0..=f32::INFINITY)
            .show(ui, |ui| self.local_pane(ui));
        egui::CentralPanel::no_frame().show(ui, |ui| self.remote_pane(ui));
    }

    /// Explorer-mode remote directory tree (lazy-loaded per node).
    fn remote_tree(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong(self.t("tree.title"));
            ui.separator();
            if ui.small_button("⟳").on_hover_text(self.t("tree.refresh")).clicked() {
                let active = self.active;
                self.sessions[active].remote_tree.clear();
                self.sessions[active].tree_toggle("/");
            }
        });
        ui.separator();
        if !self.sessions[self.active].remote_connected() {
            ui.small(self.t("pane.remote_empty"));
            return;
        }
        // Ensure the root node exists and is expanded once.
        {
            let s = &mut self.sessions[self.active];
            let node = s.remote_tree.entry("/".to_string()).or_insert(TreeNode {
                expanded: false,
                loading: false,
                dirs: Vec::new(),
                req: None,
            });
            if !node.expanded && node.dirs.is_empty() && node.req.is_none() {
                node.expanded = true;
                node.loading = true;
                let req = s.next_tree_req;
                s.next_tree_req += 1;
                node.req = Some(req);
                if let Some(r) = &s.remote {
                    let _ = r.cmd_tx.send(RemoteCmd::TreeList { req, path: "/".into() });
                }
            }
        }
        let active = self.active;
        self.render_tree_node(ui, "/", 0, active);
    }

    /// Renders one tree node and, when expanded, its child directories.
    fn render_tree_node(&mut self, ui: &mut egui::Ui, path: &str, depth: usize, active: usize) {
        let (expanded, loading, dirs) = {
            let Some(node) = self.sessions[active].remote_tree.get(path) else {
                return;
            };
            (node.expanded, node.loading, node.dirs.clone())
        };
        let name = if path == "/" {
            "/".to_string()
        } else {
            remote_base_name(path)
        };
        let arrow = if expanded { "▼" } else { "▶" };
        let selected = self.sessions[active].remote_path == path;
        let label = format!("{} {}{}", arrow, name, if loading { " …" } else { "" });
        ui.horizontal(|ui| {
            ui.add_space(10.0 * depth as f32);
            let resp = ui.selectable_label(selected, label);
            if resp.clicked() {
                self.pane_focus = PaneFocus::Remote;
                if self.sessions[active].remote_tree.get(path).map(|n| n.expanded) == Some(true) {
                    // Already expanded: navigate into it like WinSCP.
                    self.sessions[active].remote_list_dir(path);
                } else {
                    self.sessions[active].tree_toggle(path);
                }
            }
            if resp.double_clicked() {
                self.pane_focus = PaneFocus::Remote;
                self.sessions[active].remote_list_dir(path);
            }
        });
        if expanded {
            for child in dirs {
                let child_path = join_remote(path, &child);
                self.render_tree_node(ui, &child_path, depth + 1, active);
            }
        }
    }

    fn local_pane(&mut self, ui: &mut egui::Ui) {
        let active = self.active;
        let local_path = self.sessions[active].local_path.clone();
        ui.heading(self.t("pane.local"));
        ui.separator();
        // Drop zone: accepts "R:<remote path>" payloads dragged from the remote pane.
        let local_path_for_drop = local_path.clone();
        let (inner, dropped) = ui.dnd_drop_zone::<String, _>(egui::Frame::default(), |ui| {
            let mut items: Vec<FileItem> = self.sessions[active].local_items.clone();
            items.retain(|it| self.pref_show_hidden || !it.name.starts_with('.'));
            sort_file_items(&mut items, self.local_sort_col, self.local_sort_asc);
            egui::Grid::new("local_grid").num_columns(3).striped(true).show(ui, |ui| {
                for (col, key) in [
                    (0usize, "pane.col_name"),
                    (1, "pane.col_size"),
                    (2, "pane.col_modified"),
                ] {
                    let mut text = self.t(key);
                    if self.local_sort_col == col {
                        text.push_str(if self.local_sort_asc { " ▲" } else { " ▼" });
                    }
                    if ui.selectable_label(false, text).clicked() {
                        if self.local_sort_col == col {
                            self.local_sort_asc = !self.local_sort_asc;
                        } else {
                            self.local_sort_col = col;
                            self.local_sort_asc = true;
                        }
                    }
                }
                ui.end_row();
                for (i, item) in items.into_iter().enumerate() {
                    let selected = self.local_selected.iter().any(|n| *n == item.name);
                    let label = if item.is_dir {
                        format!("📁 {}", item.name)
                    } else {
                        format!("📄 {}", item.name)
                    };
                    let payload = if item.is_dir {
                        format!("LD:{}", item.name)
                    } else {
                        format!("L:{}", item.name)
                    };
                    let drag = ui.dnd_drag_source(
                        ui.scope_id().with(("local_drag", i)),
                        payload,
                        |ui| ui.selectable_label(selected, label),
                    );
                    let resp = drag.response;
                    if resp.clicked() {
                        self.pane_focus = PaneFocus::Local;
                        let ctrl = ui.input(|i| i.modifiers.ctrl);
                        if item.is_dir {
                            let s = &mut self.sessions[active];
                            s.local_path = s.local_path.join(&item.name);
                            s.refresh_local();
                            self.local_selected.clear();
                            self.sync_browse_remote(active);
                        } else {
                            click_select(&mut self.local_selected, &item.name, ctrl);
                            self.status_message =
                                format!("{} — {}", item.name, format_size(item.size));
                        }
                    }
                    if resp.double_clicked() && !item.is_dir {
                        let p = self.sessions[active].local_path.join(&item.name);
                        self.open_local_editor(p);
                    }
                    ui.label(if item.is_dir { "".into() } else { format_size(item.size) });
                    ui.label(item.modified.clone().unwrap_or_default());
                    ui.end_row();
                }
            });
        });
        let _ = inner;
        if let Some(payload) = dropped {
            let parsed = payload
                .strip_prefix("RD:")
                .map(|r| (r, true))
                .or_else(|| payload.strip_prefix("R:").map(|r| (r, false)));
            if let Some((remote, is_dir)) = parsed {
                let name = PathBuf::from(remote)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| remote.to_string());
                // Directories land inside the current local dir; the
                // backend creates <local>/<name> itself.
                let local = if is_dir {
                    local_path_for_drop.clone()
                } else {
                    local_path_for_drop.join(&name)
                };
                self.log(self.tf("log.download", &[("remote", &remote), ("local", &local.display().to_string())]));
                let tid = self.alloc_tid();
                let cmd = RemoteCmd::Download {
                    tid,
                    remote: remote.to_string(),
                    local,
                    is_dir,
                    resume: self.xfer_resume,
                    include: self.xfer_include.clone(),
                    exclude: self.xfer_exclude.clone(),
                };
                self.send_xfer(active, cmd);
            }
        }
        ui.separator();
        ui.small(self.tf("pane.remote_status", &[("path", &local_path.display().to_string()), ("n", &self.local_selected.len().to_string())]));
    }

    fn remote_pane(&mut self, ui: &mut egui::Ui) {
        let active = self.active;
        let connected = self.sessions[active].remote_connected();
        let remote_path = self.sessions[active].remote_path.clone();
        let loading = self.sessions[active].remote_loading;
        let proto = self.sessions[active].remote_proto.clone();
        ui.horizontal(|ui| {
            ui.heading(if connected {
                self.t("pane.remote_connected").replace("{proto}", &proto)
            } else if loading {
                self.t("pane.remote_connecting")
            } else {
                self.t("pane.remote_disconnected")
            });
            ui.add_space(8.0);
            if ui.button("↺").on_hover_text(self.t("remote_ops.tip_refresh")).clicked() && connected {
                let p = self.sessions[active].remote_path.clone();
                self.sessions[active].remote_list_dir(&p);
            }
            if ui.button("⬆").on_hover_text(self.t("remote_ops.tip_parent_dir")).clicked() && connected {
                let p = self.sessions[active].remote_path.clone();
                let parent = remote_parent(&p);
                if parent != p {
                    self.sessions[active].remote_list_dir(&parent);
                }
            }
        });
        ui.separator();
        // Remote operations toolbar (only when connected).
        if connected {
            ui.horizontal_wrapped(|ui| {
                if ui.button("📁+").on_hover_text(self.t("remote_ops.tip_mkdir")).clicked() {
                    self.op_dialog = Some(OpDialog {
                        kind: OpKind::Mkdir,
                        path: remote_path.clone(),
                        input: String::new(),
                    });
                }
                if ui.button("✎").on_hover_text(self.t("remote_ops.tip_rename")).clicked() {
                    if let Some(name) = self.remote_selected.first().cloned() {
                        let full = join_remote(&remote_path, &name);
                        self.op_dialog = Some(OpDialog {
                            kind: OpKind::Rename,
                            path: full,
                            input: name,
                        });
                    }
                }
                if ui.button("🗑").on_hover_text(self.t("remote_ops.tip_delete")).clicked() {
                    let names: Vec<String> = self.remote_selected.clone();
                    for name in &names {
                        let is_dir = self.sessions[active]
                            .remote_items
                            .iter()
                            .find(|it| it.name == *name)
                            .map(|it| it.is_dir)
                            .unwrap_or(false);
                        let full = join_remote(&remote_path, name);
                        self.sessions[active].remote_send(RemoteCmd::Remove {
                            path: full,
                            is_dir,
                        });
                    }
                    if !names.is_empty() {
                        self.remote_selected.clear();
                    }
                }
                if ui.button("🔒").on_hover_text(self.t("remote_ops.tip_chmod")).clicked() {
                    if let Some(name) = self.remote_selected.first().cloned() {
                        let full = join_remote(&remote_path, &name);
                        self.op_dialog = Some(OpDialog {
                            kind: OpKind::Chmod,
                            path: full,
                            input: "755".into(),
                        });
                    }
                }
                ui.separator();
                if ui
                    .button("⬇")
                    .on_hover_text(self.t("remote_ops.tip_download"))
                    .clicked()
                {
                    self.download_remote_selection(active);
                }
                if ui
                    .button("⬆")
                    .on_hover_text(self.t("remote_ops.tip_upload"))
                    .clicked()
                {
                    self.upload_local_selection(active);
                }
            });
        }
        ui.separator();
        if loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(self.t("pane.loading"));
            });
        }
        if !connected && !loading {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(40.0);
                    ui.label(self.t("pane.remote_empty"));
                    if ui.button(&self.t("pane.remote_open_session")).clicked() {
                        self.open_session_dialog = true;
                    }
                });
            });
            return;
        }
        if !connected {
            return;
        }
        let local_path_for_drop = self.sessions[active].local_path.clone();
        let remote_path_for_drop = remote_path.clone();
        let (inner, dropped) = ui.dnd_drop_zone::<String, _>(egui::Frame::default(), |ui| {
            let mut items: Vec<FileItem> = self.sessions[active].remote_items.clone();
            items.retain(|it| self.pref_show_hidden || !it.name.starts_with('.'));
            sort_file_items(&mut items, self.remote_sort_col, self.remote_sort_asc);
            egui::Grid::new("remote_grid").num_columns(4).striped(true).show(ui, |ui| {
                for (col, key) in [
                    (0usize, "pane.col_name"),
                    (1, "pane.col_size"),
                    (2, "pane.col_modified"),
                    (3, "pane.col_attr"),
                ] {
                    let mut text = self.t(key);
                    if self.remote_sort_col == col {
                        text.push_str(if self.remote_sort_asc { " ▲" } else { " ▼" });
                    }
                    if ui.selectable_label(false, text).clicked() {
                        if self.remote_sort_col == col {
                            self.remote_sort_asc = !self.remote_sort_asc;
                        } else {
                            self.remote_sort_col = col;
                            self.remote_sort_asc = true;
                        }
                    }
                }
                ui.end_row();
                for (i, item) in items.into_iter().enumerate() {
                    let selected = self.remote_selected.iter().any(|n| *n == item.name);
                    let label = if item.is_dir {
                        format!("📁 {}", item.name)
                    } else {
                        format!("📄 {}", item.name)
                    };
                    let full_remote = join_remote(&remote_path, &item.name);
                    let payload = if item.is_dir {
                        format!("RD:{full_remote}")
                    } else {
                        format!("R:{full_remote}")
                    };
                    let drag = ui.dnd_drag_source(
                        ui.scope_id().with(("remote_drag", i)),
                        payload,
                        |ui| ui.selectable_label(selected, label),
                    );
                    let resp = drag.response;
                    if resp.clicked() {
                        self.pane_focus = PaneFocus::Remote;
                        let ctrl = ui.input(|i| i.modifiers.ctrl);
                        if item.is_dir {
                            let new_path = full_remote.clone();
                            self.sessions[active].remote_list_dir(&new_path);
                            self.remote_selected.clear();
                            self.log(self.tf("log.cd", &[("path", &new_path)]));
                        } else {
                            click_select(&mut self.remote_selected, &item.name, ctrl);
                        }
                    }
                    if resp.double_clicked() && !item.is_dir {
                        self.open_remote_editor(active, full_remote.clone());
                    }
                    ui.label(if item.is_dir { "".into() } else { format_size(item.size) });
                    ui.label(item.modified.clone().unwrap_or_default());
                    ui.monospace(
                        item.permissions.map(fmt_permissions).unwrap_or_default(),
                    );
                    ui.end_row();
                }
            });
        });
        let _ = inner;
        if let Some(payload) = dropped {
            // Remote -> remote copy: payloads "R:<path>" / "RD:<path>".
            let remote_src = payload
                .strip_prefix("RD:")
                .map(|r| (r, true))
                .or_else(|| payload.strip_prefix("R:").map(|r| (r, false)));
            if let Some((from, is_dir)) = remote_src {
                let name = PathBuf::from(from)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| from.to_string());
                let to = join_remote(&remote_path_for_drop, &name);
                if to != from {
                    self.log(self.tf("log.remote_copy", &[("from", from), ("to", &to)]));
                    self.sessions[active].remote_send(RemoteCmd::CopyRemote {
                        from: from.to_string(),
                        to,
                        is_dir,
                    });
                }
                return;
            }
            let parsed = payload
                .strip_prefix("LD:")
                .map(|n| (n, true))
                .or_else(|| payload.strip_prefix("L:").map(|n| (n, false)));
            if let Some((name, is_dir)) = parsed {
                let local = local_path_for_drop.join(name);
                // For directories `local` is verified against the fs in
                // case the payload flag and reality disagree.
                let is_dir = is_dir || local.is_dir();
                self.log(self.tf("log.upload", &[("local", &local.display().to_string()), ("dir", &remote_path_for_drop)]));
                let tid = self.alloc_tid();
                let cmd = RemoteCmd::Upload {
                    tid,
                    local,
                    remote_dir: remote_path_for_drop.clone(),
                    is_dir,
                    resume: self.xfer_resume,
                    include: self.xfer_include.clone(),
                    exclude: self.xfer_exclude.clone(),
                };
                self.send_xfer(active, cmd);
            }
        }
        ui.separator();
        ui.small(self.tf(
            "pane.remote_status",
            &[("path", &remote_path), ("n", &self.remote_selected.len().to_string())]
        ));
    }

    fn download_remote_selection(&mut self, active: usize) {
        let names: Vec<String> = if self.remote_selected.is_empty() {
            Vec::new()
        } else {
            self.remote_selected.clone()
        };
        if names.is_empty() {
            self.log(self.t("log.no_remote_selected"));
            return;
        }
        let remote_dir = self.sessions[active].remote_path.clone();
        let local_dir = self.sessions[active].local_path.clone();
        for name in names {
            let remote = join_remote(&remote_dir, &name);
            let is_dir = self.sessions[active]
                .remote_items
                .iter()
                .any(|it| it.name == name && it.is_dir);
            // Directories land inside the current local dir.
            let local = if is_dir { local_dir.clone() } else { local_dir.join(&name) };
            self.log(self.tf("log.download", &[("remote", &remote), ("local", &local.display().to_string())]));
            let tid = self.alloc_tid();
            let cmd = RemoteCmd::Download {
                tid,
                remote,
                local,
                is_dir,
                resume: self.xfer_resume,
                include: self.xfer_include.clone(),
                exclude: self.xfer_exclude.clone(),
            };
            self.send_xfer(active, cmd);
        }
        self.remote_selected.clear();
    }

    /// Spawns PuTTY with the session's SSH parameters (WinSCP "Open in PuTTY").
    fn open_in_putty(&mut self, active: usize) {
        let Some(p) = self.sessions[active].conn_params.clone() else {
            return;
        };
        if !matches!(p.protocol, Protocol::Sftp | Protocol::Scp) {
            return;
        }
        let target = format!("{}@{}", p.user, p.host);
        let putty = if self.putty_path.trim().is_empty() {
            "putty".to_string()
        } else {
            self.putty_path.trim().to_string()
        };
        match std::process::Command::new(putty)
            .arg("-ssh")
            .arg("-P")
            .arg(p.port.to_string())
            .arg(&target)
            .spawn()
        {
            Ok(_) => self.log(self.tf("log.putty_opened", &[("target", &target)])),
            Err(e) => self.log(self.tf("log.putty_failed", &[("err", &e.to_string())])),
        }
    }

    /// Handles a session URL from the command line: prefills and opens
    /// the session dialog (WinSCP `winscp.exe protocol://user@host/`).
    fn open_cli_url(&mut self, url: &str) {
        let Some(u) = parse_session_url(url) else {
            self.log(self.tf("log.cli_url_invalid", &[("url", url)]));
            return;
        };
        self.proto_sel = u.proto;
        self.host_input = u.host.clone();
        self.user_input = u.user.clone();
        self.pass_input = u.password.clone().unwrap_or_default();
        self.port_input = u.port.to_string();
        self.auth_kind = AuthKind::Password;
        self.session_name_input = if u.user.is_empty() {
            u.host.clone()
        } else {
            format!("{}@{}", u.user, u.host)
        };
        self.open_session_dialog = true;
        self.log(self.tf("log.cli_url_opened", &[("url", url)]));
        // The path component is applied after connect via remote_path;
        // stash it in the dialog by storing on the app for the OK path.
        self.cli_remote_path = if u.path.is_empty() { None } else { Some(u.path) };
    }

    /// Ctrl+C: copy the selection of the focused pane to the clipboard.
    fn clipboard_copy(&mut self, active: usize) {
        match self.pane_focus {
            PaneFocus::Remote => {
                if !self.sessions[active].remote_connected() {
                    return;
                }
                if self.remote_selected.is_empty() {
                    self.log(self.t("log.no_remote_selected"));
                    return;
                }
                let dir = self.sessions[active].remote_path.clone();
                let items: Vec<(String, bool)> = self
                    .remote_selected
                    .iter()
                    .map(|n| {
                        let full = join_remote(&dir, n);
                        let is_dir = self.sessions[active]
                            .remote_items
                            .iter()
                            .any(|it| it.name == *n && it.is_dir);
                        (full, is_dir)
                    })
                    .collect();
                self.clipboard = Some(Clipboard::Remote(items));
                self.log(self.tf("log.copied", &[("n", &self.remote_selected.len().to_string())]));
            }
            PaneFocus::Local => {
                if self.local_selected.is_empty() {
                    self.log(self.t("log.no_local_selected"));
                    return;
                }
                let dir = self.sessions[active].local_path.clone();
                let items = self
                    .local_selected
                    .iter()
                    .map(|n| dir.join(n))
                    .collect();
                self.clipboard = Some(Clipboard::Local(items));
                self.log(self.tf("log.copied", &[("n", &self.local_selected.len().to_string())]));
            }
        }
    }

    /// Ctrl+V: paste the clipboard into the focused pane's directory.
    fn clipboard_paste(&mut self, active: usize) {
        let Some(cb) = self.clipboard.clone() else {
            self.log(self.t("log.clipboard_empty"));
            return;
        };
        match (self.pane_focus, cb) {
            // Local files -> remote directory: upload each item.
            (PaneFocus::Remote, Clipboard::Local(paths)) => {
                if !self.sessions[active].remote_connected() {
                    return;
                }
                let dest = self.sessions[active].remote_path.clone();
                for local in paths {
                    let is_dir = local.is_dir();
                    self.log(self.tf("log.upload", &[
                        ("local", &local.display().to_string()),
                        ("dir", &dest),
                    ]));
                    let tid = self.alloc_tid();
                    let cmd = RemoteCmd::Upload {
                        tid,
                        local,
                        remote_dir: dest.clone(),
                        is_dir,
                        resume: self.xfer_resume,
                        include: self.xfer_include.clone(),
                        exclude: self.xfer_exclude.clone(),
                    };
                    self.send_xfer(active, cmd);
                }
            }
            // Remote files -> remote directory: server-side copy.
            (PaneFocus::Remote, Clipboard::Remote(items)) => {
                if !self.sessions[active].remote_connected() {
                    return;
                }
                let dest = self.sessions[active].remote_path.clone();
                for (from, is_dir) in items {
                    let name = remote_base_name(&from);
                    let to = join_remote(&dest, &name);
                    if to == from {
                        continue;
                    }
                    self.log(self.tf("log.remote_copy", &[("from", &from), ("to", &to)]));
                    self.sessions[active].remote_send(RemoteCmd::CopyRemote {
                        from,
                        to,
                        is_dir,
                    });
                }
            }
            // Remote files -> local directory: download each item.
            (PaneFocus::Local, Clipboard::Remote(items)) => {
                let dest = self.sessions[active].local_path.clone();
                for (remote, is_dir) in items {
                    let name = remote_base_name(&remote);
                    let local = if is_dir { dest.clone() } else { dest.join(&name) };
                    self.log(self.tf("log.download", &[("remote", &remote), ("local", &local.display().to_string())]));
                    let tid = self.alloc_tid();
                    let cmd = RemoteCmd::Download {
                        tid,
                        remote,
                        local,
                        is_dir,
                        resume: self.xfer_resume,
                        include: self.xfer_include.clone(),
                        exclude: self.xfer_exclude.clone(),
                    };
                    self.send_xfer(active, cmd);
                }
            }
            // Local files -> local directory: filesystem copy.
            (PaneFocus::Local, Clipboard::Local(paths)) => {
                let dest = self.sessions[active].local_path.clone();
                for src in paths {
                    let Some(name) = src.file_name().map(|n| n.to_os_string()) else {
                        continue;
                    };
                    let target = dest.join(&name);
                    if src == target {
                        continue;
                    }
                    match fs_copy_recursive(&src, &target) {
                        Ok(()) => self.log(self.tf("log.local_copied", &[
                            ("src", &src.display().to_string()),
                            ("dst", &target.display().to_string()),
                        ])),
                        Err(e) => self.log(self.tf("log.local_copy_err", &[
                            ("src", &src.display().to_string()),
                            ("err", &e.to_string()),
                        ])),
                    }
                }
                self.sessions[active].refresh_local();
            }
        }
    }

    fn upload_local_selection(&mut self, active: usize) {
        let names: Vec<String> = if self.local_selected.is_empty() {
            Vec::new()
        } else {
            self.local_selected.clone()
        };
        if names.is_empty() {
            self.log(self.t("log.no_local_selected"));
            return;
        }
        let remote_dir = self.sessions[active].remote_path.clone();
        let local_dir = self.sessions[active].local_path.clone();
        for name in names {
            let local = local_dir.join(&name);
            let is_dir = local.is_dir();
            if !is_dir && !local.is_file() {
                continue;
            }
            self.log(self.tf("log.upload", &[("local", &local.display().to_string()), ("dir", &remote_dir)]));
            let tid = self.alloc_tid();
            let cmd = RemoteCmd::Upload {
                tid,
                local,
                remote_dir: remote_dir.clone(),
                is_dir,
                resume: self.xfer_resume,
                include: self.xfer_include.clone(),
                exclude: self.xfer_exclude.clone(),
            };
            self.send_xfer(active, cmd);
        }
        self.local_selected.clear();
    }

    // ----- Transfer progress -----
    fn alloc_tid(&mut self) -> u64 {
        let t = self.next_tid;
        self.next_tid += 1;
        t
    }

    /// Sends a transfer command and tracks it for the queue panel.
    fn send_xfer(&mut self, sess: usize, cmd: RemoteCmd) {
        let tid = match &cmd {
            RemoteCmd::Download { tid, .. }
            | RemoteCmd::Upload { tid, .. }
            | RemoteCmd::UploadTo { tid, .. } => *tid,
            _ => return,
        };
        self.queued_cmds.insert(tid, cmd.clone());
        self.sessions[sess].remote_send(cmd);
        self.active_transfers.push(ActiveTransfer {
            tid,
            sess,
            name: String::new(),
            done: 0,
            total: 0,
            paused: false,
            started: std::time::Instant::now(),
        });
    }

    /// Resends a failed transfer with resume enabled (WinSCP retry).
    fn retry_transfer(&mut self, idx: usize) {
        let (mut cmd, sess) = match self.finished_transfers.get(idx) {
            Some(ft) if !ft.ok => (ft.cmd.clone(), ft.sess),
            _ => return,
        };
        let tid = self.alloc_tid();
        match &mut cmd {
            RemoteCmd::Download { tid: t, resume, .. }
            | RemoteCmd::Upload { tid: t, resume, .. }
            | RemoteCmd::UploadTo { tid: t, resume, .. } => {
                *t = tid;
                *resume = true;
            }
            _ => return,
        }
        self.finished_transfers.remove(idx);
        self.send_xfer(sess, cmd);
    }

    /// Pause/resume/cancel a running transfer from the queue panel.
    fn transfer_ctl(&mut self, tid: u64, sess: usize, action: backend::TransferAction) {
        self.sessions[sess].remote_send(RemoteCmd::TransferCtl { tid, action });
        if let Some(t) = self.active_transfers.iter_mut().find(|t| t.tid == tid) {
            t.paused = matches!(action, backend::TransferAction::Pause);
        }
    }

    // ----- Transfer progress -----
    fn transfers_panel(&mut self, ui: &mut egui::Ui) {
        let mut ctl: Option<(u64, usize, backend::TransferAction)> = None;
        let mut retry_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut clear_done = false;
        ui.horizontal(|ui| {
            ui.strong(self.t("transfers.title"));
            ui.add_space(8.0);
            if ui.small_button(self.t("xfer.settings")).clicked() {
                self.xfer_dialog = true;
            }
            if !self.finished_transfers.is_empty()
                && ui.small_button(self.t("queue.clear_done")).clicked()
            {
                clear_done = true;
            }
        });
        if self.active_transfers.is_empty() && self.finished_transfers.is_empty() {
            ui.small(self.t("queue.empty"));
        }
        egui::ScrollArea::vertical()
            .id_salt("transfer_queue")
            .max_height(140.0)
            .show(ui, |ui| {
                for i in 0..self.active_transfers.len() {
                    let t = &self.active_transfers[i];
                    let frac = if t.total > 0 {
                        (t.done as f32 / t.total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    ui.horizontal(|ui| {
                        ui.label(if t.paused { "⏸" } else { "▶" });
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(if t.name.is_empty() { "…".into() } else { t.name.clone() });
                                let elapsed = t.started.elapsed().as_secs_f64().max(0.5);
                                let speed = if t.done > 0 {
                                    format!(" ({}/s)", format_size((t.done as f64 / elapsed) as u64))
                                } else {
                                    String::new()
                                };
                                ui.small(format!(
                                    "{} / {}{}",
                                    format_size(t.done),
                                    if t.total > 0 { format_size(t.total) } else { "?".into() },
                                    speed
                                ));
                            });
                            ui.add(
                                egui::ProgressBar::new(frac)
                                    .desired_width(200.0)
                                    .text(format!("{:.0}%", frac * 100.0)),
                            );
                        });
                        if t.paused {
                            if ui.small_button(self.t("queue.resume")).clicked() {
                                ctl = Some((t.tid, t.sess, backend::TransferAction::Resume));
                            }
                        } else if ui.small_button(self.t("queue.pause")).clicked() {
                            ctl = Some((t.tid, t.sess, backend::TransferAction::Pause));
                        }
                        if ui.small_button(self.t("queue.cancel")).clicked() {
                            ctl = Some((t.tid, t.sess, backend::TransferAction::Cancel));
                        }
                    });
                }
                for i in 0..self.finished_transfers.len() {
                    let ft = &self.finished_transfers[i];
                    ui.horizontal(|ui| {
                        ui.label(if ft.ok { "✓" } else { "✖" });
                        ui.label(&ft.name);
                        if !ft.ok {
                            ui.small(&ft.err);
                            if ui.small_button(self.t("queue.retry")).clicked() {
                                retry_idx = Some(i);
                            }
                        }
                        if ui.small_button("✕").clicked() {
                            remove_idx = Some(i);
                        }
                    });
                }
            });
        if clear_done {
            self.finished_transfers.retain(|f| !f.ok);
        }
        if let Some(i) = remove_idx {
            self.finished_transfers.remove(i);
        }
        if let Some(i) = retry_idx {
            self.retry_transfer(i);
        }
        if let Some((tid, sess, action)) = ctl {
            self.transfer_ctl(tid, sess, action);
        }
    }

    /// SSH tunnel setup: local port -> remote host:port forwards.
    fn tunnel_dialog_ui(&mut self, ctx: &egui::Context) {
        if !self.tunnel_dialog {
            return;
        }
        let active = self.active;
        let mut open = true;
        let mut add = false;
        let mut close = false;
        let mut remove_port: Option<u16> = None;
        let title = self.t("tunnel.title");
        let l_local = self.t("tunnel.local_port");
        let l_rhost = self.t("tunnel.remote_host");
        let l_rport = self.t("tunnel.remote_port");
        let l_add = self.t("tunnel.add");
        let l_empty = self.t("tunnel.empty");
        let l_hint = self.t("tunnel.hint");
        let l_ok = self.t("common.ok");
        let l_cancel = self.t("common.cancel");
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(l_hint);
                ui.add_space(4.0);
                let tunnels = self.sessions[active].tunnels.clone();
                if tunnels.is_empty() {
                    ui.small(l_empty);
                } else {
                    egui::Grid::new("tunnel_grid").num_columns(4).show(ui, |ui| {
                        for t in &tunnels {
                            ui.monospace(format!("127.0.0.1:{}", t.local_port));
                            ui.label("->");
                            ui.monospace(format!("{}:{}", t.remote_host, t.remote_port));
                            if ui.small_button("✕").clicked() {
                                remove_port = Some(t.local_port);
                            }
                            ui.end_row();
                        }
                    });
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(l_local);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tunnel_local)
                            .desired_width(70.0),
                    );
                    ui.label(l_rhost);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tunnel_remote_host)
                            .desired_width(140.0),
                    );
                    ui.label(l_rport);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tunnel_remote_port)
                            .desired_width(60.0),
                    );
                    if ui.button(l_add).clicked() {
                        add = true;
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(l_ok).clicked() {
                        close = true;
                    }
                    if ui.button(l_cancel).clicked() {
                        close = true;
                    }
                });
            });
        if add {
            let lp: u16 = self.tunnel_local.trim().parse().unwrap_or(0);
            let rp: u16 = self.tunnel_remote_port.trim().parse().unwrap_or(0);
            let host = self.tunnel_remote_host.trim().to_string();
            if lp > 0 && rp > 0 && !host.is_empty() {
                self.sessions[active].tunnel_add(lp, &host, rp);
            } else {
                self.log(self.t("tunnel.invalid"));
            }
        }
        if let Some(port) = remove_port {
            self.sessions[active].tunnel_remove(port);
        }
        self.tunnel_dialog = open && !close;
    }

    /// WinSCP-style transfer settings: resume + file masks.
    fn xfer_settings_dialog(&mut self, ctx: &egui::Context) {
        if !self.xfer_dialog {
            return;
        }
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        let mut resume = self.xfer_resume;
        let mut include = self.xfer_include.clone();
        let mut exclude = self.xfer_exclude.clone();
        let title = self.t("xfer.title");
        let l_resume = self.t("xfer.resume");
        let l_include = self.t("xfer.include");
        let l_exclude = self.t("xfer.exclude");
        let l_hint = self.t("xfer.hint");
        let l_ok = self.t("common.ok");
        let l_cancel = self.t("common.cancel");
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.checkbox(&mut resume, l_resume);
                ui.add_space(6.0);
                ui.label(l_include);
                ui.text_edit_singleline(&mut include);
                ui.label(l_exclude);
                ui.text_edit_singleline(&mut exclude);
                ui.small(l_hint);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(l_ok).clicked() {
                        apply = true;
                    }
                    if ui.button(l_cancel).clicked() {
                        cancel = true;
                    }
                });
            });
        if apply {
            self.xfer_resume = resume;
            self.xfer_include = include.trim().to_string();
            self.xfer_exclude = exclude.trim().to_string();
            i18n::save_pref("XferResume", if self.xfer_resume { "1" } else { "0" });
            i18n::save_pref("XferInclude", &self.xfer_include);
            i18n::save_pref("XferExclude", &self.xfer_exclude);
            self.xfer_dialog = false;
        } else {
            self.xfer_dialog = open && !cancel;
        }
    }

    /// Preferences dialog (WinSCP "Preferences > Interface/Commander").
    fn prefs_dialog_ui(&mut self, ctx: &egui::Context) {
        if !self.prefs_open {
            return;
        }
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        let mut theme = self.pref_theme;
        let mut show_hidden = self.pref_show_hidden;
        let mut confirm_delete = self.pref_confirm_delete;
        let mut log_file = self.log_file.clone();
        let mut auto_refresh = self.auto_refresh_secs.to_string();
        let mut explorer = self.pref_explorer;
        let mut external_editor = self.external_editor.clone();
        let mut putty_path = self.putty_path.clone();
        let mut speed_limit = self.speed_limit_kb.to_string();
        let title = self.t("prefs.title");
        let l_theme = self.t("prefs.theme");
        let l_theme_sys = self.t("prefs.theme_system");
        let l_theme_light = self.t("prefs.theme_light");
        let l_theme_dark = self.t("prefs.theme_dark");
        let l_hidden = self.t("prefs.show_hidden");
        let l_confirm = self.t("prefs.confirm_delete");
        let l_logfile = self.t("prefs.log_file");
        let l_browse = self.t("site_dialog.browse");
        let l_autorefresh = self.t("prefs.auto_refresh");
        let l_ext_editor = self.t("prefs.external_editor");
        let l_putty = self.t("prefs.putty_path");
        let l_speed = self.t("prefs.speed_limit");
        let l_interface = self.t("prefs.interface");
        let l_commander = self.t("prefs.commander");
        let l_explorer = self.t("prefs.explorer");
        let l_ok = self.t("common.ok");
        let l_cancel = self.t("common.cancel");
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(l_interface);
                    egui::ComboBox::from_id_salt("pref_interface")
                        .selected_text(if explorer { l_explorer.clone() } else { l_commander.clone() })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut explorer, false, l_commander.clone());
                            ui.selectable_value(&mut explorer, true, l_explorer.clone());
                        });
                });
                ui.horizontal(|ui| {
                    ui.label(l_theme);
                    egui::ComboBox::from_id_salt("pref_theme")
                        .selected_text(match theme {
                            egui::ThemePreference::System => l_theme_sys.clone(),
                            egui::ThemePreference::Light => l_theme_light.clone(),
                            egui::ThemePreference::Dark => l_theme_dark.clone(),
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut theme, egui::ThemePreference::System, l_theme_sys);
                            ui.selectable_value(&mut theme, egui::ThemePreference::Light, l_theme_light);
                            ui.selectable_value(&mut theme, egui::ThemePreference::Dark, l_theme_dark);
                        });
                });
                ui.checkbox(&mut show_hidden, l_hidden);
                ui.add_space(6.0);
                ui.label(l_commander);
                ui.checkbox(&mut confirm_delete, l_confirm);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(l_autorefresh);
                    ui.add(
                        egui::TextEdit::singleline(&mut auto_refresh)
                            .desired_width(50.0),
                    );
                    ui.small(self.t("prefs.auto_refresh_hint"));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(l_logfile);
                    ui.add(
                        egui::TextEdit::singleline(&mut log_file)
                            .hint_text(self.t("prefs.log_file_hint")),
                    );
                    if ui.button(l_browse).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("rustyscp.log")
                            .save_file()
                        {
                            log_file = path.display().to_string();
                        }
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(l_ext_editor);
                    ui.add(
                        egui::TextEdit::singleline(&mut external_editor)
                            .hint_text(self.t("prefs.external_editor_hint")),
                    );
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(l_putty);
                    ui.add(
                        egui::TextEdit::singleline(&mut putty_path)
                            .hint_text("putty"),
                    );
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(l_speed);
                    ui.add(
                        egui::TextEdit::singleline(&mut speed_limit)
                            .desired_width(70.0),
                    );
                    ui.small(self.t("prefs.speed_limit_hint"));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(l_ok).clicked() {
                        apply = true;
                    }
                    if ui.button(l_cancel).clicked() {
                        cancel = true;
                    }
                });
            });
        if apply {
            self.pref_theme = theme;
            self.pref_show_hidden = show_hidden;
            self.pref_confirm_delete = confirm_delete;
            self.log_file = log_file;
            self.auto_refresh_secs = auto_refresh.trim().parse().unwrap_or(0);
            self.pref_explorer = explorer;
            self.external_editor = external_editor.trim().to_string();
            self.putty_path = putty_path.trim().to_string();
            self.speed_limit_kb = speed_limit.trim().parse().unwrap_or(0);
            backend::set_speed_limit(self.speed_limit_kb.saturating_mul(1024));
            i18n::save_pref("InterfaceMode", if explorer { "explorer" } else { "commander" });
            i18n::save_pref("AutoRefreshSecs", &self.auto_refresh_secs.to_string());
            i18n::save_pref("ExternalEditor", &self.external_editor);
            i18n::save_pref("PuttyPath", &self.putty_path);
            i18n::save_pref("SpeedLimitKBs", &self.speed_limit_kb.to_string());
            i18n::save_pref("Theme", theme.name());
            i18n::save_pref("ShowHidden", if show_hidden { "1" } else { "0" });
            i18n::save_pref("ConfirmDelete", if confirm_delete { "1" } else { "0" });
            i18n::save_pref("LogFile", &self.log_file);
            self.prefs_open = false;
        } else {
            self.prefs_open = open && !cancel;
        }
    }

    // ----- Console -----
    fn console_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong(self.t("console.title"));
            ui.separator();
            if ui.button(&self.t("console.clear")).clicked() {
                self.console_lines.clear();
            }
        });
        egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            for line in &self.console_lines {
                ui.monospace(line);
            }
        });
        ui.horizontal(|ui| {
            let hint = self.t("console.hint_command");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.console_input)
                    .desired_width(f32::INFINITY)
                    .hint_text(hint),
            );
            let cmd = self.console_input.trim().to_string();
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !cmd.is_empty() {
                self.log(format!("> {}", cmd));
                // Forward the command to the remote shell when connected.
                let active = self.active;
                if self.sessions[active].remote_connected() {
                    self.sessions[active].remote_send(RemoteCmd::Exec { command: cmd });
                }
                self.console_input.clear();
            }
        });
    }

    // ----- Status bar -----
    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(&self.status_message);
            ui.separator();
            let s = &self.sessions[self.active];
            ui.label(if s.remote_connected() {
                self.tf("general.status_connected", &[("name", &s.name), ("proto", &s.remote_proto), ("path", &s.remote_path)])
            } else if s.remote_loading {
                self.tf("general.status_connecting", &[("name", &s.name)])
            } else {
                self.t("general.status_disconnected")
            });
        });
    }

    // ----- New session dialog -----
    fn dialogs(&mut self, ctx: &egui::Context) {
        if self.open_session_dialog {
            let mut open = true;
            egui::Window::new(self.t("session_dialog.title"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(ctx, |ui| {
                    egui::Grid::new("session_grid").num_columns(2).show(ui, |ui| {
                        // Saved-site picker: selecting one fills the form.
                        ui.label(self.t("session_dialog.site"));
                        {
                            let site_names: Vec<String> =
                                self.sites.iter().map(|s| s.full_name()).collect();
                            let selected = if self.site_pick < self.sites.len() {
                                self.sites[self.site_pick].full_name()
                            } else {
                                self.t("session_dialog.site_none")
                            };
                            egui::ComboBox::from_id_salt("site_pick")
                                .selected_text(selected)
                                .show_ui(ui, |ui| {
                                    if ui
                                        .selectable_label(
                                            self.site_pick == usize::MAX,
                                            self.t("session_dialog.site_none"),
                                        )
                                        .clicked()
                                    {
                                        self.site_pick = usize::MAX;
                                    }
                                    for (i, name) in site_names.iter().enumerate() {
                                        if ui
                                            .selectable_label(self.site_pick == i, name)
                                            .clicked()
                                        {
                                            self.site_pick = i;
                                            let site = self.sites[i].clone();
                                            self.session_name_input = site.name.clone();
                                            self.host_input = site.host.clone();
                                            self.user_input = site.user.clone();
                                            self.proto_sel = site.protocol;
                                            self.port_input = site.port.to_string();
                                            self.auth_kind = match site.auth {
                                                site_manager::SiteAuth::Password => AuthKind::Password,
                                                site_manager::SiteAuth::PrivateKey => AuthKind::PrivateKey,
                                                site_manager::SiteAuth::Agent => AuthKind::Agent,
                                                site_manager::SiteAuth::KeyboardInteractive => AuthKind::KeyboardInteractive,
                                            };
                                            self.pass_input =
                                                site.password.clone().unwrap_or_default();
                                            self.key_path_input = site.key_path.clone();
                                            self.key_pass_input =
                                                site.key_passphrase.clone().unwrap_or_default();
                                            self.proxy_sel = match site.proxy_kind.as_str() {
                                                "socks4" => 1,
                                                "socks5" => 2,
                                                "http" => 3,
                                                _ => 0,
                                            };
                                            self.proxy_host_input = site.proxy_host.clone();
                                            self.proxy_port_input = site.proxy_port.to_string();
                                            self.proxy_user_input = site.proxy_user.clone();
                                            self.proxy_pass_input =
                                                site.proxy_password.clone().unwrap_or_default();
                                        }
                                    }
                                });
                        }
                        ui.end_row();
                        ui.label(self.t("session_dialog.name"));
                        ui.text_edit_singleline(&mut self.session_name_input);
                        ui.end_row();
                        ui.label(self.t("session_dialog.host"));
                        ui.text_edit_singleline(&mut self.host_input);
                        ui.end_row();
                        ui.label(self.t("session_dialog.protocol"));
                        ui.horizontal(|ui| {
                            for p in [Protocol::Sftp, Protocol::Scp, Protocol::Ftp, Protocol::Ftps, Protocol::Webdav, Protocol::Webdavs] {
                                if ui
                                    .selectable_label(self.proto_sel == p, p.label())
                                    .clicked()
                                {
                                    self.proto_sel = p;
                                    self.port_input = p.default_port().to_string();
                                }
                            }
                        });
                        ui.end_row();
                        ui.label(self.t("session_dialog.port"));
                        ui.text_edit_singleline(&mut self.port_input);
                        ui.end_row();
                        ui.label(self.t("session_dialog.proxy"));
                        ui.horizontal(|ui| {
                            for (i, label) in [
                                (0usize, self.t("session_dialog.proxy_none")),
                                (1, "SOCKS4".to_string()),
                                (2, "SOCKS5".to_string()),
                                (3, "HTTP".to_string()),
                            ] {
                                if ui.selectable_label(self.proxy_sel == i, label).clicked() {
                                    self.proxy_sel = i;
                                }
                            }
                        });
                        ui.end_row();
                        if self.proxy_sel > 0 {
                            ui.label(self.t("session_dialog.proxy_host"));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.proxy_host_input)
                                        .hint_text("127.0.0.1"),
                                );
                                ui.label(self.t("session_dialog.port"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.proxy_port_input)
                                        .desired_width(60.0),
                                );
                            });
                            ui.end_row();
                            ui.label(self.t("session_dialog.proxy_user"));
                            ui.text_edit_singleline(&mut self.proxy_user_input);
                            ui.end_row();
                            ui.label(self.t("session_dialog.proxy_password"));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.proxy_pass_input)
                                    .password(true),
                            );
                            ui.end_row();
                        }
                        ui.label(self.t("session_dialog.user"));
                        ui.text_edit_singleline(&mut self.user_input);
                        ui.end_row();
                        ui.label(self.t("session_dialog.auth"));
                        ui.horizontal(|ui| {
                            let ssh_auth = matches!(self.proto_sel, Protocol::Sftp | Protocol::Scp);
                            for (kind, label) in [
                                (AuthKind::Password, self.t("session_dialog.auth_password")),
                                (AuthKind::PrivateKey, self.t("session_dialog.auth_private_key")),
                                (AuthKind::Agent, self.t("session_dialog.auth_agent")),
                                (AuthKind::KeyboardInteractive, self.t("session_dialog.auth_ki")),
                            ] {
                                if !ssh_auth
                                    && matches!(kind, AuthKind::Agent | AuthKind::KeyboardInteractive)
                                {
                                    continue;
                                }
                                if ui.selectable_label(self.auth_kind == kind, label).clicked() {
                                    self.auth_kind = kind;
                                }
                            }
                        });
                        ui.end_row();
                        match self.auth_kind {
                            AuthKind::Password => {
                                ui.label(self.t("session_dialog.password_field"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.pass_input).password(true),
                                );
                            }
                            AuthKind::PrivateKey => {
                                ui.label(self.t("session_dialog.key_file"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.key_path_input)
                                        .hint_text("C:\\Users\\moi\\.ssh\\id_ed25519"),
                                );
                                ui.end_row();
                                ui.label(self.t("session_dialog.passphrase"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.key_pass_input)
                                        .password(true),
                                );
                            }
                            AuthKind::Agent | AuthKind::KeyboardInteractive => {}
                        }
                        ui.end_row();
                        if matches!(self.proto_sel, Protocol::Sftp | Protocol::Scp) {
                            let fwd_label = self.t("session_dialog.agent_forward");
                            ui.checkbox(&mut self.agent_forward_input, fwd_label);
                            ui.end_row();
                        }
                        if matches!(self.proto_sel, Protocol::Ftp | Protocol::Ftps) {
                            let pasv_label = self.t("session_dialog.ftp_passive");
                            ui.checkbox(&mut self.ftp_passive_input, pasv_label);
                            ui.end_row();
                        }
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button(self.t("common.ok")).clicked() {
                            let host = self.host_input.trim().to_string();
                            if host.is_empty() {
                                self.log(self.t("session_dialog.host_required"));
                            } else {
                                let port: u16 = self
                                    .port_input
                                    .trim()
                                    .parse()
                                    .unwrap_or_else(|_| self.proto_sel.default_port());
                                let name = if self.session_name_input.is_empty() {
                                    format!("{}@{}", self.user_input, host)
                                } else {
                                    self.session_name_input.clone()
                                };
                                let ssh_auth = matches!(
                                    self.proto_sel,
                                    Protocol::Sftp | Protocol::Scp
                                );
                                let auth = match self.auth_kind {
                                    AuthKind::PrivateKey if ssh_auth => AuthMethod::PrivateKey {
                                        path: self.key_path_input.trim().to_string(),
                                        passphrase: if self.key_pass_input.is_empty() {
                                            None
                                        } else {
                                            Some(self.key_pass_input.clone())
                                        },
                                    },
                                    AuthKind::Agent if ssh_auth => AuthMethod::Agent,
                                    AuthKind::KeyboardInteractive if ssh_auth => {
                                        AuthMethod::KeyboardInteractive
                                    }
                                    _ => AuthMethod::Password(self.pass_input.clone()),
                                };
                                let mut s = Session::new(&name);
                                s.remote_path = "/".to_string();
                                s.pending_cd = self.cli_remote_path.take();
                                if self.site_pick < self.sites.len() {
                                    s.tab_color = site_color(&self.sites[self.site_pick].color);
                                }
                                s.connect_remote(ConnectParams {
                                    protocol: self.proto_sel,
                                    host: host.clone(),
                                    port,
                                    user: self.user_input.clone(),
                                    auth,
                                    proxy: self.proxy_params(),
                                    agent_forward: self.agent_forward_input
                                        && matches!(
                                            self.proto_sel,
                                            Protocol::Sftp | Protocol::Scp
                                        ),
                                    ftp_passive: self.ftp_passive_input,
                                });
                                self.sessions.push(s);
                                self.active = self.sessions.len() - 1;
                                self.open_session_dialog = false;
                                self.log(self.tf("log.session_opening", &[("name", &name), ("host", &host), ("port", &port.to_string())]));
                            }
                        }
                        if ui.button(self.t("common.cancel")).clicked() {
                            self.open_session_dialog = false;
                            self.cli_remote_path = None;
                        }
                    });
                });
            if !open {
                self.open_session_dialog = false;
                self.cli_remote_path = None;
            }
        }

        // ----- Host key verification dialog -----
        if let Some(idx) = self.sessions.iter().position(|s| s.pending_hostkey.is_some()) {
            let mut trust = false;
            let mut reject = false;
            {
                let q = self.sessions[idx].pending_hostkey.as_ref().unwrap();
                let mut open = true;
                egui::Window::new(self.t("hostkey_dialog.title"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .open(&mut open)
                    .show(ctx, |ui| {
                        if q.changed {
                            ui.colored_label(
                                egui::Color32::YELLOW,
                                self.t("hostkey_dialog.changed_warn"),
                            );
                            ui.add_space(6.0);
                        } else {
                            ui.label(self.t("hostkey_dialog.unknown"));
                        }
                        ui.label(self.tf("hostkey_dialog.server", &[("host", &q.host), ("port", &q.port.to_string())]));
                        ui.label(self.tf("hostkey_dialog.type", &[("algo", &q.algo)]));
                        ui.label(egui::RichText::new(&q.fingerprint).monospace().strong());
                        ui.label(self.t("hostkey_dialog.fingerprint_hint"));
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button(self.t("hostkey_dialog.trust")).clicked() {
                                trust = true;
                            }
                            if ui.button(self.t("hostkey_dialog.reject")).clicked() {
                                reject = true;
                            }
                        });
                    });
                if !open {
                    reject = true;
                }
            }
            if trust || reject {
                if let Some(r) = &self.sessions[idx].remote {
                    let _ = r.hostkey_tx.send(trust);
                }
                self.sessions[idx].pending_hostkey = None;
            }
        }

        // ----- Keyboard-interactive authentication dialog -----
        if let Some(idx) = self.sessions.iter().position(|s| s.pending_ki.is_some()) {
            let mut submit = false;
            let mut cancel = false;
            {
                let title = self.t("ki_dialog.title");
                let ok_label = self.t("common.ok");
                let cancel_label = self.t("common.cancel");
                let mut open = true;
                egui::Window::new(title)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .open(&mut open)
                    .show(ctx, |ui| {
                        let ki = self.sessions[idx].pending_ki.as_mut().unwrap();
                        if ki.answers.len() != ki.prompts.len() {
                            ki.answers = vec![String::new(); ki.prompts.len()];
                        }
                        if !ki.name.is_empty() {
                            ui.strong(&ki.name);
                        }
                        if !ki.instructions.is_empty() {
                            ui.small(&ki.instructions);
                        }
                        ui.add_space(6.0);
                        let prompts = ki.prompts.clone();
                        for (i, (prompt, echo)) in prompts.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(prompt);
                                ui.add(
                                    egui::TextEdit::singleline(&mut ki.answers[i])
                                        .password(!echo)
                                        .desired_width(220.0),
                                );
                            });
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button(ok_label).clicked() {
                                submit = true;
                            }
                            if ui.button(cancel_label).clicked() {
                                cancel = true;
                            }
                        });
                    });
                if !open {
                    cancel = true;
                }
            }
            if submit || cancel {
                if let Some(ki) = self.sessions[idx].pending_ki.take() {
                    let answers = if submit {
                        ki.answers
                    } else {
                        vec![String::new(); ki.prompts.len()]
                    };
                    if let Some(r) = &self.sessions[idx].remote {
                        let _ = r.ki_tx.send(answers);
                    }
                }
            }
        }

        // ----- Remote operation dialog (mkdir / rename / chmod) -----
        let op_snapshot = self.op_dialog.as_ref().map(|o| {
            (o.kind, o.path.clone(), o.input.clone())
        });
        if let Some((kind, op_path, mut input)) = op_snapshot {
            let mut open = true;
            let title = match kind {
                OpKind::Mkdir => self.t("op_dialog.mkdir_title"),
                OpKind::Rename => self.t("op_dialog.rename_title"),
                OpKind::Chmod => self.t("op_dialog.chmod_title"),
                OpKind::LocalMkdir => self.t("op_dialog.local_mkdir_title"),
            };
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.label(self.tf("op_dialog.path_label", &[("path", &op_path)]));
                    ui.add_space(6.0);
                    let hint = match kind {
                        OpKind::Mkdir | OpKind::LocalMkdir => self.t("op_dialog.hint_mkdir"),
                        OpKind::Rename => self.t("op_dialog.hint_rename"),
                        OpKind::Chmod => self.t("op_dialog.hint_chmod"),
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut input).hint_text(hint),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button(self.t("common.ok")).clicked() {
                            confirmed = true;
                        }
                        if ui.button(self.t("common.cancel")).clicked() {
                            cancelled = true;
                        }
                    });
                });
            if !open {
                cancelled = true;
            }
            // Persist the typed text back into the dialog state.
            if let Some(op) = &mut self.op_dialog {
                op.input = input.clone();
            }
            if confirmed {
                self.op_dialog = None;
                let value = input.trim().to_string();
                if !value.is_empty() {
                    let active = self.active;
                    match kind {
                        OpKind::Mkdir => {
                            let path = join_remote(&op_path, &value);
                            self.sessions[active].remote_send(RemoteCmd::Mkdir(path));
                        }
                        OpKind::LocalMkdir => {
                            let dir = PathBuf::from(&op_path).join(&value);
                            match std::fs::create_dir_all(&dir) {
                                Ok(()) => {
                                    self.sessions[active].refresh_local();
                                    self.log(self.tf("log.local_mkdir", &[("path", &dir.display().to_string())]));
                                }
                                Err(err) => self.log(format!("MKDIR {}: {err}", dir.display())),
                            }
                        }
                        OpKind::Rename => {
                            let dir = remote_parent(&op_path);
                            let to = join_remote(&dir, &value);
                            self.sessions[active].remote_send(RemoteCmd::Rename {
                                from: op_path,
                                to,
                            });
                        }
                        OpKind::Chmod => {
                            if let Ok(mode) =
                                u32::from_str_radix(value.trim_start_matches('0'), 8)
                            {
                                self.sessions[active].remote_send(RemoteCmd::Chmod {
                                    path: op_path,
                                    mode,
                                });
                            } else {
                                self.log(self.t("op_dialog.chmod_invalid"));
                            }
                        }
                    }
                }
            } else if cancelled {
                self.op_dialog = None;
            }
        }

        // ----- Site Manager + site edit dialogs -----
        self.site_manager_ui(ctx);
        self.site_dialog_ui(ctx);
        // ----- File operation dialogs -----
        self.props_dialog_ui(ctx);
        self.confirm_delete_ui(ctx);
        self.find_dialog_ui(ctx);
        self.sync_dialog_ui(ctx);
        self.editor_ui(ctx);
        self.xfer_settings_dialog(ctx);
        self.prefs_dialog_ui(ctx);
        self.url_dialog_ui(ctx);
        self.bookmarks_ui(ctx);
        self.custom_cmds_ui(ctx);
        self.remote_copy_ui(ctx);
        self.tunnel_dialog_ui(ctx);
    }

    /// Prefill the session dialog from a saved site (WinSCP "Login").
    fn fill_session_from_site(&mut self, site: &site_manager::Site) {
        self.session_name_input = site.name.clone();
        self.host_input = site.host.clone();
        self.user_input = site.user.clone();
        self.proto_sel = site.protocol;
        self.port_input = site.port.to_string();
        self.auth_kind = match site.auth {
            site_manager::SiteAuth::Password => AuthKind::Password,
            site_manager::SiteAuth::PrivateKey => AuthKind::PrivateKey,
            site_manager::SiteAuth::Agent => AuthKind::Agent,
            site_manager::SiteAuth::KeyboardInteractive => AuthKind::KeyboardInteractive,
        };
        self.pass_input = site.password.clone().unwrap_or_default();
        self.key_path_input = site.key_path.clone();
        self.key_pass_input = site.key_passphrase.clone().unwrap_or_default();
        self.proxy_sel = match site.proxy_kind.as_str() {
            "socks4" => 1,
            "socks5" => 2,
            "http" => 3,
            _ => 0,
        };
        self.proxy_host_input = site.proxy_host.clone();
        self.proxy_port_input = site.proxy_port.to_string();
        self.proxy_user_input = site.proxy_user.clone();
        self.proxy_pass_input = site.proxy_password.clone().unwrap_or_default();
        self.site_pick = self
            .sites
            .iter()
            .position(|s| s.full_name() == site.full_name())
            .unwrap_or(usize::MAX);
        self.open_session_dialog = true;
    }

    // ----- Workspace (saved set of open sessions) -----

    /// Saves every session that has connection parameters: tabs are
    /// stored as `workspace.N` lines, secrets go to the keyring under
    /// `workspace:{i}` / `workspacek:{i}` accounts.
    fn save_workspace(&mut self) {
        let mut lines = Vec::new();
        let mut secrets: Vec<(usize, String, String)> = Vec::new();
        for s in &self.sessions {
            let Some(p) = &s.conn_params else { continue };
            let (auth_tag, key_path, password, key_pass) = match &p.auth {
                AuthMethod::Password(pw) => ("password", String::new(), pw.clone(), String::new()),
                AuthMethod::PrivateKey { path, passphrase } => (
                    "key",
                    path.clone(),
                    String::new(),
                    passphrase.clone().unwrap_or_default(),
                ),
                AuthMethod::Agent => ("agent", String::new(), String::new(), String::new()),
                AuthMethod::KeyboardInteractive => {
                    ("ki", String::new(), String::new(), String::new())
                }
            };
            let proxy_kind = p
                .proxy
                .as_ref()
                .map(|px| match px.kind {
                    ProxyKind::Socks4 => "socks4",
                    ProxyKind::Socks5 => "socks5",
                    ProxyKind::Http => "http",
                })
                .unwrap_or("")
                .to_string();
            let (proxy_host, proxy_port, proxy_user, proxy_pass) = match &p.proxy {
                Some(px) => (
                    px.host.clone(),
                    px.port.to_string(),
                    px.user.clone().unwrap_or_default(),
                    px.pass.clone().unwrap_or_default(),
                ),
                None => (String::new(), String::new(), String::new(), String::new()),
            };
            lines.push(format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                s.name,
                p.protocol.label(),
                p.host,
                p.port,
                p.user,
                auth_tag,
                key_path,
                s.remote_path,
                s.local_path.display(),
                proxy_kind,
                proxy_host,
                proxy_port,
                proxy_user,
                if p.ftp_passive { "1" } else { "0" }
            ));
            secrets.push((lines.len() - 1, password, key_pass));
            if !proxy_pass.is_empty() {
                let _ = site_manager::keyring_set_account(
                    &format!("workspacep:{}", lines.len() - 1),
                    &proxy_pass,
                );
            } else {
                site_manager::keyring_delete_account(&format!(
                    "workspacep:{}",
                    lines.len() - 1
                ));
            }
        }
        save_named_list("workspace", &lines);
        for (i, pw, kpp) in secrets {
            let acct = format!("workspace:{i}");
            if pw.is_empty() {
                site_manager::keyring_delete_account(&acct);
            } else {
                let _ = site_manager::keyring_set_account(&acct, &pw);
            }
            let acct = format!("workspacek:{i}");
            if kpp.is_empty() {
                site_manager::keyring_delete_account(&acct);
            } else {
                let _ = site_manager::keyring_set_account(&acct, &kpp);
            }
        }
        self.log(self.tf("log.workspace_saved", &[("n", &lines.len().to_string())]));
    }

    /// Restores a saved workspace: recreates the tabs and reconnects
    /// every session (passwords come back from the keyring).
    fn open_workspace(&mut self) {
        let items = load_named_list("workspace");
        if items.is_empty() {
            self.log(self.t("log.workspace_empty"));
            return;
        }
        let mut restored = 0usize;
        self.sessions.clear();
        for (i, line) in items.iter().enumerate() {
            let f: Vec<&str> = line.split('|').collect();
            if f.len() < 9 {
                continue;
            }
            let proto = match f[1] {
                "SCP" => Protocol::Scp,
                "FTP" => Protocol::Ftp,
                "FTPS" => Protocol::Ftps,
                "WebDAV" => Protocol::Webdav,
                "WebDAVS" => Protocol::Webdavs,
                _ => Protocol::Sftp,
            };
            let port: u16 = f[3].parse().unwrap_or_else(|_| proto.default_port());
            let auth = match f[5] {
                "key" => AuthMethod::PrivateKey {
                    path: f[6].to_string(),
                    passphrase: site_manager::keyring_get_account(&format!("workspacek:{i}")),
                },
                "agent" => AuthMethod::Agent,
                "ki" => AuthMethod::KeyboardInteractive,
                _ => AuthMethod::Password(
                    site_manager::keyring_get_account(&format!("workspace:{i}"))
                        .unwrap_or_default(),
                ),
            };
            let proxy_kind = match f.get(9).copied().unwrap_or("") {
                "socks4" => Some(ProxyKind::Socks4),
                "socks5" => Some(ProxyKind::Socks5),
                "http" => Some(ProxyKind::Http),
                _ => None,
            };
            let proxy = proxy_kind.map(|kind| ProxyParams {
                kind,
                host: f.get(10).copied().unwrap_or("").to_string(),
                port: f.get(11).and_then(|v| v.parse().ok()).unwrap_or(1080),
                user: f.get(12).copied().filter(|u| !u.is_empty()).map(str::to_string),
                pass: site_manager::keyring_get_account(&format!("workspacep:{i}")),
            });
            let mut s = Session::new(f[0]);
            s.local_path = PathBuf::from(f[8]);
            s.remote_path = f[7].to_string();
            s.refresh_local();
            s.connect_remote(ConnectParams {
                protocol: proto,
                host: f[2].to_string(),
                port,
                user: f[4].to_string(),
                auth,
                proxy,
                agent_forward: false,
                ftp_passive: f.get(14).copied() != Some("0"),
            });
            self.sessions.push(s);
            restored += 1;
        }
        if self.sessions.is_empty() {
            self.sessions.push(Session::new(&self.t("general.session_local")));
        }
        self.active = 0;
        self.log(self.tf("log.workspace_opened", &[("n", &restored.to_string())]));
    }

    fn save_sites(&mut self) {
        site_manager::save_sites(&self.sites);
    }

    // ----- Site Manager window -----
    fn site_manager_ui(&mut self, ctx: &egui::Context) {
        if !self.site_manager_open {
            return;
        }
        let mut open = true;
        let mut close_requested = false;
        let mut action: Option<SiteAction> = None;
        egui::Window::new(self.t("site_manager.title"))
            .collapsible(false)
            .resizable(true)
            .default_size([560.0, 420.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // Site tree grouped by folder.
                    egui::ScrollArea::vertical()
                        .max_height(360.0)
                        .show(ui, |ui| {
                            if self.sites.is_empty() {
                                ui.label(self.t("site_manager.empty"));
                            }
                            // Collect folder -> site indices (folders sorted).
                            let mut folders: std::collections::BTreeMap<String, Vec<usize>> =
                                std::collections::BTreeMap::new();
                            for (i, site) in self.sites.iter().enumerate() {
                                folders
                                    .entry(site.folder.clone())
                                    .or_default()
                                    .push(i);
                            }
                            for (folder, idxs) in folders {
                                if folder.is_empty() {
                                    for i in idxs {
                                        self.site_row(ui, i);
                                    }
                                } else {
                                    egui::CollapsingHeader::new(
                                        egui::RichText::new(&folder).strong(),
                                    )
                                    .default_open(true)
                                    .show(ui, |ui| {
                                        ui.indent("site_folder", |ui| {
                                            for i in idxs {
                                                self.site_row(ui, i);
                                            }
                                        });
                                    });
                                }
                            }
                        });
                    ui.separator();
                    ui.vertical(|ui| {
                        ui.strong(self.t("site_manager.actions"));
                        ui.add_space(4.0);
                        if ui
                            .button(self.t("site_manager.login"))
                            .clicked()
                        {
                            if let Some(i) = self.site_sel {
                                action = Some(SiteAction::Login(i));
                            }
                        }
                        if ui.button(self.t("site_manager.new")).clicked() {
                            action = Some(SiteAction::New);
                        }
                        if ui
                            .button(self.t("site_manager.edit"))
                            .clicked()
                        {
                            if let Some(i) = self.site_sel {
                                action = Some(SiteAction::Edit(i));
                            }
                        }
                        if ui
                            .button(self.t("site_manager.duplicate"))
                            .clicked()
                        {
                            if let Some(i) = self.site_sel {
                                action = Some(SiteAction::Duplicate(i));
                            }
                        }
                        if ui
                            .button(self.t("site_manager.delete"))
                            .clicked()
                        {
                            if let Some(i) = self.site_sel {
                                action = Some(SiteAction::Delete(i));
                            }
                        }
                        ui.separator();
                        if ui.button(self.t("site_manager.import")).clicked() {
                            action = Some(SiteAction::Import);
                        }
                        ui.add_space(8.0);
                        if ui.button(self.t("common.close")).clicked() {
                            close_requested = true;
                        }
                    });
                });
            });
        if !open || close_requested {
            self.site_manager_open = false;
        }
        match action {
            Some(SiteAction::Login(i)) => {
                let site = self.sites[i].clone();
                // Direct connect when the site already has credentials
                // stored; otherwise open the pre-filled login dialog.
                let has_secret = match site.auth {
                    site_manager::SiteAuth::Password => site
                        .password
                        .as_deref()
                        .map(|p| !p.is_empty())
                        .unwrap_or(false),
                    site_manager::SiteAuth::PrivateKey => !site.key_path.is_empty(),
                    site_manager::SiteAuth::Agent | site_manager::SiteAuth::KeyboardInteractive => {
                        true
                    }
                };
                if has_secret {
                    let params = site.to_params();
                    let name = site.full_name();
                    let local = site.local_dir.clone();
                    let color = site.color.clone();
                    let mut s = Session::new(&name);
                    if !local.is_empty() {
                        s.local_path = PathBuf::from(&local);
                    }
                    s.tab_color = site_color(&color);
                    s.remote_path = "/".to_string();
                    s.refresh_local();
                    s.connect_remote(params);
                    self.sessions.push(s);
                    self.active = self.sessions.len() - 1;
                    self.log(self.tf("log.session_opening", &[
                        ("name", &name),
                        ("host", &site.host),
                        ("port", &site.port.to_string()),
                    ]));
                } else {
                    self.fill_session_from_site(&site);
                }
            }
            Some(SiteAction::New) => {
                self.site_dialog = Some(SiteDialog::blank(&self.t("site_dialog.default_name")));
            }
            Some(SiteAction::Edit(i)) => {
                self.site_dialog = Some(SiteDialog::from_site(i, &self.sites[i]));
            }
            Some(SiteAction::Duplicate(i)) => {
                let mut site = self.sites[i].clone();
                site.name = format!("{} copy", site.name);
                self.sites.push(site);
                self.sites.sort_by(|a, b| a.full_name().cmp(&b.full_name()));
                self.save_sites();
            }
            Some(SiteAction::Delete(i)) => {
                let site = self.sites.remove(i);
                site_manager::delete_site_credentials(&site);
                self.site_sel = None;
                self.save_sites();
            }
            Some(SiteAction::Import) => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("WinSCP.ini", &["ini"])
                    .pick_file()
                {
                    match site_manager::import_winscp_ini(&path) {
                        Ok(imported) => {
                            let n = imported.len();
                            site_manager::merge_sites(&mut self.sites, imported);
                            self.save_sites();
                            self.log(self.tf("log.sites_imported", &[("n", &n.to_string()), ("path", &path.display().to_string())]));
                        }
                        Err(err) => self.log(format!("Import failed: {err}")),
                    }
                }
            }
            None => {}
        }
    }

    fn site_row(&mut self, ui: &mut egui::Ui, i: usize) {
        let site = &self.sites[i];
        let label = if site.folder.is_empty() {
            site.full_name()
        } else {
            format!("  {}", site.name)
        };
        let proto = site.protocol.label();
        let text = format!("{label}  ({proto} — {}@{})", site.user, site.host);
        if ui.selectable_label(self.site_sel == Some(i), text).clicked() {
            self.site_sel = Some(i);
        }
    }

    // ----- Site edit dialog -----
    fn site_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(mut dlg) = self.site_dialog.take() else {
            return;
        };
        let mut open = true;
        let mut confirmed = false;
        let mut cancelled = false;
        let title = if dlg.index.is_some() {
            self.t("site_dialog.title_edit")
        } else {
            self.t("site_dialog.title_new")
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                egui::Grid::new("site_grid").num_columns(2).show(ui, |ui| {
                    ui.label(self.t("site_dialog.name"));
                    ui.text_edit_singleline(&mut dlg.name);
                    ui.end_row();
                    ui.label(self.t("site_dialog.folder"));
                    ui.add(
                        egui::TextEdit::singleline(&mut dlg.folder)
                            .hint_text(self.t("site_dialog.folder_hint")),
                    );
                    ui.end_row();
                    ui.label(self.t("site_dialog.host"));
                    ui.text_edit_singleline(&mut dlg.host_input);
                    ui.end_row();
                    ui.label(self.t("site_dialog.protocol"));
                    ui.horizontal(|ui| {
                        for p in [Protocol::Sftp, Protocol::Scp, Protocol::Ftp, Protocol::Ftps, Protocol::Webdav, Protocol::Webdavs] {
                            if ui.selectable_label(dlg.proto_sel == p, p.label()).clicked() {
                                dlg.proto_sel = p;
                                dlg.port_input = p.default_port().to_string();
                            }
                        }
                    });
                    ui.end_row();
                    ui.label(self.t("site_dialog.port"));
                    ui.text_edit_singleline(&mut dlg.port_input);
                    ui.end_row();
                    ui.label(self.t("site_dialog.user"));
                    ui.text_edit_singleline(&mut dlg.user_input);
                    ui.end_row();
                    ui.label(self.t("site_dialog.auth"));
                    ui.horizontal(|ui| {
                        let ssh_auth = matches!(dlg.proto_sel, Protocol::Sftp | Protocol::Scp);
                        for (kind, label) in [
                            (AuthKind::Password, self.t("session_dialog.auth_password")),
                            (AuthKind::PrivateKey, self.t("session_dialog.auth_private_key")),
                            (AuthKind::Agent, self.t("session_dialog.auth_agent")),
                            (AuthKind::KeyboardInteractive, self.t("session_dialog.auth_ki")),
                        ] {
                            if !ssh_auth
                                && matches!(kind, AuthKind::Agent | AuthKind::KeyboardInteractive)
                            {
                                continue;
                            }
                            if ui.selectable_label(dlg.auth_kind == kind, label).clicked() {
                                dlg.auth_kind = kind;
                            }
                        }
                    });
                    ui.end_row();
                    match dlg.auth_kind {
                        AuthKind::Password => {
                            ui.label(self.t("site_dialog.password"));
                            ui.add(
                                egui::TextEdit::singleline(&mut dlg.pass_input).password(true),
                            );
                        }
                        AuthKind::PrivateKey => {
                            ui.label(self.t("site_dialog.key_file"));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut dlg.key_path_input)
                                        .hint_text(self.t("session_dialog.key_hint")),
                                );
                                if ui.button(self.t("site_dialog.browse")).clicked() {
                                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                                        dlg.key_path_input = path.display().to_string();
                                    }
                                }
                            });
                            ui.end_row();
                            ui.label(self.t("site_dialog.passphrase"));
                            ui.add(
                                egui::TextEdit::singleline(&mut dlg.key_pass_input).password(true),
                            );
                        }
                        AuthKind::Agent | AuthKind::KeyboardInteractive => {}
                    }
                    ui.end_row();
                    ui.label(self.t("site_dialog.local_dir"));
                    ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut dlg.local_dir_input);
                        if ui.button(self.t("site_dialog.browse")).clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                dlg.local_dir_input = path.display().to_string();
                            }
                        }
                    });
                    ui.end_row();
                    ui.label(self.t("site_dialog.description"));
                    ui.text_edit_singleline(&mut dlg.desc_input);
                    ui.end_row();
                    ui.label(self.t("site_dialog.color"));
                    ui.add(
                        egui::TextEdit::singleline(&mut dlg.color_input)
                            .hint_text(self.t("site_dialog.color_hint")),
                    );
                    ui.end_row();
                    ui.label(self.t("session_dialog.proxy"));
                    ui.horizontal(|ui| {
                        for (kind, label) in [
                            ("", self.t("session_dialog.proxy_none")),
                            ("socks4", "SOCKS4".to_string()),
                            ("socks5", "SOCKS5".to_string()),
                            ("http", "HTTP".to_string()),
                        ] {
                            if ui
                                .selectable_label(dlg.proxy_kind == kind, label)
                                .clicked()
                            {
                                dlg.proxy_kind = kind.to_string();
                            }
                        }
                    });
                    ui.end_row();
                    if !dlg.proxy_kind.is_empty() {
                        ui.label(self.t("session_dialog.proxy_host"));
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut dlg.proxy_host_input)
                                    .hint_text("127.0.0.1"),
                            );
                            ui.label(self.t("session_dialog.port"));
                            ui.add(
                                egui::TextEdit::singleline(&mut dlg.proxy_port_input)
                                    .desired_width(60.0),
                            );
                        });
                        ui.end_row();
                        ui.label(self.t("session_dialog.proxy_user"));
                        ui.text_edit_singleline(&mut dlg.proxy_user_input);
                        ui.end_row();
                        ui.label(self.t("session_dialog.proxy_password"));
                        ui.add(
                            egui::TextEdit::singleline(&mut dlg.proxy_pass_input)
                                .password(true),
                        );
                        ui.end_row();
                    }
                    if matches!(dlg.proto_sel, Protocol::Ftp | Protocol::Ftps) {
                        let pasv_label = self.t("session_dialog.ftp_passive");
                        ui.checkbox(&mut dlg.ftp_passive, pasv_label);
                        ui.end_row();
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(self.t("common.ok")).clicked() {
                        confirmed = true;
                    }
                    if ui.button(self.t("common.cancel")).clicked() {
                        cancelled = true;
                    }
                });
            });
        if !open {
            cancelled = true;
        }
        if confirmed {
            let site = dlg.to_site();
            if site.name.is_empty() {
                self.log(self.t("site_dialog.name_required"));
            } else {
                match dlg.index {
                    Some(i) => {
                        self.sites[i] = site;
                    }
                    None => self.sites.push(site),
                }
                self.sites.sort_by(|a, b| a.full_name().cmp(&b.full_name()));
                self.save_sites();
            }
        }
        if !cancelled {
            self.site_dialog = Some(dlg);
        }
    }

    // ----- Keyboard shortcuts (WinSCP-style) -----
    fn keyboard_shortcuts(&mut self, ui: &mut egui::Ui) {
        // Don't hijack keys while typing or while a dialog is open.
        if ui.ctx().egui_wants_keyboard_input()
            || self.open_session_dialog
            || self.site_manager_open
            || self.site_dialog.is_some()
            || self.op_dialog.is_some()
            || self.props.is_some()
            || self.confirm_delete.is_some()
            || self.find_open
        {
            return;
        }
        let active = self.active;
        let ctrl_key = |k: egui::Key| ui.input(|i| i.modifiers.ctrl && i.key_pressed(k));
        if ctrl_key(egui::Key::C) {
            self.clipboard_copy(active);
        } else if ctrl_key(egui::Key::V) {
            self.clipboard_paste(active);
        } else if ctrl_key(egui::Key::A) {
            // Select all items of the focused pane.
            match self.pane_focus {
                PaneFocus::Local => {
                    self.local_selected = self.sessions[active]
                        .local_items
                        .iter()
                        .map(|it| it.name.clone())
                        .collect();
                }
                PaneFocus::Remote => {
                    self.remote_selected = self.sessions[active]
                        .remote_items
                        .iter()
                        .map(|it| it.name.clone())
                        .collect();
                }
            }
        } else if ctrl_key(egui::Key::X) {
            // Cut behaves like copy for now (no post-transfer delete yet).
            self.clipboard_copy(active);
        } else {
        let key = |k: egui::Key| ui.input(|i| i.key_pressed(k));
        if key(egui::Key::F5) {
            // Copy: remote selection downloads, local selection uploads.
            if !self.remote_selected.is_empty() && self.sessions[active].remote_connected() {
                self.download_remote_selection(active);
            } else if !self.local_selected.is_empty() {
                self.upload_local_selection(active);
            }
        } else if key(egui::Key::F7) {
            if self.sessions[active].remote_connected() {
                self.op_dialog = Some(OpDialog {
                    kind: OpKind::Mkdir,
                    path: self.sessions[active].remote_path.clone(),
                    input: String::new(),
                });
            } else {
                self.op_dialog = Some(OpDialog {
                    kind: OpKind::LocalMkdir,
                    path: self.sessions[active].local_path.display().to_string(),
                    input: String::new(),
                });
            }
        } else if key(egui::Key::F8) || key(egui::Key::Delete) {
            self.request_delete_selection(active);
        } else if key(egui::Key::F9) {
            self.request_properties(active);
        } else if key(egui::Key::F3) {
            self.find_open = true;
        } else if key(egui::Key::F4) {
            // Edit the selected file (remote preferred, like WinSCP).
            if !self.remote_selected.is_empty() && self.sessions[active].remote_connected() {
                let name = self.remote_selected[0].clone();
                let full = join_remote(&self.sessions[active].remote_path, &name);
                self.open_remote_editor(active, full);
            } else if let Some(name) = self.local_selected.first() {
                let p = self.sessions[active].local_path.join(name);
                self.open_local_editor(p);
            }
        } else if key(egui::Key::F2) {
            // Rename the single selected remote file.
            if self.sessions[active].remote_connected()
                && self.remote_selected.len() == 1
            {
                let name = self.remote_selected[0].clone();
                let full = join_remote(&self.sessions[active].remote_path, &name);
                self.op_dialog = Some(OpDialog {
                    kind: OpKind::Rename,
                    path: full,
                    input: name,
                });
            }
        }
        }
    }

    // ----- Remote console panel -----
    fn remote_console_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong(self.t("remote_console.title"));
            ui.separator();
            if ui.button(&self.t("console.clear")).clicked() {
                self.remote_console_lines.clear();
            }
        });
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .max_height(180.0)
            .show(ui, |ui| {
                for line in &self.remote_console_lines {
                    ui.monospace(line);
                }
            });
        ui.horizontal(|ui| {
            let active = self.active;
            let connected = self.sessions[active].remote_connected();
            let remote_hint = self.t("remote_console.hint");
            let resp = ui.add_enabled(
                connected,
                egui::TextEdit::singleline(&mut self.console_input)
                    .desired_width(f32::INFINITY)
                    .hint_text(remote_hint),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let cmd = self.console_input.trim().to_string();
                if !cmd.is_empty() {
                    self.console_input.clear();
                    if connected {
                        self.remote_console_lines.push(format!("$ {cmd}"));
                        self.sessions[active].remote_send(RemoteCmd::Exec { command: cmd });
                    }
                }
            }
        });
    }

    // ----- Delete with confirmation -----
    fn request_delete_selection(&mut self, active: usize) {
        let mut paths: Vec<(String, bool)> = Vec::new();
        let remote_dir = self.sessions[active].remote_path.clone();
        for name in &self.remote_selected {
            let full = join_remote(&remote_dir, name);
            let is_dir = self
                .sessions[active]
                .remote_items
                .iter()
                .any(|it| it.name == *name && it.is_dir);
            paths.push((full, is_dir));
        }
        if !paths.is_empty() && self.sessions[active].remote_connected() {
            self.confirm_delete = Some(ConfirmDelete { remote: true, paths });
            if !self.pref_confirm_delete {
                self.execute_confirm_delete();
            }
            return;
        }
        // Local selection.
        let local_dir = self.sessions[active].local_path.clone();
        let mut local_paths = Vec::new();
        for name in &self.local_selected {
            let p = local_dir.join(name);
            let is_dir = p.is_dir();
            local_paths.push((p.display().to_string(), is_dir));
        }
        if !local_paths.is_empty() {
            self.confirm_delete = Some(ConfirmDelete { remote: false, paths: local_paths });
            if !self.pref_confirm_delete {
                self.execute_confirm_delete();
            }
        }
    }

    fn execute_confirm_delete(&mut self) {
        let Some(cd) = self.confirm_delete.take() else { return };
        let active = self.active;
        if cd.remote {
            for (path, is_dir) in &cd.paths {
                self.sessions[active].remote_send(RemoteCmd::Remove {
                    path: path.clone(),
                    is_dir: *is_dir,
                });
            }
            self.remote_selected.clear();
        } else {
            for (path, is_dir) in &cd.paths {
                let p = PathBuf::from(path);
                let r = if *is_dir {
                    std::fs::remove_dir_all(&p)
                } else {
                    std::fs::remove_file(&p)
                };
                match r {
                    Ok(()) => self.log(self.tf("log.deleted", &[("path", path)])),
                    Err(err) => self.log(format!("DELETE {path}: {err}")),
                }
            }
            self.local_selected.clear();
            self.sessions[active].refresh_local();
        }
    }

    // ----- Properties (F9) -----
    fn request_properties(&mut self, active: usize) {
        if !self.remote_selected.is_empty() && self.sessions[active].remote_connected() {
            let name = self.remote_selected[0].clone();
            let full = join_remote(&self.sessions[active].remote_path, &name);
            self.props_pending = Some(full.clone());
            self.sessions[active].remote_send(RemoteCmd::Stat(full));
            return;
        }
        if let Some(name) = self.local_selected.first() {
            let path = self.sessions[active].local_path.join(name);
            self.open_props_local(&path);
        }
    }

    fn open_props_local(&mut self, path: &Path) {
        let meta = std::fs::metadata(path).ok();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        let mut rows = vec![
            (self.t("props.name"), name),
            (self.t("props.path"), path.display().to_string()),
            (
                self.t("props.type"),
                if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
                    self.t("props.type_dir")
                } else {
                    self.t("props.type_file")
                },
            ),
        ];
        if let Some(m) = &meta {
            rows.push((
                self.t("props.size"),
                if m.is_dir() { "-".into() } else { format_size(m.len()) },
            ));
            if let Ok(t) = m.modified() {
                if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
                    rows.push((self.t("props.modified"), fmt_date(d.as_secs())));
                }
            }
        }
        self.props = Some(PropsDialog {
            title: self.tf("props.title", &[("name", &path.display().to_string())]),
            rows,
            chmod: None,
            chmod_path: None,
        });
    }

    fn open_props_remote(&mut self, path: &str, entry: &RemoteEntry) {
        let mut rows = vec![
            (self.t("props.name"), entry.name.clone()),
            (self.t("props.path"), path.to_string()),
            (
                self.t("props.type"),
                if entry.is_dir {
                    self.t("props.type_dir")
                } else {
                    self.t("props.type_file")
                },
            ),
            (
                self.t("props.size"),
                if entry.is_dir { "-".into() } else { format_size(entry.size) },
            ),
        ];
        if let Some(mtime) = entry.modified {
            rows.push((self.t("props.modified"), fmt_date(mtime)));
        }
        if let Some(perm) = entry.permissions {
            rows.push((
                self.t("props.permissions"),
                format!("{perm:04o}"),
            ));
        }
        self.props = Some(PropsDialog {
            title: self.tf("props.title", &[("name", &entry.name)]),
            rows,
            chmod: entry
                .permissions
                .map(|p| format!("{:o}", p & 0o7777)),
            chmod_path: Some(path.to_string()),
        });
    }

    // ----- Find dialog (F3) -----
    fn find_dialog_ui(&mut self, ctx: &egui::Context) {
        if !self.find_open {
            return;
        }
        let mut open = true;
        let mut close_requested = false;
        let mut search = false;
        egui::Window::new(self.t("find.title"))
            .collapsible(false)
            .resizable(true)
            .default_size([480.0, 360.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(self.t("find.name_mask"));
                    ui.text_edit_singleline(&mut self.find_name_mask);
                });
                ui.horizontal(|ui| {
                    if ui.button(self.t("find.search")).clicked() {
                        search = true;
                    }
                    if ui.button(self.t("common.close")).clicked() {
                        close_requested = true;
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if self.find_results.is_empty() {
                        ui.label(self.t("find.no_results"));
                    }
                    for r in &self.find_results {
                        ui.monospace(r);
                    }
                });
            });
        if !open || close_requested {
            self.find_open = false;
        }
        if search {
            self.run_find();
        }
    }

    fn run_find(&mut self) {
        self.find_results.clear();
        self.find_searching = true;
        let mask = self.find_name_mask.clone();
        let active = self.active;
        // Local recursive search under the current local directory.
        let local_root = self.sessions[active].local_path.clone();
        let mut stack = vec![local_root.clone()];
        while let Some(dir) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    let name = e.file_name().to_string_lossy().to_string();
                    if wildcard_match(&mask, &name) {
                        self.find_results
                            .push(p.display().to_string());
                    }
                    if p.is_dir() {
                        stack.push(p);
                    }
                }
            }
        }
        // Remote recursive search when connected (SFTP only for now).
        if self.sessions[active].remote_connected() {
            let remote_root = self.sessions[active].remote_path.clone();
            self.sessions[active]
                .remote_send(RemoteCmd::Find { path: remote_root, mask, tag: 0 });
        }
        self.find_results.sort();
        self.find_searching = false;
    }

    // ----- Properties + find + confirm dialogs -----
    fn props_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(mut dlg) = self.props.take() else { return };
        let mut open = true;
        let mut close_requested = false;
        let mut chmod_apply = false;
        egui::Window::new(&dlg.title)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                egui::Grid::new("props_grid").num_columns(2).show(ui, |ui| {
                    for (k, v) in &dlg.rows {
                        ui.label(k);
                        ui.label(v);
                        ui.end_row();
                    }
                    if dlg.chmod.is_some() {
                        ui.label(self.t("props.permissions"));
                        ui.horizontal(|ui| {
                            ui.text_edit_singleline(dlg.chmod.as_mut().unwrap());
                            if ui.button(self.t("props.apply_chmod")).clicked() {
                                chmod_apply = true;
                            }
                        });
                        ui.end_row();
                    }
                });
                ui.add_space(8.0);
                if ui.button(self.t("common.close")).clicked() {
                    close_requested = true;
                }
            });
        if chmod_apply {
            if let (Some(mode_str), Some(path)) = (&dlg.chmod, &dlg.chmod_path) {
                if let Ok(mode) = u32::from_str_radix(mode_str.trim_start_matches('0'), 8) {
                    let active = self.active;
                    self.sessions[active].remote_send(RemoteCmd::Chmod {
                        path: path.clone(),
                        mode,
                    });
                } else {
                    self.log(self.t("op_dialog.chmod_invalid"));
                }
            }
        }
        if open && !close_requested {
            self.props = Some(dlg);
        }
    }

    fn confirm_delete_ui(&mut self, ctx: &egui::Context) {
        let Some(cd) = &self.confirm_delete else { return };
        let count = cd.paths.len();
        let mut open = true;
        let mut confirmed = false;
        let mut cancelled = false;
        egui::Window::new(self.t("delete.title"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(self.tf("delete.confirm", &[("n", &count.to_string())]));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(self.t("common.ok")).clicked() {
                        confirmed = true;
                    }
                    if ui.button(self.t("common.cancel")).clicked() {
                        cancelled = true;
                    }
                });
            });
        if !open {
            cancelled = true;
        }
        if confirmed {
            self.confirm_delete = None;
            self.execute_confirm_delete();
        } else if cancelled {
            self.confirm_delete = None;
        }
    }

    // ----- Synchronize -----
    fn open_sync_dialog(&mut self) {
        let active = self.active;
        if self.sync_local_dir.is_empty() {
            self.sync_local_dir = self.sessions[active].local_path.display().to_string();
        }
        if self.sync_remote_dir.is_empty() && self.sessions[active].remote_connected() {
            self.sync_remote_dir = self.sessions[active].remote_path.clone();
        }
        self.sync_open = true;
    }

    /// Recursive local tree walk, entries carry root-relative '/' paths.
    fn walk_local_tree(root: &Path) -> Vec<backend::RemoteEntry> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                let meta = e.metadata().ok();
                let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let mtime = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                out.push(backend::RemoteEntry {
                    name: rel,
                    is_dir,
                    size: if is_dir { 0 } else { size },
                    modified: mtime,
                    permissions: None,
                });
                if is_dir {
                    stack.push(p);
                }
            }
        }
        out
    }

    fn run_sync_compare(&mut self) {
        let active = self.active;
        if !self.sessions[active].remote_connected() {
            self.log(self.t("sync.not_connected"));
            return;
        }
        self.sync_comparing = true;
        self.sync_diffs.clear();
        self.sync_remote_entries = None;
        let local_root = PathBuf::from(self.sync_local_dir.trim());
        self.sync_local_entries = Self::walk_local_tree(&local_root);
        let remote_root = self.sync_remote_dir.trim().to_string();
        self.sessions[active].remote_send(RemoteCmd::Find {
            path: remote_root,
            mask: "*".to_string(),
            tag: 1,
        });
    }

    /// Called when the remote tree (tag 1) arrives: build the diff list.
    fn compute_sync_diffs(&mut self) {
        self.sync_comparing = false;
        let Some(remote) = self.sync_remote_entries.take() else { return };
        let local = std::mem::take(&mut self.sync_local_entries);
        use std::collections::BTreeMap;
        let lmap: BTreeMap<&str, &backend::RemoteEntry> =
            local.iter().map(|e| (e.name.as_str(), e)).collect();
        let rmap: BTreeMap<&str, &backend::RemoteEntry> =
            remote.iter().map(|e| (e.name.as_str(), e)).collect();
        let mut keys: Vec<&str> = lmap.keys().chain(rmap.keys()).copied().collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let l = lmap.get(key).copied();
            let r = rmap.get(key).copied();
            let (direction, is_dir, sl, sr, tl, tr_) = match (l, r) {
                (Some(a), Some(b)) => {
                    let identical = a.is_dir == b.is_dir
                        && (a.is_dir
                            || (a.size == b.size
                                && match (a.modified, b.modified) {
                                    (Some(x), Some(y)) => x.abs_diff(y) <= 2,
                                    _ => a.size == b.size,
                                }));
                    let dir = if identical {
                        SyncDir::Identical
                    } else {
                        // Newer wins; unknown remote time -> upload.
                        match (a.modified, b.modified) {
                            (Some(lt), Some(rt)) if rt > lt => SyncDir::Download,
                            _ => SyncDir::Upload,
                        }
                    };
                    (dir, a.is_dir, a.size, b.size, a.modified, b.modified)
                }
                (Some(a), None) => (SyncDir::Upload, a.is_dir, a.size, 0, a.modified, None),
                (None, Some(b)) => (SyncDir::Download, b.is_dir, 0, b.size, None, b.modified),
                (None, None) => continue,
            };
            self.sync_diffs.push(SyncDiff {
                rel: key.to_string(),
                is_dir,
                size_local: sl,
                size_remote: sr,
                time_local: tl,
                time_remote: tr_,
                direction,
                selected: direction != SyncDir::Identical,
            });
        }
        // Directories first so parents exist before children transfer.
        self.sync_diffs.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.rel.cmp(&b.rel))
        });
    }

    fn execute_sync(&mut self) {
        let active = self.active;
        if !self.sessions[active].remote_connected() {
            return;
        }
        let local_root = PathBuf::from(self.sync_local_dir.trim());
        let remote_root = self.sync_remote_dir.trim().to_string();
        let mut remote_dirs: Vec<String> = Vec::new();
        // Transfer commands are collected first: `d` borrows self.sync_diffs.
        let mut pending: Vec<RemoteCmd> = Vec::new();
        for d in &self.sync_diffs {
            if !d.selected {
                continue;
            }
            match d.direction {
                SyncDir::Upload => {
                    let remote = join_remote(&remote_root, &d.rel);
                    if d.is_dir {
                        self.sessions[active].remote_send(RemoteCmd::Mkdir(remote));
                    } else {
                        // Ensure the remote parent exists.
                        let parent_rel = remote_parent(&d.rel);
                        if parent_rel != "/" && parent_rel != d.rel {
                            remote_dirs.push(join_remote(&remote_root, &parent_rel));
                        }
                        pending.push(RemoteCmd::UploadTo {
                            tid: 0,
                            local: local_root.join(d.rel.replace('/', std::path::MAIN_SEPARATOR_STR)),
                            remote,
                            resume: true,
                        });
                    }
                }
                SyncDir::Download => {
                    let local = local_root.join(d.rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                    if d.is_dir {
                        let _ = std::fs::create_dir_all(&local);
                    } else {
                        if let Some(parent) = local.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        pending.push(RemoteCmd::Download {
                            tid: 0,
                            remote: join_remote(&remote_root, &d.rel),
                            local,
                            is_dir: false,
                            resume: true,
                            include: String::new(),
                            exclude: String::new(),
                        });
                    }
                }
                SyncDir::Identical => {}
            }
        }
        for mut cmd in pending {
            let tid = self.alloc_tid();
            match &mut cmd {
                RemoteCmd::Download { tid: t, .. }
                | RemoteCmd::Upload { tid: t, .. }
                | RemoteCmd::UploadTo { tid: t, .. } => *t = tid,
                _ => {}
            }
            self.send_xfer(active, cmd);
        }
        remote_dirs.sort();
        remote_dirs.dedup();
        for dir in remote_dirs {
            self.sessions[active].remote_send(RemoteCmd::Mkdir(dir));
        }
        self.log(self.tf("sync.started", &[("n", &self.sync_diffs.iter().filter(|d| d.selected).count().to_string())]));
        self.sync_open = false;
    }

    fn sync_dialog_ui(&mut self, ctx: &egui::Context) {
        if !self.sync_open {
            return;
        }
        let mut open = true;
        let mut compare = false;
        let mut sync_now = false;
        let mut close_requested = false;
        egui::Window::new(self.t("sync.title"))
            .collapsible(false)
            .resizable(true)
            .default_size([720.0, 480.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(self.t("pane.local"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sync_local_dir)
                            .desired_width(300.0),
                    );
                    if ui.button(self.t("site_dialog.browse")).clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                            self.sync_local_dir = p.display().to_string();
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(self.t("sync.remote_dir"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sync_remote_dir)
                            .desired_width(300.0),
                    );
                });
                ui.horizontal(|ui| {
                    if ui.button(self.t("sync.compare")).clicked() {
                        compare = true;
                    }
                    ui.add_enabled_ui(
                        !self.sync_diffs.is_empty(),
                        |ui| {
                            if ui.button(self.t("sync.synchronize")).clicked() {
                                sync_now = true;
                            }
                        },
                    );
                    if ui.button(self.t("common.close")).clicked() {
                        close_requested = true;
                    }
                });
                ui.separator();
                if self.sync_comparing {
                    ui.label(self.t("sync.comparing"));
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("sync_grid").striped(true).show(ui, |ui| {
                            ui.strong("");
                            ui.strong(self.t("sync.col_direction"));
                            ui.strong(self.t("sync.col_name"));
                            ui.strong(self.t("sync.col_local"));
                            ui.strong(self.t("sync.col_remote"));
                            ui.end_row();
                            for d in &mut self.sync_diffs {
                                if d.direction == SyncDir::Identical {
                                    continue;
                                }
                                let arrow = match d.direction {
                                    SyncDir::Upload => "→",
                                    SyncDir::Download => "←",
                                    SyncDir::Identical => "=",
                                };
                                ui.checkbox(&mut d.selected, "");
                                ui.label(arrow);
                                ui.monospace(&d.rel);
                                ui.small(format_size(d.size_local));
                                ui.small(format_size(d.size_remote));
                                ui.end_row();
                            }
                        });
                    });
                }
            });
        if !open || close_requested {
            self.sync_open = false;
        }
        if compare {
            self.run_sync_compare();
        }
        if sync_now {
            self.execute_sync();
        }
    }

    // ----- Internal editor -----
    fn looks_binary(bytes: &[u8]) -> bool {
        bytes.iter().take(8192).any(|&b| b == 0)
    }

    fn open_local_editor(&mut self, path: PathBuf) {
        let meta = std::fs::metadata(&path).ok();
        if meta.as_ref().map(|m| m.len() > 8 * 1024 * 1024).unwrap_or(false) {
            self.log(self.tf("editor.too_large", &[("path", &path.display().to_string())]));
            return;
        }
        match std::fs::read(&path) {
            Ok(bytes) => {
                if Self::looks_binary(&bytes) {
                    self.log(self.tf("editor.binary", &[("path", &path.display().to_string())]));
                    return;
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.display().to_string());
                self.editor = Some(EditorState {
                    title: name,
                    local_path: Some(path),
                    remote: None,
                    temp_path: None,
                    content: String::from_utf8_lossy(&bytes).to_string(),
                    dirty: false,
                });
            }
            Err(err) => self.log(format!("Read {}: {err}", path.display())),
        }
    }

    fn open_remote_editor(&mut self, active: usize, remote: String) {
        if !self.sessions[active].remote_connected() {
            return;
        }
        self.editor_pending = Some(remote.clone());
        self.sessions[active].remote_send(RemoteCmd::ReadFile { remote });
    }

    /// Spawns the configured external editor on a local path.
    /// Supports editor commands with arguments ("code -w").
    fn spawn_editor(&self, path: &Path) -> Result<(), String> {
        let editor = {
            let e = self.external_editor.trim();
            if e.is_empty() {
                #[cfg(windows)]
                { "notepad" }
                #[cfg(target_os = "macos")]
                { "open" }
                #[cfg(all(not(windows), not(target_os = "macos")))]
                { "xdg-open" }
            } else {
                e
            }
        };
        let quoted = format!("\"{}\"", path.display());
        #[cfg(windows)]
        let mut cmd = {
            let mut c = std::process::Command::new("cmd");
            c.args(["/C", &format!("{editor} {quoted}")]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = std::process::Command::new("sh");
            c.args(["-c", &format!("{editor} {}", shell_quote(&path.display().to_string()))]);
            c
        };
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("{editor}: {e}"))
    }

    /// Opens the current selection in the external editor (WinSCP
    /// "Edit in external editor"). Remote files are fetched to a temp
    /// copy and re-uploaded automatically when the file changes.
    fn open_external_editor(&mut self, active: usize) {
        // Local selection wins when the local pane has focus.
        if self.pane_focus == PaneFocus::Local {
            let local = self.local_selected.clone();
            if let Some(name) = local.first() {
                let path = self.sessions[active].local_path.join(name);
                match self.spawn_editor(&path) {
                    Ok(()) => self.log(self.tf(
                        "log.ext_editor_opened",
                        &[("name", name.as_str())],
                    )),
                    Err(err) => self.log(format!(
                        "{}: {err}",
                        self.t("log.ext_editor_failed")
                    )),
                }
            }
            return;
        }
        // Remote selection: fetch then open.
        let Some(name) = self.remote_selected.first().cloned() else {
            return;
        };
        if !self.sessions[active].remote_connected() {
            return;
        }
        let remote = if self.sessions[active].remote_path.ends_with('/') {
            format!("{}{}", self.sessions[active].remote_path, name)
        } else {
            format!("{}/{}", self.sessions[active].remote_path, name)
        };
        let tmp_dir = std::env::temp_dir().join("rustyscp_ext");
        let tmp = tmp_dir.join(format!(
            "{}_{}",
            name.rsplit('/').next().unwrap_or("file"),
            std::process::id()
        ));
        self.ext_pending = Some((active, remote.clone(), tmp, name));
        self.sessions[active].remote_send(RemoteCmd::ReadFile { remote });
    }

    /// Polls temp files opened in the external editor and uploads them
    /// back to the server when they change (WinSCP behaviour).
    fn poll_external_editors(&mut self) {
        if self.ext_watch.is_empty() {
            return;
        }
        let mut uploads: Vec<(usize, PathBuf, String)> = Vec::new();
        self.ext_watch.retain_mut(|w| {
            if w.session >= self.sessions.len()
                || !self.sessions[w.session].remote_connected()
            {
                return false;
            }
            let Ok(meta) = std::fs::metadata(&w.tmp) else {
                return false;
            };
            let mtime = meta.modified().ok();
            if mtime != w.last_mtime {
                w.last_mtime = mtime;
                uploads.push((w.session, w.tmp.clone(), w.remote.clone()));
            }
            true
        });
        for (sess, tmp, remote) in uploads {
            self.log(self.tf("editor.uploading_ext", &[("name", &remote)]));
            self.sessions[sess].remote_send(RemoteCmd::UploadTo {
                tid: 0,
                local: tmp,
                remote,
                resume: false,
            });
        }
    }

    fn editor_save(&mut self) {
        let Some(ed) = self.editor.as_mut() else { return };
        if let Some(local) = &ed.local_path {
            let path = local.clone();
            match std::fs::write(&path, ed.content.as_bytes()) {
                Ok(()) => {
                    ed.dirty = false;
                    self.log(self.tf("editor.saved", &[("path", &path.display().to_string())]));
                }
                Err(err) => self.log(format!("Save {}: {err}", path.display())),
            }
            return;
        }
        if let Some((sess_idx, remote)) = &ed.remote {
            let sess_idx = *sess_idx;
            let remote = remote.clone();
            // Write to a temp working copy, then upload it back.
            let tmp_dir = std::env::temp_dir().join("rustyscp_edit");
            let _ = std::fs::create_dir_all(&tmp_dir);
            let tmp = tmp_dir.join(format!(
                "{}_{}",
                remote.rsplit('/').next().unwrap_or("file"),
                std::process::id()
            ));
            if let Err(err) = std::fs::write(&tmp, ed.content.as_bytes()) {
                self.log(format!("Save temp: {err}"));
                return;
            }
            ed.temp_path = Some(tmp.clone());
            ed.dirty = false;
            // Editor uploads bypass the queue tracking (internal op).
            self.sessions[sess_idx].remote_send(RemoteCmd::UploadTo {
                tid: 0,
                local: tmp,
                remote,
                resume: false,
            });
            self.log(self.t("editor.uploading"));
        }
    }

    fn editor_ui(&mut self, ctx: &egui::Context) {
        if self.editor.is_none() {
            return;
        }
        let save_label = self.t("editor.save");
        let close_label = self.t("common.close");
        let ed = self.editor.as_mut().unwrap();
        let mut open = true;
        let mut save = false;
        let mut close = false;
        let title = if ed.dirty {
            format!("*{}", ed.title)
        } else {
            ed.title.clone()
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(true)
            .default_size([640.0, 480.0])
            .open(&mut open)
            .show(ctx, |ui| {
                let resp = ui.add(
                    egui::TextEdit::multiline(&mut ed.content)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(20),
                );
                if resp.changed() {
                    ed.dirty = true;
                }
                if ui.input(|i| i.key_pressed(egui::Key::S) && i.modifiers.command) {
                    save = true;
                }
                ui.horizontal(|ui| {
                    if ui.button(save_label).clicked() {
                        save = true;
                    }
                    if ui.button(close_label).clicked() {
                        close = true;
                    }
                });
            });
        if save {
            self.editor_save();
        }
        if close || !open {
            self.editor = None;
        }
    }

    /// WinSCP "Generate URL": session URL with credentials and current
    /// remote path, for use in browsers or other applications.
    fn session_url(&self) -> Option<String> {
        let s = &self.sessions[self.active];
        if !s.remote_connected() {
            return None;
        }
        let p = s.conn_params.as_ref()?;
        let scheme = match p.protocol {
            Protocol::Sftp => "sftp",
            Protocol::Scp => "scp",
            Protocol::Ftp => "ftp",
            Protocol::Ftps => "ftps",
            Protocol::Webdav => "http",
            Protocol::Webdavs => "https",
        };
        let mut url = format!("{scheme}://");
        if !p.user.is_empty() {
            url.push_str(&p.user);
            if let AuthMethod::Password(pw) = &p.auth {
                if !pw.is_empty() {
                    url.push(':');
                    url.push_str(pw);
                }
            }
            url.push('@');
        }
        url.push_str(&p.host);
        if p.port != p.protocol.default_port() {
            url.push_str(&format!(":{}", p.port));
        }
        let path = if s.remote_path.is_empty() {
            "/".to_string()
        } else {
            s.remote_path.clone()
        };
        url.push_str(&url_encode_path(&path));
        Some(url)
    }

    /// Runs a custom command on the remote shell and shows the remote
    /// console so the output is visible.
    fn run_custom_command(&mut self, cmd: &str) {
        let active = self.active;
        if !self.sessions[active].remote_connected() {
            self.log(self.t("sync.not_connected"));
            return;
        }
        self.remote_console_open = true;
        self.remote_console_lines.push(format!("$ {cmd}"));
        self.sessions[active].remote_send(RemoteCmd::Exec {
            command: cmd.to_string(),
        });
    }

    /// Opens the remote copy/move dialog for the current remote selection.
    fn open_remote_copy_dialog(&mut self, mv: bool) {
        let active = self.active;
        if self.remote_selected.is_empty() {
            self.log(self.t("rcopy.nothing_selected"));
            return;
        }
        let s = &self.sessions[active];
        let mut items = Vec::new();
        for name in &self.remote_selected {
            let full = join_remote(&s.remote_path, name);
            let is_dir = s
                .remote_items
                .iter()
                .find(|i| i.name == *name)
                .map(|i| i.is_dir)
                .unwrap_or(false);
            items.push((full, name.clone(), is_dir));
        }
        self.remote_copy_dlg = Some(RemoteCopyDlg {
            mv,
            items,
            target_dir: s.remote_path.clone(),
        });
    }

    fn remote_copy_ui(&mut self, ctx: &egui::Context) {
        let Some(dlg) = self.remote_copy_dlg.take() else {
            return;
        };
        let mut open = true;
        let mut confirmed = false;
        let mut cancelled = false;
        let title = if dlg.mv {
            self.t("rcopy.move_title")
        } else {
            self.t("rcopy.copy_title")
        };
        let mut target_dir = dlg.target_dir.clone();
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(self.t("rcopy.target_dir"));
                ui.text_edit_singleline(&mut target_dir);
                ui.separator();
                for (_, name, is_dir) in &dlg.items {
                    ui.horizontal(|ui| {
                        ui.label(if *is_dir { "📁" } else { "📄" });
                        ui.monospace(name);
                    });
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(self.t("common.ok")).clicked() {
                        confirmed = true;
                    }
                    if ui.button(self.t("common.cancel")).clicked() {
                        cancelled = true;
                    }
                });
            });
        if confirmed && !target_dir.trim().is_empty() {
            let target = target_dir.trim().to_string();
            for (from, name, is_dir) in &dlg.items {
                let to = join_remote(&target, name);
                if dlg.mv {
                    self.sessions[self.active].remote_send(RemoteCmd::Rename {
                        from: from.clone(),
                        to,
                    });
                } else {
                    self.sessions[self.active].remote_send(RemoteCmd::CopyRemote {
                        from: from.clone(),
                        to,
                        is_dir: *is_dir,
                    });
                }
            }
            self.log(self.tf(
                if dlg.mv { "rcopy.moved" } else { "rcopy.copied" },
                &[("n", &dlg.items.len().to_string()), ("dir", &target)],
            ));
        }
        if open && !confirmed && !cancelled {
            self.remote_copy_dlg = Some(dlg);
        }
    }

    fn url_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(url) = self.url_dialog.clone() else {
            return;
        };
        let mut open = true;
        let mut done = false;
        egui::Window::new(self.t("urldlg.title"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(self.t("urldlg.hint"));
                ui.add(
                    egui::Label::new(egui::RichText::new(&url).monospace())
                        .selectable(true)
                        .wrap_mode(egui::TextWrapMode::Wrap),
                );
                ui.horizontal(|ui| {
                    if ui.button(self.t("common.copy")).clicked() {
                        ui.ctx().copy_text(url.clone());
                        done = true;
                    }
                    if ui.button(self.t("common.close")).clicked() {
                        done = true;
                    }
                });
            });
        if done || !open {
            self.url_dialog = None;
        }
    }

    fn bookmarks_ui(&mut self, ctx: &egui::Context) {
        if !self.bookmarks_open {
            return;
        }
        let mut open = true;
        egui::Window::new(self.t("bookmarks.title"))
            .collapsible(false)
            .resizable(true)
            .default_size([440.0, 320.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(self.t("bookmarks.name"));
                    ui.text_edit_singleline(&mut self.bookmark_name_input);
                    let can_add = !self.bookmark_name_input.trim().is_empty()
                        && !self.sessions[self.active].remote_path.is_empty();
                    if ui
                        .add_enabled(can_add, egui::Button::new(self.t("bookmarks.add_current")))
                        .clicked()
                    {
                        let name = self.bookmark_name_input.trim().to_string();
                        let path = self.sessions[self.active].remote_path.clone();
                        if !self.bookmarks.iter().any(|(n, _)| *n == name) {
                            self.bookmarks.push((name, path));
                            self.bookmark_name_input.clear();
                            save_bookmarks(&self.bookmarks);
                        }
                    }
                });
                ui.separator();
                if self.bookmarks.is_empty() {
                    ui.label(self.t("bookmarks.empty"));
                }
                let mut jump: Option<String> = None;
                let mut del: Option<usize> = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, (name, path)) in self.bookmarks.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.button(name).clicked() {
                                jump = Some(path.clone());
                            }
                            ui.monospace(path);
                            if ui.small_button(self.t("common.delete")).clicked() {
                                del = Some(i);
                            }
                        });
                    }
                });
                if let Some(p) = jump {
                    self.sessions[self.active].remote_list_dir(&p);
                    self.bookmarks_open = false;
                }
                if let Some(i) = del {
                    self.bookmarks.remove(i);
                    save_bookmarks(&self.bookmarks);
                }
            });
        if !open {
            self.bookmarks_open = false;
        }
    }

    fn custom_cmds_ui(&mut self, ctx: &egui::Context) {
        if !self.custom_cmds_open {
            return;
        }
        let mut open = true;
        egui::Window::new(self.t("customcmd.title"))
            .collapsible(false)
            .resizable(true)
            .default_size([480.0, 320.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(self.t("customcmd.hint"));
                ui.separator();
                if self.custom_cmds.is_empty() {
                    ui.label(self.t("customcmd.empty"));
                }
                let cmds = self.custom_cmds.clone();
                let mut run_idx = None;
                let mut del_idx = None;
                let mut edit_idx = None;
                for (i, cmd) in cmds.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.monospace(cmd);
                        if ui.small_button(self.t("common.edit")).clicked() {
                            edit_idx = Some(i);
                        }
                        if ui.small_button(self.t("common.delete")).clicked() {
                            del_idx = Some(i);
                        }
                        if ui.small_button(self.t("customcmd.run")).clicked() {
                            run_idx = Some(i);
                        }
                    });
                }
                if let Some(i) = edit_idx {
                    self.custom_cmd_edit = Some(i);
                    self.custom_cmd_input = self.custom_cmds[i].clone();
                }
                if let Some(i) = del_idx {
                    self.custom_cmds.remove(i);
                    save_named_list("customcmd", &self.custom_cmds);
                }
                if let Some(i) = run_idx {
                    let cmd = self.custom_cmds[i].clone();
                    self.run_custom_command(&cmd);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.custom_cmd_input)
                            .desired_width(320.0),
                    );
                    let label = if self.custom_cmd_edit.is_some() {
                        self.t("common.save")
                    } else {
                        self.t("customcmd.add")
                    };
                    if ui.button(label).clicked() {
                        let v = self.custom_cmd_input.trim().to_string();
                        if !v.is_empty() {
                            match self.custom_cmd_edit {
                                Some(i) => self.custom_cmds[i] = v,
                                None => self.custom_cmds.push(v),
                            }
                            self.custom_cmd_input.clear();
                            self.custom_cmd_edit = None;
                            save_named_list("customcmd", &self.custom_cmds);
                        }
                    }
                    if self.custom_cmd_edit.is_some()
                        && ui.button(self.t("common.cancel")).clicked()
                    {
                        self.custom_cmd_edit = None;
                        self.custom_cmd_input.clear();
                    }
                });
            });
        if !open {
            self.custom_cmds_open = false;
        }
    }

    /// Builds the proxy params for the session dialog state.
    fn proxy_params(&self) -> Option<ProxyParams> {
        let kind = match self.proxy_sel {
            1 => ProxyKind::Socks4,
            2 => ProxyKind::Socks5,
            3 => ProxyKind::Http,
            _ => return None,
        };
        let host = self.proxy_host_input.trim();
        if host.is_empty() {
            return None;
        }
        Some(ProxyParams {
            kind,
            host: host.to_string(),
            port: self.proxy_port_input.trim().parse().unwrap_or(1080),
            user: if self.proxy_user_input.is_empty() {
                None
            } else {
                Some(self.proxy_user_input.clone())
            },
            pass: if self.proxy_pass_input.is_empty() {
                None
            } else {
                Some(self.proxy_pass_input.clone())
            },
        })
    }

    fn t(&self, key: &str) -> String {
        tr(self.lang, key)
    }

    fn tf(&self, key: &str, args: &[(&str, &str)]) -> String {
        trf(self.lang, key, args)
    }

    fn log(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if !self.log_file.is_empty() {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log_file)
            {
                let _ = writeln!(f, "{}", msg);
            }
        }
        self.console_lines.push(msg);
        if self.console_lines.len() > 500 {
            self.console_lines.remove(0);
        }
    }
}
