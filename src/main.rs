mod backend;

use backend::{
    AuthMethod, ConnectParams, HostKeyQuery, Protocol, RemoteCmd, RemoteEntry, RemoteEvent,
    RemoteHandle,
};
use eframe::egui;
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
}

struct Session {
    name: String,
    local_path: PathBuf,
    remote_path: String,
    connected: bool,
    remote: Option<RemoteHandle>,
    remote_proto: String,
    remote_loading: bool,
    pending_hostkey: Option<HostKeyQuery>,
    // Left pane = local, right pane = remote
    local_items: Vec<FileItem>,
    remote_items: Vec<FileItem>,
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
            remote_loading: false,
            pending_hostkey: None,
            local_items,
            remote_items: Vec::new(),
        }
    }

    fn refresh_local(&mut self) {
        self.local_items = read_local_dir(&self.local_path);
    }

    fn connect_remote(&mut self, params: ConnectParams) {
        self.remote = Some(backend::spawn_remote());
        self.remote_proto = params.protocol.label().to_string();
        self.connected = false;
        self.remote_loading = true;
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::Connect(params));
        }
    }

    fn disconnect_remote(&mut self) {
        if let Some(r) = &self.remote {
            let _ = r.cmd_tx.send(RemoteCmd::Disconnect);
        }
        self.remote = None;
        self.connected = false;
        self.remote_items.clear();
        self.remote_path.clear();
        self.pending_hostkey = None;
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
    }
}

fn read_local_dir(path: &Path) -> Vec<FileItem> {
    let mut items = Vec::new();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry.metadata().ok();
            let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let size = if is_dir { 0 } else { meta.as_ref().map(|m| m.len()).unwrap_or(0) };
            let modified = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| format!("{}", fmt_date(d.as_secs())))
                .unwrap_or_default();
            items.push(FileItem { name, is_dir, size, modified: Some(modified) });
        }
    }
    items.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    items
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
    sessions: Vec<Session>,
    active: usize,
    show_console: bool,
    console_lines: Vec<String>,
    console_input: String,
    local_selected: Vec<String>,
    remote_selected: Vec<String>,
    active_transfers: Vec<ActiveTransfer>,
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
    status_message: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    Password,
    PrivateKey,
}

struct ActiveTransfer {
    name: String,
    done: u64,
    total: u64,
}

#[derive(Clone, Copy)]
enum OpKind {
    Mkdir,
    Rename,
    Chmod,
}

struct OpDialog {
    kind: OpKind,
    /// Remote path the operation applies to (dir for Mkdir, file for Rename/Chmod).
    path: String,
    input: String,
}

impl RustyScpApp {
    fn new() -> Self {
        let s = Session::new("Session locale");
        Self {
            sessions: vec![s],
            active: 0,
            show_console: false,
            console_lines: vec![
                "RustySCP console — tapez une commande ou utilisez le menu Commandes.".into(),
            ],
            console_input: String::new(),
            local_selected: Vec::new(),
            remote_selected: Vec::new(),
            active_transfers: Vec::new(),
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
            status_message: "Prêt".into(),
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
                        }
                        self.log(format!("Connected via {proto} to {name}"));
                        let p = self.sessions[i].remote_path.clone();
                        self.sessions[i].remote_list_dir(&p);
                    }
                    RemoteEvent::ConnectFailed(err) => {
                        self.sessions[i].remote_loading = false;
                        self.sessions[i].disconnect_remote();
                        self.log(format!("Connection failed: {err}"));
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
                            Err(err) => self.log(format!("LIST failed: {err}")),
                        }
                    }
                    RemoteEvent::HostKeyQuery(q) => {
                        self.sessions[i].pending_hostkey = Some(q);
                    }
                    RemoteEvent::OpDone { description, result } => {
                        match result {
                            Ok(()) => {
                                self.log(format!("{description}: OK"));
                                // Refresh the listing after a successful op.
                                let p = self.sessions[i].remote_path.clone();
                                if !p.is_empty() {
                                    self.sessions[i].remote_list_dir(&p);
                                }
                            }
                            Err(err) => self.log(format!("{description}: {err}")),
                        }
                    }
                    RemoteEvent::TransferProgress { name, done, total } => {
                        if let Some(t) =
                            self.active_transfers.iter_mut().find(|t| t.name == name)
                        {
                            t.done = done;
                            t.total = total;
                        } else {
                            self.active_transfers.push(ActiveTransfer { name, done, total });
                        }
                    }
                    RemoteEvent::TransferDone { name, result } => {
                        self.active_transfers.retain(|t| t.name != name);
                        match result {
                            Ok(()) => self.log(format!("Transfer complete: {name}")),
                            Err(err) => self.log(format!("Transfer failed ({name}): {err}")),
                        }
                    }
                    RemoteEvent::Log(msg) => self.log(msg),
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
        self.poll_remote_events();
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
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
        if !self.active_transfers.is_empty() {
            egui::Panel::bottom("transfers").show(ui, |ui| {
                self.transfers_panel(ui);
            });
        }
        if self.show_console {
            egui::Panel::bottom("console").show(ui, |ui| {
                self.console_panel(ui);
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
                ui.menu_button("Fichier", |ui| {
                    if ui.button("Nouvelle session…").clicked() {
                        self.open_session_dialog = true;
                        ui.close();
                    }
                    if ui.button("Dupliquer l'onglet").clicked() {
                        let src = &self.sessions[self.active];
                        let mut clone = Session::new(&format!("{} (copie)", src.name));
                        clone.local_path = src.local_path.clone();
                        clone.local_items = src.local_items.clone();
                        self.sessions.push(clone);
                        self.active = self.sessions.len() - 1;
                        ui.close();
                    }
                    if ui.button("Fermer l'onglet").clicked() {
                        if self.sessions.len() > 1 {
                            self.sessions[self.active].disconnect_remote();
                            self.sessions.remove(self.active);
                            self.active = self.active.min(self.sessions.len() - 1);
                        }
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Quitter").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button("Commandes", |ui| {
                    if ui.button("Actualiser\tF5").clicked() {
                        self.sessions[self.active].refresh_local();
                        self.log("Actualisation du panneau local.");
                        ui.close();
                    }
                    if ui.button("Renommer…").clicked() {
                        self.log("Renommage : non implémenté (bientôt).");
                        ui.close();
                    }
                    ui.separator();
                    let checked = ui.checkbox(&mut self.show_console, "Console").clicked();
                    if checked {
                        ui.close();
                    }
                });
                ui.menu_button("Session", |ui| {
                    if ui.button("Réouvrir session…").clicked() {
                        self.open_session_dialog = true;
                        ui.close();
                    }
                });
                ui.menu_button("Options", |ui| {
                    if ui.button("Préférences…").clicked() {
                        self.log("Préférences : non implémenté (bientôt).");
                        ui.close();
                    }
                });
                ui.menu_button("Aide", |ui| {
                    if ui.button("À propos de RustySCP").clicked() {
                        self.log("RustySCP 0.1.0 — réimplémentation Rust de WinSCP.");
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
                if ui.button("📂 Nouvelle session").clicked() {
                    self.open_session_dialog = true;
                }
                if ui.button("💾 Enregistrer session").clicked() {
                    self.log("Session enregistrée (stub).");
                }
                if ui.button("▶ Ouvrir").clicked() {
                    self.log("Ouverture (stub).");
                }
                ui.separator();
                if ui.button("↺ Actualiser").clicked() {
                    self.sessions[self.active].refresh_local();
                }
                if ui.button("⬆ Dossier parent").clicked() {
                    let s = &mut self.sessions[self.active];
                    if s.local_path.pop() {
                        s.refresh_local();
                    }
                }
                if ui.button("🔍 Rechercher").clicked() {
                    self.log("Recherche : non implémenté (bientôt).");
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
                    if ui
                        .selectable_label(self.active == i, egui::RichText::new(label).monospace())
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
                    self.sessions.push(Session::new(&format!("Session {}", n)));
                    self.active = self.sessions.len() - 1;
                }
            });
        });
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
                    ui.label(egui::RichText::new("Local").strong());
                    ui.add_space(8.0);
                    if ui.button("⬆").clicked() {
                        let s = &mut self.sessions[active];
                        if s.local_path.pop() {
                            s.refresh_local();
                        }
                    }
                    self.path_edit = local_path.to_string_lossy().to_string();
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.path_edit)
                            .desired_width(320.0)
                            .hint_text("Chemin local…"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let new_path = PathBuf::from(self.path_edit.trim());
                        let s = &mut self.sessions[active];
                        if new_path.is_dir() {
                            s.local_path = new_path;
                            s.refresh_local();
                        } else {
                            self.log(format!("Chemin invalide : {}", self.path_edit));
                        }
                    }
                });
            });
            ui.separator();
            // Right pane: remote
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("Distant — {}", session_name)).strong(),
                    );
                    ui.add_space(8.0);
                    self.remote_edit = remote_path.clone();
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.remote_edit)
                            .desired_width(320.0)
                            .hint_text("Chemin distant…"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let target = self.remote_edit.trim().to_string();
                        if !target.is_empty() {
                            self.sessions[active].remote_list_dir(&target);
                            self.log(format!("cd {}", target));
                        }
                    }
                });
            });
        });
    }

    // ----- Drives bar (local) -----
    fn drives_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Lecteurs :");
            for (letter, root) in drive_letters() {
                if ui.button(&letter).clicked() {
                    let s = &mut self.sessions[self.active];
                    s.local_path = root;
                    s.refresh_local();
                }
            }
            ui.separator();
            ui.label("Synchroniser");
            if ui.button("Local → Distant").clicked() {
                self.log("Synchronisation locale → distante (stub).");
            }
            if ui.button("Distant → Local").clicked() {
                self.log("Synchronisation distante → locale (stub).");
            }
        });
    }

    // ----- The two file panes -----
    fn file_panes(&mut self, ui: &mut egui::Ui) {
        let half = ui.available_width() * 0.5;
        egui::Panel::left("local_pane")
            .resizable(true)
            .default_size(half)
            .size_range(250.0..=f32::INFINITY)
            .show(ui, |ui| self.local_pane(ui));
        egui::CentralPanel::no_frame().show(ui, |ui| self.remote_pane(ui));
    }

    fn local_pane(&mut self, ui: &mut egui::Ui) {
        let active = self.active;
        let local_path = self.sessions[active].local_path.clone();
        ui.heading("Local");
        ui.separator();
        // Drop zone: accepts "R:<remote path>" payloads dragged from the remote pane.
        let local_path_for_drop = local_path.clone();
        let (inner, dropped) = ui.dnd_drop_zone::<String, _>(egui::Frame::default(), |ui| {
            egui::Grid::new("local_grid").num_columns(3).striped(true).show(ui, |ui| {
                ui.strong("Nom");
                ui.strong("Taille");
                ui.strong("Modifié");
                ui.end_row();
                for i in 0..self.sessions[active].local_items.len() {
                    let item = self.sessions[active].local_items[i].clone();
                    let selected = self.local_selected.iter().any(|n| *n == item.name);
                    let label = if item.is_dir {
                        format!("📁 {}", item.name)
                    } else {
                        format!("📄 {}", item.name)
                    };
                    let payload = format!("L:{}", item.name);
                    let drag = ui.dnd_drag_source(
                        ui.scope_id().with(("local_drag", i)),
                        payload,
                        |ui| ui.selectable_label(selected, label),
                    );
                    let resp = drag.response;
                    if resp.clicked() {
                        let ctrl = ui.input(|i| i.modifiers.ctrl);
                        if item.is_dir {
                            let s = &mut self.sessions[active];
                            s.local_path = s.local_path.join(&item.name);
                            s.refresh_local();
                            self.local_selected.clear();
                        } else {
                            click_select(&mut self.local_selected, &item.name, ctrl);
                            self.status_message =
                                format!("{} — {}", item.name, format_size(item.size));
                        }
                    }
                    ui.label(if item.is_dir { "".into() } else { format_size(item.size) });
                    ui.label(item.modified.clone().unwrap_or_default());
                    ui.end_row();
                }
            });
        });
        let _ = inner;
        if let Some(payload) = dropped {
            if let Some(remote) = payload.strip_prefix("R:") {
                let name = PathBuf::from(remote)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| remote.to_string());
                let local = local_path_for_drop.join(&name);
                self.log(format!("Download {remote} -> {}", local.display()));
                self.sessions[active].remote_send(RemoteCmd::Download {
                    remote: remote.to_string(),
                    local,
                });
            }
        }
        ui.separator();
        ui.small(format!("{}  ({} sélectionné(s))", local_path.display(), self.local_selected.len()));
    }

    fn remote_pane(&mut self, ui: &mut egui::Ui) {
        let active = self.active;
        let connected = self.sessions[active].remote_connected();
        let remote_path = self.sessions[active].remote_path.clone();
        let loading = self.sessions[active].remote_loading;
        let proto = self.sessions[active].remote_proto.clone();
        ui.horizontal(|ui| {
            ui.heading(if connected {
                format!("Distant ({proto})")
            } else if loading {
                "Distant — connexion…".to_string()
            } else {
                "Distant — déconnecté".to_string()
            });
            ui.add_space(8.0);
            if ui.button("↺").on_hover_text("Actualiser").clicked() && connected {
                let p = self.sessions[active].remote_path.clone();
                self.sessions[active].remote_list_dir(&p);
            }
            if ui.button("⬆").on_hover_text("Dossier parent").clicked() && connected {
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
                if ui.button("📁+").on_hover_text("Nouveau dossier").clicked() {
                    self.op_dialog = Some(OpDialog {
                        kind: OpKind::Mkdir,
                        path: remote_path.clone(),
                        input: String::new(),
                    });
                }
                if ui.button("✎").on_hover_text("Renommer la sélection").clicked() {
                    if let Some(name) = self.remote_selected.first().cloned() {
                        let full = join_remote(&remote_path, &name);
                        self.op_dialog = Some(OpDialog {
                            kind: OpKind::Rename,
                            path: full,
                            input: name,
                        });
                    }
                }
                if ui.button("🗑").on_hover_text("Supprimer la sélection").clicked() {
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
                if ui.button("🔒").on_hover_text("Chmod la sélection").clicked() {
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
                    .on_hover_text("Télécharger la sélection vers le panneau local")
                    .clicked()
                {
                    self.download_remote_selection(active);
                }
                if ui
                    .button("⬆")
                    .on_hover_text("Téléverser la sélection locale vers le distant")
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
                ui.label("Chargement…");
            });
        }
        if !connected && !loading {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(40.0);
                    ui.label("Aucune session distante ouverte.");
                    if ui.button("Ouvrir une session…").clicked() {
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
            egui::Grid::new("remote_grid").num_columns(3).striped(true).show(ui, |ui| {
                ui.strong("Nom");
                ui.strong("Taille");
                ui.strong("Modifié");
                ui.end_row();
                for i in 0..self.sessions[active].remote_items.len() {
                    let item = self.sessions[active].remote_items[i].clone();
                    let selected = self.remote_selected.iter().any(|n| *n == item.name);
                    let label = if item.is_dir {
                        format!("📁 {}", item.name)
                    } else {
                        format!("📄 {}", item.name)
                    };
                    let full_remote = join_remote(&remote_path, &item.name);
                    let payload = format!("R:{full_remote}");
                    let drag = ui.dnd_drag_source(
                        ui.scope_id().with(("remote_drag", i)),
                        payload,
                        |ui| ui.selectable_label(selected, label),
                    );
                    let resp = drag.response;
                    if resp.clicked() {
                        let ctrl = ui.input(|i| i.modifiers.ctrl);
                        if item.is_dir {
                            let new_path = full_remote.clone();
                            self.sessions[active].remote_list_dir(&new_path);
                            self.remote_selected.clear();
                            self.log(format!("cd {new_path}"));
                        } else {
                            click_select(&mut self.remote_selected, &item.name, ctrl);
                        }
                    }
                    if resp.double_clicked() && !item.is_dir {
                        let local = local_path_for_drop.join(&item.name);
                        self.log(format!("Download {full_remote} -> {}", local.display()));
                        self.sessions[active].remote_send(RemoteCmd::Download {
                            remote: full_remote.clone(),
                            local,
                        });
                    }
                    ui.label(if item.is_dir { "".into() } else { format_size(item.size) });
                    ui.label(item.modified.clone().unwrap_or_default());
                    ui.end_row();
                }
            });
        });
        let _ = inner;
        if let Some(payload) = dropped {
            if let Some(name) = payload.strip_prefix("L:") {
                let local = local_path_for_drop.join(name);
                self.log(format!("Upload {} -> {remote_path_for_drop}", local.display()));
                self.sessions[active].remote_send(RemoteCmd::Upload {
                    local,
                    remote_dir: remote_path_for_drop.clone(),
                });
            }
        }
        ui.separator();
        ui.small(format!(
            "{}  ({} sélectionné(s))",
            remote_path,
            self.remote_selected.len()
        ));
    }

    fn download_remote_selection(&mut self, active: usize) {
        let names: Vec<String> = if self.remote_selected.is_empty() {
            Vec::new()
        } else {
            self.remote_selected.clone()
        };
        if names.is_empty() {
            self.log("Aucun fichier distant sélectionné.".to_string());
            return;
        }
        let remote_dir = self.sessions[active].remote_path.clone();
        let local_dir = self.sessions[active].local_path.clone();
        for name in names {
            let remote = join_remote(&remote_dir, &name);
            let local = local_dir.join(&name);
            self.log(format!("Download {remote} -> {}", local.display()));
            self.sessions[active].remote_send(RemoteCmd::Download { remote, local });
        }
        self.remote_selected.clear();
    }

    fn upload_local_selection(&mut self, active: usize) {
        let names: Vec<String> = if self.local_selected.is_empty() {
            Vec::new()
        } else {
            self.local_selected.clone()
        };
        if names.is_empty() {
            self.log("Aucun fichier local sélectionné.".to_string());
            return;
        }
        let remote_dir = self.sessions[active].remote_path.clone();
        let local_dir = self.sessions[active].local_path.clone();
        for name in names {
            let local = local_dir.join(&name);
            if !local.is_file() {
                continue;
            }
            self.log(format!("Upload {} -> {remote_dir}", local.display()));
            self.sessions[active].remote_send(RemoteCmd::Upload {
                local,
                remote_dir: remote_dir.clone(),
            });
        }
        self.local_selected.clear();
    }

    // ----- Transfer progress -----
    fn transfers_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Transferts :");
            for t in &self.active_transfers {
                let frac = if t.total > 0 {
                    (t.done as f32 / t.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(&t.name);
                        ui.small(format!(
                            "{} / {}",
                            format_size(t.done),
                            if t.total > 0 { format_size(t.total) } else { "?".into() }
                        ));
                    });
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(220.0)
                            .text(format!("{:.0}%", frac * 100.0)),
                    );
                });
            }
        });
    }

    // ----- Console -----
    fn console_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("Console");
            ui.separator();
            if ui.button("Effacer").clicked() {
                self.console_lines.clear();
            }
        });
        egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            for line in &self.console_lines {
                ui.monospace(line);
            }
        });
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.console_input)
                    .desired_width(f32::INFINITY)
                    .hint_text("Commande…"),
            );
            let cmd = self.console_input.trim().to_string();
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !cmd.is_empty() {
                self.log(format!("> {}", cmd));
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
                format!("{} ({}) — {}", s.name, s.remote_proto, s.remote_path)
            } else if s.remote_loading {
                format!("{} — connexion…", s.name)
            } else {
                "Non connecté".to_string()
            });
        });
    }

    // ----- New session dialog -----
    fn dialogs(&mut self, ctx: &egui::Context) {
        if self.open_session_dialog {
            let mut open = true;
            egui::Window::new("Nouvelle session")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(ctx, |ui| {
                    egui::Grid::new("session_grid").num_columns(2).show(ui, |ui| {
                        ui.label("Nom de session :");
                        ui.text_edit_singleline(&mut self.session_name_input);
                        ui.end_row();
                        ui.label("Hôte :");
                        ui.text_edit_singleline(&mut self.host_input);
                        ui.end_row();
                        ui.label("Protocole :");
                        ui.horizontal(|ui| {
                            for p in [Protocol::Sftp, Protocol::Ftp, Protocol::Ftps] {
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
                        ui.label("Port :");
                        ui.text_edit_singleline(&mut self.port_input);
                        ui.end_row();
                        ui.label("Nom d'utilisateur :");
                        ui.text_edit_singleline(&mut self.user_input);
                        ui.end_row();
                        ui.label("Authentification :");
                        ui.horizontal(|ui| {
                            for (kind, label) in [
                                (AuthKind::Password, "Mot de passe"),
                                (AuthKind::PrivateKey, "Clé privée"),
                            ] {
                                if ui.selectable_label(self.auth_kind == kind, label).clicked() {
                                    self.auth_kind = kind;
                                }
                            }
                        });
                        ui.end_row();
                        match self.auth_kind {
                            AuthKind::Password => {
                                ui.label("Mot de passe :");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.pass_input).password(true),
                                );
                            }
                            AuthKind::PrivateKey => {
                                ui.label("Fichier de clé :");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.key_path_input)
                                        .hint_text("C:\\Users\\moi\\.ssh\\id_ed25519"),
                                );
                                ui.end_row();
                                ui.label("Passphrase :");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.key_pass_input)
                                        .password(true),
                                );
                            }
                        }
                        ui.end_row();
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() {
                            let host = self.host_input.trim().to_string();
                            if host.is_empty() {
                                self.log("Hôte requis.".to_string());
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
                                let auth = if self.proto_sel == Protocol::Sftp
                                    && self.auth_kind == AuthKind::PrivateKey
                                {
                                    AuthMethod::PrivateKey {
                                        path: self.key_path_input.trim().to_string(),
                                        passphrase: if self.key_pass_input.is_empty() {
                                            None
                                        } else {
                                            Some(self.key_pass_input.clone())
                                        },
                                    }
                                } else {
                                    AuthMethod::Password(self.pass_input.clone())
                                };
                                let mut s = Session::new(&name);
                                s.remote_path = "/".to_string();
                                s.connect_remote(ConnectParams {
                                    protocol: self.proto_sel,
                                    host: host.clone(),
                                    port,
                                    user: self.user_input.clone(),
                                    auth,
                                });
                                self.sessions.push(s);
                                self.active = self.sessions.len() - 1;
                                self.open_session_dialog = false;
                                self.log(format!("Session « {} » — connexion {}:{}…", name, host, port));
                            }
                        }
                        if ui.button("Annuler").clicked() {
                            self.open_session_dialog = false;
                        }
                    });
                });
            if !open {
                self.open_session_dialog = false;
            }
        }

        // ----- Host key verification dialog -----
        if let Some(idx) = self.sessions.iter().position(|s| s.pending_hostkey.is_some()) {
            let mut trust = false;
            let mut reject = false;
            {
                let q = self.sessions[idx].pending_hostkey.as_ref().unwrap();
                let mut open = true;
                egui::Window::new("Vérification de la clé d'hôte")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .open(&mut open)
                    .show(ctx, |ui| {
                        if q.changed {
                            ui.colored_label(
                                egui::Color32::YELLOW,
                                "ATTENTION : la clé de ce serveur a CHANGÉ depuis la dernière connexion !",
                            );
                            ui.add_space(6.0);
                        } else {
                            ui.label("Clé d'hôte inconnue pour ce serveur.");
                        }
                        ui.label(format!("Serveur : {}:{}", q.host, q.port));
                        ui.label(format!("Type : {}", q.algo));
                        ui.label(egui::RichText::new(&q.fingerprint).monospace().strong());
                        ui.label("Empreinte SHA256 — comparez-la avec la clé affichée sur le serveur.");
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Faire confiance et connecter").clicked() {
                                trust = true;
                            }
                            if ui.button("Rejeter").clicked() {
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

        // ----- Remote operation dialog (mkdir / rename / chmod) -----
        let op_snapshot = self.op_dialog.as_ref().map(|o| {
            (o.kind, o.path.clone(), o.input.clone())
        });
        if let Some((kind, op_path, mut input)) = op_snapshot {
            let mut open = true;
            let title = match kind {
                OpKind::Mkdir => "Nouveau dossier distant",
                OpKind::Rename => "Renommer",
                OpKind::Chmod => "Permissions (chmod)",
            };
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.label(format!("Chemin : {op_path}"));
                    ui.add_space(6.0);
                    let hint = match kind {
                        OpKind::Mkdir => "Nom du dossier…",
                        OpKind::Rename => "Nouveau nom…",
                        OpKind::Chmod => "Mode octal, ex. 755…",
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut input).hint_text(hint),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() {
                            confirmed = true;
                        }
                        if ui.button("Annuler").clicked() {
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
                                self.log(
                                    "Mode chmod invalide (octal attendu, ex. 755).",
                                );
                            }
                        }
                    }
                }
            } else if cancelled {
                self.op_dialog = None;
            }
        }
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.console_lines.push(msg.into());
        if self.console_lines.len() > 500 {
            self.console_lines.remove(0);
        }
    }
}
