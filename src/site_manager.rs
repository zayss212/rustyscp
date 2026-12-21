// ============================================================
// Site Manager — saved sessions, inspired by WinSCP's
// bookmarks stored in WinSCP.ini. Sites are persisted as INI
// under the user config dir; passwords go to the OS credential
// store (Windows Credential Manager / macOS Keychain /
// Secret Service) via the `keyring` crate, with an INI
// plaintext fallback when no keyring is available.
// ============================================================

use crate::backend::{AuthMethod, ConnectParams, Protocol, ProxyKind, ProxyParams};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SiteAuth {
    Password,
    PrivateKey,
    /// Authenticate with a key held by the local SSH agent.
    Agent,
    /// Keyboard-interactive auth (PAM, 2FA, OTP prompts).
    KeyboardInteractive,
}

#[derive(Clone, Debug)]
pub struct Site {
    pub name: String,
    /// Folder path inside the site tree ("" = root, "a/b" nested).
    pub folder: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SiteAuth,
    /// Only filled when editing; never written to the INI directly —
    /// passwords live in the OS keyring (or the ini fallback).
    pub password: Option<String>,
    pub key_path: String,
    pub key_passphrase: Option<String>,
    pub local_dir: String,
    pub description: String,
    /// WinSCP-style colour name for the tab ("", "red", "green"...).
    pub color: String,
    /// Proxy settings: kind is "" (none), "socks5" or "http".
    pub proxy_kind: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub proxy_user: String,
    /// Resolved from the keyring like `password`; never written plainly
    /// unless no keyring backend is available.
    pub proxy_password: Option<String>,
    /// FTP passive mode; false selects active mode (PORT/EPRT).
    pub ftp_passive: bool,
}

impl Site {
    /// Unique key used for keyring accounts and INI section names.
    pub fn key(&self) -> String {
        if self.folder.is_empty() {
            self.name.clone()
        } else {
            format!("{}/{}", self.folder, self.name)
        }
    }

    pub fn full_name(&self) -> String {
        if self.folder.is_empty() {
            self.name.clone()
        } else {
            format!("{}/{}", self.folder, self.name)
        }
    }

    pub fn to_params(&self) -> ConnectParams {
        let auth = match self.auth {
            SiteAuth::Password => AuthMethod::Password(self.password.clone().unwrap_or_default()),
            SiteAuth::PrivateKey => AuthMethod::PrivateKey {
                path: self.key_path.clone(),
                passphrase: self.key_passphrase.clone(),
            },
            SiteAuth::Agent => AuthMethod::Agent,
            SiteAuth::KeyboardInteractive => AuthMethod::KeyboardInteractive,
        };
        ConnectParams {
            protocol: self.protocol,
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            auth,
            proxy: self.proxy_params(),
            agent_forward: false,
            ftp_passive: self.ftp_passive,
        }
    }

    /// Builds the proxy params when a proxy kind is configured.
    pub fn proxy_params(&self) -> Option<ProxyParams> {
        let kind = match self.proxy_kind.as_str() {
            "socks4" => ProxyKind::Socks4,
            "socks5" => ProxyKind::Socks5,
            "http" => ProxyKind::Http,
            _ => return None,
        };
        if self.proxy_host.is_empty() {
            return None;
        }
        Some(ProxyParams {
            kind,
            host: self.proxy_host.clone(),
            port: if self.proxy_port == 0 { 1080 } else { self.proxy_port },
            user: if self.proxy_user.is_empty() {
                None
            } else {
                Some(self.proxy_user.clone())
            },
            pass: self.proxy_password.clone(),
        })
    }
}

// ---------------- Storage ----------------

fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("RustySCP");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".config").join("rustyscp");
        let _ = std::fs::create_dir_all(&p);
        return p;
    }
    PathBuf::from(".")
}

pub fn sites_file() -> PathBuf {
    config_dir().join("sites.ini")
}

const KEYRING_SERVICE: &str = "RustySCP";

fn keyring_account(site_key: &str) -> String {
    format!("site:{site_key}")
}

fn keyring_account_proxy(site_key: &str) -> String {
    format!("siteproxy:{site_key}")
}

pub(crate) fn keyring_get_account(service_account: &str) -> Option<String> {
    keyring::Entry::new(KEYRING_SERVICE, service_account)
        .ok()
        .and_then(|e| e.get_password().ok())
        .filter(|p| !p.is_empty())
}

fn keyring_get(site_key: &str) -> Option<String> {
    keyring_get_account(&keyring_account(site_key))
}

fn keyring_get_proxy(site_key: &str) -> Option<String> {
    keyring_get_account(&keyring_account_proxy(site_key))
}

pub(crate) fn keyring_set_account(service_account: &str, password: &str) -> bool {
    keyring::Entry::new(KEYRING_SERVICE, service_account)
        .and_then(|e| e.set_password(password))
        .is_ok()
}

fn keyring_set(site_key: &str, password: &str) -> bool {
    keyring_set_account(&keyring_account(site_key), password)
}

fn keyring_set_proxy(site_key: &str, password: &str) -> bool {
    keyring_set_account(&keyring_account_proxy(site_key), password)
}

pub(crate) fn keyring_delete_account(service_account: &str) {
    if let Ok(e) = keyring::Entry::new(KEYRING_SERVICE, service_account) {
        let _ = e.delete_credential();
    }
}

fn keyring_delete(site_key: &str) {
    keyring_delete_account(&keyring_account(site_key));
    keyring_delete_account(&keyring_account_proxy(site_key));
}

// ---------------- INI (de)serialisation ----------------

/// Minimal INI reader producing section -> key -> value.
fn parse_ini(src: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut section = String::new();
    for line in src.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = inner.trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.entry(section.clone())
                .or_default()
                .insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

fn ini_escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

fn ini_unescape(v: &str) -> String {
    v.replace("\\n", "\n").replace("\\\\", "\\")
}

/// Load all saved sites, resolving passwords from the keyring
/// (falling back to the plaintext `Password=` INI key).
pub fn load_sites() -> Vec<Site> {
    let path = sites_file();
    let Ok(content) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let ini = parse_ini(&content);
    let mut sites = Vec::new();
    for (section, kv) in &ini {
        if !section.starts_with("site ") {
            continue;
        }
        let name = section[5..].trim().to_string();
        if name.is_empty() {
            continue;
        }
        let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
        let folder = get("Folder");
        let site_key = if folder.is_empty() {
            name.clone()
        } else {
            format!("{folder}/{name}")
        };
        let protocol = match get("Protocol").to_uppercase().as_str() {
            "FTP" => Protocol::Ftp,
            "FTPS" => Protocol::Ftps,
            "SCP" => Protocol::Scp,
            "WEBDAV" => Protocol::Webdav,
            "WEBDAVS" => Protocol::Webdavs,
            _ => Protocol::Sftp,
        };
        let port = get("PortNumber").parse().unwrap_or_else(|_| protocol.default_port());
        let auth = match get("Auth").to_lowercase().as_str() {
            "key" | "privatekey" => SiteAuth::PrivateKey,
            "agent" => SiteAuth::Agent,
            "keyboard-interactive" | "ki" => SiteAuth::KeyboardInteractive,
            _ => SiteAuth::Password,
        };
        let password = keyring_get(&site_key)
            .or_else(|| kv.get("Password").map(|p| ini_unescape(p)).filter(|p| !p.is_empty()));
        let proxy_kind = match get("ProxyKind").as_str() {
            "socks4" | "socks5" | "http" => get("ProxyKind"),
            _ => String::new(),
        };
        let proxy_port = get("ProxyPort").parse().unwrap_or(1080);
        let proxy_password = keyring_get_proxy(&site_key)
            .or_else(|| kv.get("ProxyPassword").map(|p| ini_unescape(p)).filter(|p| !p.is_empty()));
        sites.push(Site {
            name,
            folder,
            protocol,
            host: get("HostName"),
            port,
            user: get("UserName"),
            auth,
            password,
            key_path: get("KeyPath"),
            key_passphrase: kv.get("KeyPassphrase").map(|p| ini_unescape(p)),
            local_dir: get("LocalDirectory"),
            description: get("Description"),
            color: get("Color"),
            proxy_kind,
            proxy_host: get("ProxyHost"),
            proxy_port,
            proxy_user: get("ProxyUser"),
            proxy_password,
            ftp_passive: get("FtpPassive") != "0",
        });
    }
    sites.sort_by(|a, b| a.full_name().cmp(&b.full_name()));
    sites
}

/// Persist sites to sites.ini and push passwords into the keyring.
pub fn save_sites(sites: &[Site]) {
    let path = sites_file();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut out = String::from("# RustySCP site manager — generated file, edit via the UI.\n");
    for site in sites {
        out.push_str(&format!("\n[site \"{}\"]\n", ini_escape(&site.full_name())));
        out.push_str(&format!("Folder={}\n", ini_escape(&site.folder)));
        out.push_str(&format!("Protocol={}\n", site.protocol.label()));
        out.push_str(&format!("HostName={}\n", ini_escape(&site.host)));
        out.push_str(&format!("PortNumber={}\n", site.port));
        out.push_str(&format!("UserName={}\n", ini_escape(&site.user)));
        out.push_str(&format!("Auth={}\n", match site.auth {
            SiteAuth::Password => "password",
            SiteAuth::PrivateKey => "key",
            SiteAuth::Agent => "agent",
            SiteAuth::KeyboardInteractive => "keyboard-interactive",
        }));
        if let Some(pw) = &site.password {
            if site.auth == SiteAuth::Password {
                if !keyring_set(&site.key(), pw) {
                    // No keyring available: plaintext fallback like WinSCP.
                    out.push_str(&format!("Password={}\n", ini_escape(pw)));
                }
            }
        }
        if !site.key_path.is_empty() {
            out.push_str(&format!("KeyPath={}\n", ini_escape(&site.key_path)));
        }
        if let Some(kp) = &site.key_passphrase {
            out.push_str(&format!("KeyPassphrase={}\n", ini_escape(kp)));
        }
        if !site.local_dir.is_empty() {
            out.push_str(&format!("LocalDirectory={}\n", ini_escape(&site.local_dir)));
        }
        if !site.description.is_empty() {
            out.push_str(&format!("Description={}\n", ini_escape(&site.description)));
        }
        if !site.color.is_empty() {
            out.push_str(&format!("Color={}\n", ini_escape(&site.color)));
        }
        if !site.proxy_kind.is_empty() && !site.proxy_host.is_empty() {
            out.push_str(&format!("ProxyKind={}\n", site.proxy_kind));
            out.push_str(&format!("ProxyHost={}\n", ini_escape(&site.proxy_host)));
            out.push_str(&format!("ProxyPort={}\n", site.proxy_port));
            if !site.proxy_user.is_empty() {
                out.push_str(&format!("ProxyUser={}\n", ini_escape(&site.proxy_user)));
            }
            if let Some(pp) = &site.proxy_password {
                if !keyring_set_proxy(&site.key(), pp) {
                    out.push_str(&format!("ProxyPassword={}\n", ini_escape(pp)));
                }
            }
        }
        if !site.ftp_passive {
            out.push_str("FtpPassive=0\n");
        }
    }
    let _ = std::fs::write(&path, out);
}

pub fn delete_site_credentials(site: &Site) {
    keyring_delete(&site.key());
}

// ---------------- WinSCP.ini import ----------------

/// Import sessions from a WinSCP.ini file ([Sessions\name] sections).
pub fn import_winscp_ini(path: &std::path::Path) -> Result<Vec<Site>, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let ini = parse_ini(&content);
    let mut sites = Vec::new();
    for (section, kv) in &ini {
        let Some(rest) = section.strip_prefix("Sessions\\") else {
            continue;
        };
        // WinSCP stores nested folders inside the session name.
        let (folder, name) = match rest.rfind('\\') {
            Some(i) => (rest[..i].replace('\\', "/"), rest[i + 1..].to_string()),
            None => (String::new(), rest.to_string()),
        };
        if name.is_empty() {
            continue;
        }
        let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
        let protocol = match get("ProtocolName").to_uppercase().as_str() {
            "FTP" => Protocol::Ftp,
            "FTPS" => Protocol::Ftps,
            "SCP" => Protocol::Scp,
            "WEBDAV" => Protocol::Webdav,
            "WEBDAVS" => Protocol::Webdavs,
            "SFTP" | _ => Protocol::Sftp,
        };
        sites.push(Site {
            name,
            folder,
            protocol,
            host: get("HostName"),
            port: get("PortNumber").parse().unwrap_or_else(|_| protocol.default_port()),
            user: get("UserName"),
            auth: if get("PublicKeyFile").is_empty() {
                SiteAuth::Password
            } else {
                SiteAuth::PrivateKey
            },
            password: kv.get("Password").map(|p| ini_unescape(p)).filter(|p| !p.is_empty()),
            key_path: get("PublicKeyFile"),
            key_passphrase: kv.get("KeyPassphrase").map(|p| ini_unescape(p)),
            local_dir: String::new(),
            description: get("Description"),
            color: String::new(),
            // WinSCP ProxyMethod: 1=SOCKS4, 2=SOCKS5, 3=HTTP, 4=HTTPS.
            proxy_kind: match get("ProxyMethod").parse::<u32>().unwrap_or(0) {
                1 => "socks4".to_string(),
                2 => "socks5".to_string(),
                3 => "http".to_string(),
                _ => String::new(),
            },
            proxy_host: get("ProxyHostName"),
            proxy_port: get("ProxyPortNumber").parse().unwrap_or(1080),
            proxy_user: get("ProxyUserName"),
            proxy_password: kv
                .get("ProxyPassword")
                .map(|p| ini_unescape(p))
                .filter(|p| !p.is_empty()),
            ftp_passive: get("FtpPassive") != "0",
        });
    }
    Ok(sites)
}

/// Merge imported sites into the existing list (skip name clashes
/// by suffixing " (imported)").
pub fn merge_sites(existing: &mut Vec<Site>, imported: Vec<Site>) {
    for mut site in imported {
        let mut candidate = site.full_name();
        let mut n = 1;
        while existing.iter().any(|s| s.full_name() == candidate) {
            n += 1;
            candidate = format!("{} (imported {})", site.full_name(), n);
        }
        if candidate != site.full_name() {
            // Rename the leaf name so full_name() matches the candidate.
            let suffix = format!(" (imported {n})");
            site.name = format!("{}{suffix}", site.name);
        }
        existing.push(site);
    }
    existing.sort_by(|a, b| a.full_name().cmp(&b.full_name()));
}
