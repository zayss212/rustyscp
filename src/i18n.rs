// ============================================================
// UI internationalisation — inspired by WinSCP's INI-based
// translation files. English is the default language; each
// language lives in translations/<code>.ini as `key = value`
// pairs under INI-style sections. The selected language is
// persisted in the user config dir.
// ============================================================

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

const EN_INI: &str = include_str!("../translations/en.ini");
const FR_INI: &str = include_str!("../translations/fr.ini");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    En,
    Fr,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Fr => "fr",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Fr => "Français",
        }
    }

    pub fn all() -> [Lang; 2] {
        [Lang::En, Lang::Fr]
    }

    pub fn from_code(code: &str) -> Lang {
        match code.to_lowercase().as_str() {
            "fr" | "fr-fr" | "french" => Lang::Fr,
            _ => Lang::En,
        }
    }
}

/// Parse `key = value` lines under `[section]` headers; `#` comments
/// ignored. Keys are stored as `section.key` (WinSCP style).
fn parse_ini(src: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut section = String::new();
    for line in src.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().replace("\\t", "\t");
            let key = if section.is_empty() {
                k.trim().to_string()
            } else {
                format!("{}.{}", section, k.trim())
            };
            map.insert(key, v);
        }
    }
    map
}

fn table(lang: Lang) -> &'static HashMap<String, String> {
    static EN: OnceLock<HashMap<String, String>> = OnceLock::new();
    static FR: OnceLock<HashMap<String, String>> = OnceLock::new();
    match lang {
        Lang::En => EN.get_or_init(|| parse_ini(EN_INI)),
        Lang::Fr => FR.get_or_init(|| parse_ini(FR_INI)),
    }
}

/// Translate `key`. Falls back to English, then to the key itself.
pub fn tr(lang: Lang, key: &str) -> String {
    if let Some(v) = table(lang).get(key) {
        return v.clone();
    }
    if lang != Lang::En {
        if let Some(v) = table(Lang::En).get(key) {
            return v.clone();
        }
    }
    key.to_string()
}

/// Replace `{name}` placeholders in a translated template.
pub fn trf(lang: Lang, key: &str, args: &[(&str, &str)]) -> String {
    let mut s = tr(lang, key);
    for (k, v) in args {
        s = s.replace(&format!("{{{k}}}"), v);
    }
    s
}

// ---------------- Persistence ----------------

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

fn lang_file() -> PathBuf {
    config_dir().join("config.ini")
}

pub fn load_lang() -> Lang {
    if let Ok(content) = std::fs::read_to_string(lang_file()) {
        for line in content.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("Language=") {
                return Lang::from_code(v.trim());
            }
        }
    }
    // No saved preference: English is the default language.
    Lang::En
}

pub fn save_lang(lang: Lang) {
    save_pref("Language", lang.code());
}

/// Read a `key=value` preference from config.ini.
pub fn load_pref(key: &str) -> Option<String> {
    let content = std::fs::read_to_string(lang_file()).ok()?;
    for line in content.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix(&format!("{key}=")) {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Write a `key=value` preference, preserving the other keys.
pub fn save_pref(key: &str, value: &str) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let prefix = format!("{key}=");
    let mut lines: Vec<String> = std::fs::read_to_string(lang_file())
        .map(|c| {
            c.lines()
                .filter(|l| !l.trim_start().starts_with(&prefix))
                .map(|l| l.to_string())
                .collect()
        })
        .unwrap_or_default();
    lines.push(format!("{key}={value}"));
    let _ = std::fs::write(lang_file(), lines.join("\n") + "\n");
}
