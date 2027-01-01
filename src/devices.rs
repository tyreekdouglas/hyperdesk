//! Multi-device host directory: registered host devices (online / offline / pending),
//! persisted metadata, and small URL encode/decode helpers.

use crate::auth;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDevice {
    pub device_id: String,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicDevice {
    pub device_id: String,
    pub alias: String,
    pub hostname: String,
    pub os: String,
    pub ip: String,
    pub online: bool,
    pub pending: bool,
    pub direct: bool,
    pub last_seen: u64,
}

pub struct DeviceDirectory {
    file: Option<PathBuf>,
    entries: Mutex<HashMap<String, StoredDevice>>,
    online: Mutex<HashMap<String, OnlineMeta>>,
}

#[derive(Clone)]
struct OnlineMeta {
    hostname: String,
    os: String,
    alias: String,
    ip: String,
    fp: String,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl DeviceDirectory {
    pub fn new() -> Self {
        let file = std::env::var("HOME")
            .map(|h| PathBuf::from(h).join(".config/hyperdesk/devices.json"))
            .ok();
        if let Some(ref p) = file {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let entries: HashMap<String, StoredDevice> = file
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            file,
            entries: Mutex::new(entries),
            online: Mutex::new(HashMap::new()),
        }
    }

    fn persist(&self) {
        let Some(ref path) = self.file else { return };
        if let Ok(map) = self.entries.lock() {
            let mut list: Vec<&StoredDevice> = map.values().collect();
            list.sort_by(|a, b| a.alias.cmp(&b.alias).then(a.device_id.cmp(&b.device_id)));
            if let Ok(json) = serde_json::to_string_pretty(&list) {
                let _ = fs::write(path, json);
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
        }
    }

    pub fn exists(&self, id: &str) -> bool {
        self.entries
            .lock()
            .map(|m| m.contains_key(id))
            .unwrap_or(false)
    }

    pub fn create(&self, alias: &str) -> Result<StoredDevice, String> {
        let mut id = auth::generate_device_id();
        {
            let mut map = self.entries.lock().map_err(|_| "directory lock error".to_string())?;
            for _ in 0..20 {
                if !map.contains_key(&id) {
                    break;
                }
                id = auth::generate_device_id();
            }
            let dev = StoredDevice {
                device_id: id.clone(),
                alias: if alias.trim().is_empty() {
                    "New Device".to_string()
                } else {
                    alias.trim().to_string()
                },
                hostname: String::new(),
                os: String::new(),
                ip: String::new(),
                last_seen: 0,
            };
            map.insert(id, dev.clone());
            drop(map);
            self.persist();
            Ok(dev)
        }
    }

    pub fn delete(&self, id: &str) -> bool {
        let removed = self
            .entries
            .lock()
            .map(|mut m| m.remove(id).is_some())
            .unwrap_or(false);
        if let Ok(mut online) = self.online.lock() {
            online.remove(id);
        }
        if removed {
            self.persist();
        }
        removed
    }

    pub fn rename(&self, id: &str, alias: &str) -> bool {
        let ok = self
            .entries
            .lock()
            .map(|mut m| {
                if let Some(e) = m.get_mut(id) {
                    e.alias = alias.trim().to_string();
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if ok {
            self.persist();
        }
        ok
    }

    /// Fingerprint of the machine currently registered online under this ID (empty if unknown).
    pub fn online_fp(&self, id: &str) -> Option<String> {
        self.online
            .lock()
            .ok()
            .and_then(|o| o.get(id).map(|m| m.fp.clone()))
    }

    pub fn mark_online(&self, id: &str, hostname: String, os: String, alias: String, ip: String, fp: String) {
        {
            let mut online = match self.online.lock() {
                Ok(o) => o,
                Err(_) => return,
            };
            online.insert(
                id.to_string(),
                OnlineMeta {
                    hostname: hostname.clone(),
                    os: os.clone(),
                    alias: alias.clone(),
                    ip: ip.clone(),
                    fp: fp.clone(),
                },
            );
        }
        if let Ok(mut map) = self.entries.lock() {
            let e = map.entry(id.to_string()).or_insert_with(|| StoredDevice {
                device_id: id.to_string(),
                alias: if alias.is_empty() { hostname.clone() } else { alias.clone() },
                hostname: String::new(),
                os: String::new(),
                ip: String::new(),
                last_seen: 0,
            });
            if !alias.is_empty() {
                e.alias = alias;
            } else if e.alias.is_empty() {
                e.alias = hostname.clone();
            }
            if !hostname.is_empty() {
                e.hostname = hostname;
            }
            if !os.is_empty() {
                e.os = os;
            }
            if !ip.is_empty() {
                e.ip = ip;
            }
            e.last_seen = now_secs();
            drop(map);
            self.persist();
        }
    }

    pub fn mark_offline(&self, id: &str) {
        if let Ok(mut online) = self.online.lock() {
            online.remove(id);
        }
        if let Ok(mut map) = self.entries.lock() {
            if let Some(e) = map.get_mut(id) {
                e.last_seen = now_secs();
            }
            drop(map);
            self.persist();
        }
    }

    /// List all registered devices, optionally adding the local hub host itself.
    pub fn list(&self, local_host: Option<(String, String, String, String)>) -> Vec<PublicDevice> {
        let online = self.online.lock().map(|m| m.clone()).unwrap_or_default();
        let entries = self.entries.lock().map(|m| m.clone()).unwrap_or_default();
        let mut out: Vec<PublicDevice> = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for (id, meta) in &online {
            seen.insert(id.clone());
            let stored = entries.get(id);
            let alias = if !meta.alias.is_empty() {
                meta.alias.clone()
            } else if let Some(s) = stored {
                s.alias.clone()
            } else if !meta.hostname.is_empty() {
                meta.hostname.clone()
            } else {
                id.clone()
            };
            out.push(PublicDevice {
                device_id: id.clone(),
                alias,
                hostname: meta.hostname.clone(),
                os: meta.os.clone(),
                ip: meta.ip.clone(),
                online: true,
                pending: false,
                direct: false,
                last_seen: stored.map(|s| s.last_seen).unwrap_or_else(now_secs),
            });
        }
        for (id, s) in &entries {
            if seen.contains(id) {
                continue;
            }
            out.push(PublicDevice {
                device_id: id.clone(),
                alias: if s.alias.is_empty() { id.clone() } else { s.alias.clone() },
                hostname: s.hostname.clone(),
                os: s.os.clone(),
                ip: s.ip.clone(),
                online: false,
                pending: s.last_seen == 0,
                direct: false,
                last_seen: s.last_seen,
            });
        }
        if let Some((id, hostname, os, alias)) = local_host {
            if let Some(existing) = out.iter_mut().find(|d| d.device_id == id) {
                existing.online = true;
                existing.direct = true;
                existing.pending = false;
                if existing.hostname.is_empty() {
                    existing.hostname = hostname;
                }
                if existing.os.is_empty() {
                    existing.os = os;
                }
                if existing.alias.is_empty() {
                    existing.alias = alias;
                }
            } else {
                out.insert(
                    0,
                    PublicDevice {
                        device_id: id,
                        alias,
                        hostname,
                        os,
                        ip: String::new(),
                        online: true,
                        pending: false,
                        direct: true,
                        last_seen: now_secs(),
                    },
                );
            }
        }
        // Sort: online first, then alias
        out.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then(a.alias.to_lowercase().cmp(&b.alias.to_lowercase()))
        });
        out
    }
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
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
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Parse a `a=1&b=2` query string into key/values (percent-decoded).
pub fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}
