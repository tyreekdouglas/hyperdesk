//! RDP Manager — persistent connection profiles, authentication tokens,
//! TCP reachability tests, and FreeRDP session launching on the host display.

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub domain: String,
    /// "full", "smart" or "WxH" e.g. "1366x768"
    #[serde(default = "default_res")]
    pub resolution: String,
    #[serde(default)]
    pub extra_args: String,
}

fn default_port() -> u16 {
    3389
}
fn default_res() -> String {
    "full".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicRdpProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: String,
    pub resolution: String,
    pub extra_args: String,
    pub has_password: bool,
}

impl RdpProfile {
    pub fn public(&self) -> PublicRdpProfile {
        PublicRdpProfile {
            id: self.id.clone(),
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            domain: self.domain.clone(),
            resolution: self.resolution.clone(),
            extra_args: self.extra_args.clone(),
            has_password: !self.password.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveRdpSession {
    pub id: String,
    pub name: String,
    pub pid: u32,
    pub started_at: u64,
    pub log_tail: String,
}

struct RunningSession {
    name: String,
    pid: u32,
    started_at: u64,
}

pub struct RdpManager {
    profiles_file: PathBuf,
    profiles: Mutex<Vec<RdpProfile>>,
    sessions: Mutex<HashMap<String, RunningSession>>,
    display: Option<String>,
}

impl RdpManager {
    pub fn new(display: Option<String>) -> Arc<Self> {
        let dir = std::env::var("HOME")
            .map(|h| PathBuf::from(h).join(".config/hyperdesk"))
            .unwrap_or_else(|_| PathBuf::from("/tmp/hyperdesk"));
        let _ = fs::create_dir_all(&dir);
        let profiles_file = dir.join("rdp_profiles.json");
        let profiles: Vec<RdpProfile> = fs::read_to_string(&profiles_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Arc::new(Self {
            profiles_file,
            profiles: Mutex::new(profiles),
            sessions: Mutex::new(HashMap::new()),
            display,
        })
    }

    fn persist(&self) {
        if let Ok(list) = self.profiles.lock() {
            if let Ok(json) = serde_json::to_string_pretty(&*list) {
                let _ = fs::write(&self.profiles_file, json);
                let _ = fs::set_permissions(&self.profiles_file, fs::Permissions::from_mode(0o600));
            }
        }
    }

    fn log_path(id: &str) -> String {
        format!("/tmp/hyperdesk-rdp-{}.log", id)
    }

    fn is_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }

    pub fn list(&self) -> (Vec<PublicRdpProfile>, Vec<ActiveRdpSession>) {
        // Prune dead sessions
        if let Ok(mut sess) = self.sessions.lock() {
            sess.retain(|_, s| Self::is_alive(s.pid));
        }
        let profiles = self
            .profiles
            .lock()
            .map(|v| v.iter().map(|p| p.public()).collect())
            .unwrap_or_default();
        let active = self
            .sessions
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(id, s)| ActiveRdpSession {
                        id: id.clone(),
                        name: s.name.clone(),
                        pid: s.pid,
                        started_at: s.started_at,
                        log_tail: read_tail(&Self::log_path(id), 2000),
                    })
                    .collect()
            })
            .unwrap_or_default();
        (profiles, active)
    }

    pub fn save(&self, input: RdpProfile) -> Result<RdpProfile, String> {
        let host = input.host.trim().to_string();
        if host.is_empty() {
            return Err("Host is required".to_string());
        }
        let mut list = self.profiles.lock().map_err(|_| "lock error".to_string())?;
        let mut p = input;
        p.host = host;
        p.name = if p.name.trim().is_empty() {
            format!("{}:{}", p.host, p.port)
        } else {
            p.name.trim().to_string()
        };
        if p.port == 0 {
            p.port = 3389;
        }
        if p.resolution.trim().is_empty() {
            p.resolution = "full".to_string();
        }
        if !p.id.is_empty() {
            if let Some(existing) = list.iter_mut().find(|x| x.id == p.id) {
                if p.password.is_empty() {
                    p.password = existing.password.clone();
                }
                *existing = p.clone();
                drop(list);
                self.persist();
                return Ok(p);
            }
        }
        p.id = format!("rdp-{}", random_hex(6));
        list.push(p.clone());
        drop(list);
        self.persist();
        Ok(p)
    }

    pub fn delete(&self, id: &str) -> bool {
        let mut list = match self.profiles.lock() {
            Ok(l) => l,
            Err(_) => return false,
        };
        let before = list.len();
        list.retain(|p| p.id != id);
        let removed = list.len() != before;
        drop(list);
        if removed {
            self.persist();
        }
        removed
    }

    pub fn stop(&self, id: &str) -> Result<String, String> {
        let pid = {
            let mut sess = self.sessions.lock().map_err(|_| "lock error".to_string())?;
            let Some(s) = sess.remove(id) else {
                return Err("No active RDP session for this profile".to_string());
            };
            s.pid
        };
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        Ok(format!("Stopped RDP session (pid {})", pid))
    }

    pub async fn test(self: &Arc<Self>, host: &str, port: u16) -> Result<u32, String> {
        let host = host.trim();
        if host.is_empty() {
            return Err("Host is required".to_string());
        }
        let target = format!("{}:{}", host, if port == 0 { 3389 } else { port });
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&target)
            .await
            .map_err(|e| format!("DNS lookup failed for {}: {}", target, e))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("No address found for {}", target));
        }
        let start = Instant::now();
        let mut last_err = String::new();
        for addr in addrs {
            match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(_)) => return Ok(start.elapsed().as_millis() as u32),
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = "timeout after 5s".to_string(),
            }
        }
        Err(format!("TCP connect to {} failed: {}", target, last_err))
    }

    pub async fn launch(self: &Arc<Self>, id: &str) -> Result<ActiveRdpSession, String> {
        let profile = {
            let list = self.profiles.lock().map_err(|_| "lock error".to_string())?;
            list.iter().find(|p| p.id == id).cloned()
        }
        .ok_or_else(|| "RDP profile not found".to_string())?;

        let bin = find_freerdp().ok_or_else(|| {
            "FreeRDP (xfreerdp) is not installed on the host. Install package freerdp2-x11.".to_string()
        })?;

        // Stop any previous instance for this profile
        let _ = self.stop(id);

        let host_arg = if profile.host.contains(':') && !profile.host.starts_with('[') {
            profile.host.clone()
        } else if profile.port == 3389 {
            profile.host.clone()
        } else {
            format!("{}:{}", profile.host, profile.port)
        };

        let mut args: Vec<String> = vec![
            format!("/v:{}", host_arg),
            "/cert:ignore".to_string(),
            "+auto-reconnect".to_string(),
            "/log-level:WARN".to_string(),
        ];
        if !profile.username.is_empty() {
            args.push(format!("/u:{}", profile.username));
        }
        if !profile.password.is_empty() {
            args.push(format!("/p:{}", profile.password));
        }
        if !profile.domain.is_empty() {
            args.push(format!("/d:{}", profile.domain));
        }
        let res = profile.resolution.trim().to_lowercase();
        if res == "full" || res.is_empty() {
            args.push("/f".to_string());
        } else if res == "smart" {
            args.push("/smart-sizing".to_string());
        } else if let Some((w, h)) = res.split_once('x') {
            if let (Ok(w), Ok(h)) = (w.trim().parse::<u32>(), h.trim().parse::<u32>()) {
                args.push(format!("/w:{}", w));
                args.push(format!("/h:{}", h));
            } else {
                args.push("/f".to_string());
            }
        } else {
            args.push("/f".to_string());
        }
        for extra in profile.extra_args.split_whitespace() {
            args.push(extra.to_string());
        }

        let log_path = Self::log_path(id);
        let log_file = fs::File::create(&log_path)
            .map_err(|e| format!("Cannot open RDP log file: {}", e))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("Cannot clone log handle: {}", e))?;

        let display = self
            .display
            .clone()
            .or_else(|| std::env::var("DISPLAY").ok())
            .unwrap_or_else(|| ":99".to_string());

        let mut cmd = tokio::process::Command::new(&bin);
        cmd.args(&args)
            .env("DISPLAY", &display)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .kill_on_drop(false);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start FreeRDP: {}", e))?;
        let pid = child.id().unwrap_or(0);
        let started_at = now_ms();

        {
            let mut sess = self.sessions.lock().map_err(|_| "lock error".to_string())?;
            sess.insert(
                id.to_string(),
                RunningSession {
                    name: profile.name.clone(),
                    pid,
                    started_at,
                },
            );
        }

        // Reap the child and clear the active entry when it exits.
        let mgr = Arc::clone(self);
        let id_owned = id.to_string();
        tokio::spawn(async move {
            let status = child.wait().await;
            if let Ok(mut sess) = mgr.sessions.lock() {
                if let Some(s) = sess.get(&id_owned) {
                    if s.pid == pid {
                        sess.remove(&id_owned);
                    }
                }
            }
            if let Ok(st) = status {
                println!("[HyperDesk] RDP session {} (pid {}) exited: {}", id_owned, pid, st);
            }
        });

        Ok(ActiveRdpSession {
            id: id.to_string(),
            name: profile.name,
            pid,
            started_at,
            log_tail: read_tail(&log_path, 2000),
        })
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn random_hex(bytes: usize) -> String {
    let raw: Vec<u8> = (0..bytes).map(|_| rand::thread_rng().gen()).collect();
    raw.iter().map(|b| format!("{:02x}", b)).collect()
}

fn read_tail(path: &str, max: usize) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    if buf.len() > max {
        buf = buf[buf.len() - max..].to_vec();
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn exists_exec(p: &str) -> bool {
    fs::metadata(p).map(|m| m.is_file()).unwrap_or(false)
}

pub fn find_freerdp() -> Option<String> {
    for cand in [
        "/usr/bin/xfreerdp",
        "/usr/bin/xfreerdp2",
        "/usr/bin/xfreerdp3",
        "/usr/local/bin/xfreerdp",
    ] {
        if exists_exec(cand) {
            return Some(cand.to_string());
        }
    }
    None
}

pub struct ApiTokens {
    tokens: Mutex<HashMap<String, Instant>>,
}

impl ApiTokens {
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(HashMap::new()),
        }
    }

    pub fn issue(&self) -> String {
        let token = random_hex(32);
        if let Ok(mut map) = self.tokens.lock() {
            map.retain(|_, t| t.elapsed() < Duration::from_secs(60 * 60 * 24));
            map.insert(token.clone(), Instant::now());
        }
        token
    }

    pub fn valid(&self, token: &str) -> bool {
        let Ok(mut map) = self.tokens.lock() else {
            return false;
        };
        map.retain(|_, t| t.elapsed() < Duration::from_secs(60 * 60 * 24));
        map.contains_key(token)
    }

    /// Invalidate every issued token (used after the access password changes).
    pub fn revoke_all(&self) {
        if let Ok(mut map) = self.tokens.lock() {
            map.clear();
        }
    }

    pub fn revoke(&self, token: &str) {
        if let Ok(mut map) = self.tokens.lock() {
            map.remove(token);
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
