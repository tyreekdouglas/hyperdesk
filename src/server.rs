//! HTTP + WebSocket Host Server for HyperDesk.
//! Handles static Web UI delivery, REST info endpoint, WebSocket upgrades,
//! authentication, screen streaming, input injection, PTY, files, clipboard, audio & telemetry.

use crate::audio::AudioStreamer;
use crate::auth::{self, RateLimiter};
use crate::capture::{CodecMode, ScreenCapturer};
use crate::clipboard::ClipboardManager;
use crate::files::FileManager;
use crate::input::InputInjector;
use crate::protocol::{ClientMsg, Permissions, ServerMsg};
use crate::pty::PtyManager;
use crate::devices::DeviceDirectory;
use crate::rdp::{self, ApiTokens, RdpManager, RdpProfile};
use crate::relay::{self, RelayRegistry};
use crate::telemetry::TelemetryCollector;
use crate::ws::{self, WsMessage};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const INDEX_HTML: &str = include_str!("../web/index.html");
const STYLE_CSS: &str = include_str!("../web/style.css");
const APP_JS: &str = include_str!("../web/app.js");

#[derive(Clone)]
pub struct HostConfig {
    pub device_id: Arc<std::sync::RwLock<String>>,
    pub hostname: String,
    pub secret: Arc<std::sync::RwLock<String>>,
    pub display: Option<String>,
    pub permissions: Permissions,
    pub relay_registry: RelayRegistry,
    pub rate_limiter: Arc<RateLimiter>,
    pub rdp: Arc<RdpManager>,
    pub api_tokens: Arc<ApiTokens>,
    pub devices: Arc<DeviceDirectory>,
    pub hub_key: Option<String>,
    pub alias: Arc<std::sync::RwLock<String>>,
    /// True when this process runs the hub/relay itself (started without --relay).
    pub is_hub: bool,
    /// AnyDesk-style mode: accept connections by Device ID without a password.
    pub allow_anonymous: Arc<std::sync::RwLock<bool>>,
    /// Per-connection approval + ID allowlist.
    pub access: Arc<crate::access::AccessState>,
}

impl HostConfig {
    /// Current unattended access password (also the API unlock password).
    pub fn secret(&self) -> String {
        self.secret.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Change the password at runtime and persist it so it survives a restart.
    pub fn set_secret(&self, new_secret: &str) {
        let pw = new_secret.trim().to_string();
        if pw.is_empty() {
            return;
        }
        if let Ok(mut w) = self.secret.write() {
            *w = pw.clone();
        }
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("host_password"), &pw);
        let _ = std::fs::set_permissions(
            dir.join("host_password"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        );
    }

    /// Device display name, if configured.
    pub fn alias_name(&self) -> Option<String> {
        self.alias
            .read()
            .ok()
            .map(|g| g.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Set the display name at runtime and persist it.
    pub fn set_alias(&self, new_alias: &str) {
        let a = new_alias.trim().to_string();
        if let Ok(mut w) = self.alias.write() {
            *w = a.clone();
        }
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        if a.is_empty() {
            let _ = std::fs::remove_file(dir.join("alias"));
        } else {
            let _ = std::fs::write(dir.join("alias"), &a);
        }
    }

    pub fn allow_anon(&self) -> bool {
        self.allow_anonymous.read().map(|g| *g).unwrap_or(false)
    }

    /// Toggle password-less connections and persist the choice.
    pub fn set_allow_anonymous(&self, enabled: bool) {
        if let Ok(mut w) = self.allow_anonymous.write() {
            *w = enabled;
        }
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("allow_anonymous"), if enabled { "1" } else { "0" });
    }

    /// Current Device ID (may change at runtime when the hub detects an ID collision).
    pub fn id(&self) -> String {
        self.device_id
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| String::new())
    }

    /// Replace the Device ID at runtime and persist it (plus the machine fingerprint)
    /// so a collision fix survives a restart.
    pub fn set_id(&self, new_id: &str) {
        let id = new_id.trim().to_string();
        if id.is_empty() {
            return;
        }
        if let Ok(mut w) = self.device_id.write() {
            *w = id.clone();
        }
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("device_id"), &id);
        let _ = std::fs::write(dir.join("device_fp"), crate::auth::machine_fingerprint());
    }
}

/// `~/.config/hyperdesk` (falls back to `/tmp/hyperdesk` when HOME is unset).
pub fn config_dir() -> std::path::PathBuf {
    std::env::var("HOME")
        .map(|h| std::path::PathBuf::from(h).join(".config/hyperdesk"))
        .unwrap_or_else(|_| std::path::PathBuf::from("/tmp/hyperdesk"))
}

pub async fn run_server(bind: &str, cfg: HostConfig) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    println!("[HyperDesk] Listening on http://{}", bind);
    println!("[HyperDesk] Device ID: {}", cfg.id());

    loop {
        let (stream, peer) = listener.accept().await?;
        let cfg_clone = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, peer, cfg_clone).await {
                let msg = e.to_string();
                if !msg.contains("Broken pipe") && !msg.contains("Connection reset") {
                    eprintln!("[HyperDesk] Connection {} error: {}", peer, msg);
                }
            }
        });
    }
}

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    cfg: HostConfig,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    // Read the HTTP request byte-by-byte instead of through a BufReader: buffered
    // bytes that arrive together with the headers (e.g. the first WebSocket frame an
    // agent sends right after the 101) must not be discarded when the reader is dropped.
    let mut stream = stream;
    let mut request_line = String::new();
    if read_line_slow(&mut stream, &mut request_line).await? == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let full_path = parts[1];
    let path = full_path.split('?').next().unwrap_or("/");
    let query = full_path.split_once('?').map(|(_, q)| q).unwrap_or("");

    let mut is_ws = false;
    let mut ws_key = String::new();
    let mut content_length: usize = 0;
    let mut auth_header = String::new();
    let mut host_header = String::new();
    let mut hub_key_header = String::new();

    loop {
        let mut line = String::new();
        let n = read_line_slow(&mut stream, &mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "upgrade" && val.eq_ignore_ascii_case("websocket") {
                is_ws = true;
            } else if kl == "sec-websocket-key" {
                ws_key = val.to_string();
            } else if kl == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0).min(1_048_576);
            } else if kl == "authorization" {
                auth_header = val.to_string();
            } else if kl == "host" {
                host_header = val.to_string();
            } else if kl == "x-hyperdesk-hub-key" {
                hub_key_header = val.to_string();
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream.read_exact(&mut body).await?;
    }

    if is_ws && !ws_key.is_empty() {
        // Validate relay-host registrations before completing the WebSocket upgrade so
        // agents get a clear rejection instead of a silent close after a 101.
        let mut relay_host_id: Option<String> = None;
        if let Some(dev_id) = path.strip_prefix("/relay/host/") {
            let dev_id = crate::devices::percent_decode(dev_id.trim_end_matches('/'));
            let key_ok = match cfg.hub_key {
                Some(ref expected) => {
                    rdp::constant_time_eq(hub_key_header.trim().as_bytes(), expected.as_bytes())
                }
                None => true,
            };
            if !key_ok {
                write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"type":"auth_error","message":"Invalid hub key"}"#).await?;
                return Ok(());
            }
            if dev_id.is_empty() {
                write_http(&mut stream, "400 Bad Request", "application/json", br#"{"type":"auth_error","message":"Invalid device id"}"#).await?;
                return Ok(());
            }
            // An agent must never register under the hub host's own ID.
            if dev_id == cfg.id() {
                write_http(&mut stream, "409 Conflict", "application/json", br#"{"type":"auth_error","message":"Device ID collides with the hub host"}"#).await?;
                return Ok(());
            }
            // Two different machines must never share one ID: reject the second one so
            // its agent generates a fresh ID and reconnects.
            let fp = crate::devices::parse_query(query).get("fp").cloned().unwrap_or_default();
            if let Some(existing) = cfg.devices.online_fp(&dev_id) {
                if !fp.is_empty() && !existing.is_empty() && existing != fp {
                    write_http(&mut stream, "409 Conflict", "application/json", br#"{"type":"auth_error","message":"Device ID already registered by another machine"}"#).await?;
                    return Ok(());
                }
            }
            relay_host_id = Some(dev_id);
        }

        let accept = ws::compute_accept_key(&ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\r\n",
            accept
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;

        if let Some(dev_id) = relay_host_id {
            let q = crate::devices::parse_query(query);
            let hostname = q.get("hostname").cloned().unwrap_or_default();
            let os = q.get("os").cloned().unwrap_or_default();
            let alias = q.get("alias").cloned().unwrap_or_default();
            let fp = q.get("fp").cloned().unwrap_or_default();
            let ip = peer.ip().to_string();
            println!(
                "[Hub] Device registering: {} ({})",
                dev_id,
                if alias.is_empty() { &hostname } else { &alias }
            );
            cfg.devices.mark_online(&dev_id, hostname, os, alias, ip, fp);
            relay::handle_relay_host(stream, dev_id.clone(), cfg.relay_registry).await;
            cfg.devices.mark_offline(&dev_id);
            println!("[Hub] Device disconnected: {}", dev_id);
            return Ok(());
        }
        if let Some(dev_id) = path.strip_prefix("/relay/view/") {
            let dev_id = crate::devices::percent_decode(dev_id.trim_end_matches('/'));
            // A viewer asking for this hub's own Device ID talks to the hub host itself.
            if dev_id == cfg.id() {
                handle_ws_session(stream, peer.ip(), cfg).await;
                return Ok(());
            }
            relay::handle_relay_viewer(stream, dev_id, cfg.relay_registry).await;
            return Ok(());
        }

        handle_ws_session(stream, peer.ip(), cfg).await;
        return Ok(());
    }

    let bearer = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .unwrap_or("")
        .trim()
        .to_string();

    if method == "POST" {
        match path {
            "/api/login" => {
                if cfg.rate_limiter.is_blocked(peer.ip()) {
                    write_http(&mut stream, "429 Too Many Requests", "application/json", br#"{"ok":false,"error":"Too many attempts. Wait 30s."}"#).await?;
                    return Ok(());
                }
                let body_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let pw = body_json.get("password").and_then(|v| v.as_str()).unwrap_or("");
                if !cfg.secret().is_empty() && rdp::constant_time_eq(pw.as_bytes(), cfg.secret().as_bytes()) {
                    cfg.rate_limiter.record_success(peer.ip());
                    let token = cfg.api_tokens.issue();
                    let resp = json!({ "ok": true, "token": token }).to_string();
                    write_http(&mut stream, "200 OK", "application/json", resp.as_bytes()).await?;
                } else {
                    cfg.rate_limiter.record_failure(peer.ip());
                    write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Invalid host password"}"#).await?;
                }
                return Ok(());
            }
            "/api/settings" => {
                if !cfg.api_tokens.valid(&bearer) {
                    write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                    return Ok(());
                }
                let req: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        let resp = json!({"ok": false, "error": format!("Invalid JSON: {}", e)}).to_string();
                        write_http(&mut stream, "400 Bad Request", "application/json", resp.as_bytes()).await?;
                        return Ok(());
                    }
                };
                let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let resp = match action {
                    "password" => {
                        let current = req.get("current").and_then(|v| v.as_str()).unwrap_or("");
                        let new_pw = req.get("new").and_then(|v| v.as_str()).unwrap_or("").trim();
                        if !rdp::constant_time_eq(current.as_bytes(), cfg.secret().as_bytes()) {
                            json!({"ok": false, "error": "Current password is incorrect"})
                        } else if new_pw.len() < 6 {
                            json!({"ok": false, "error": "New password must be at least 6 characters"})
                        } else {
                            cfg.set_secret(new_pw);
                            cfg.api_tokens.revoke_all();
                            println!("[HyperDesk] Access password changed from the UI for {}", cfg.id());
                            json!({"ok": true, "message": "Password updated"})
                        }
                    }
                    "anonymous" => {
                        let enabled = req.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                        cfg.set_allow_anonymous(enabled);
                        println!(
                            "[HyperDesk] Password-less connections {} for {}",
                            if enabled { "ENABLED" } else { "disabled" },
                            cfg.id()
                        );
                        json!({"ok": true, "allow_anonymous": enabled})
                    }
                    "alias" => {
                        let alias = req.get("alias").and_then(|v| v.as_str()).unwrap_or("");
                        if alias.trim().len() > 64 {
                            json!({"ok": false, "error": "Device name is too long (max 64)"})
                        } else {
                            cfg.set_alias(alias);
                            json!({"ok": true, "alias": cfg.alias_name().unwrap_or_else(|| cfg.hostname.clone())})
                        }
                    }
                    _ => json!({"ok": false, "error": format!("Unknown action: {}", action)}),
                };
                let status = if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "200 OK"
                } else {
                    "400 Bad Request"
                };
                write_http(&mut stream, status, "application/json", resp.to_string().as_bytes()).await?;
                return Ok(());
            }
            "/api/access" => {
                if !cfg.api_tokens.valid(&bearer) {
                    write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                    return Ok(());
                }
                let req: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        let resp = json!({"ok": false, "error": format!("Invalid JSON: {}", e)}).to_string();
                        write_http(&mut stream, "400 Bad Request", "application/json", resp.as_bytes()).await?;
                        return Ok(());
                    }
                };
                let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let resp = match action {
                    "approval" => {
                        let on = req.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                        cfg.access.set_require_approval(on);
                        json!({"ok": true, "require_approval": on})
                    }
                    "decide" => {
                        let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let approve = req.get("approve").and_then(|v| v.as_bool()).unwrap_or(false);
                        let remember = req.get("remember").and_then(|v| v.as_bool()).unwrap_or(false);
                        let access = req.get("access").and_then(|v| v.as_str());
                        match cfg.access.decide_with(id, approve, remember, access) {
                            Some(p) => json!({
                                "ok": true,
                                "id": p.id,
                                "viewer": p.viewer,
                                "approved": approve,
                                "remembered": approve && remember,
                                "access": p.granted.clone().unwrap_or(p.access.clone()),
                            }),
                            None => json!({"ok": false, "error": "Request not found or already handled"}),
                        }
                    }
                    "allow" => {
                        let viewer = req.get("viewer").and_then(|v| v.as_str()).unwrap_or("");
                        if cfg.access.add_allowed(viewer) {
                            json!({"ok": true, "allowed_ids": cfg.access.policy().allowed_ids})
                        } else {
                            json!({"ok": false, "error": "Viewer ID is empty"})
                        }
                    }
                    "remove" => {
                        let viewer = req.get("viewer").and_then(|v| v.as_str()).unwrap_or("");
                        let removed = cfg.access.remove_allowed(viewer);
                        json!({"ok": removed, "allowed_ids": cfg.access.policy().allowed_ids, "error": if removed { Value::Null } else { json!("Viewer not on the allowlist") }})
                    }
                    _ => json!({"ok": false, "error": format!("Unknown action: {}", action)}),
                };
                let status = if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "200 OK"
                } else {
                    "400 Bad Request"
                };
                write_http(&mut stream, status, "application/json", resp.to_string().as_bytes()).await?;
                return Ok(());
            }
            "/api/rdp" => {
                if !cfg.api_tokens.valid(&bearer) {
                    write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                    return Ok(());
                }
                let req: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        let resp = json!({"ok": false, "error": format!("Invalid JSON: {}", e)}).to_string();
                        write_http(&mut stream, "400 Bad Request", "application/json", resp.as_bytes()).await?;
                        return Ok(());
                    }
                };
                let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let resp = handle_rdp_action(&cfg, action, &req).await;
                let status = if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "200 OK"
                } else {
                    "400 Bad Request"
                };
                write_http(&mut stream, status, "application/json", resp.to_string().as_bytes()).await?;
                return Ok(());
            }
            "/api/devices" => {
                if !cfg.api_tokens.valid(&bearer) {
                    write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                    return Ok(());
                }
                let req: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        let resp = json!({"ok": false, "error": format!("Invalid JSON: {}", e)}).to_string();
                        write_http(&mut stream, "400 Bad Request", "application/json", resp.as_bytes()).await?;
                        return Ok(());
                    }
                };
                let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let resp = handle_device_action(&cfg, action, &req);
                let status = if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "200 OK"
                } else {
                    "400 Bad Request"
                };
                write_http(&mut stream, status, "application/json", resp.to_string().as_bytes()).await?;
                return Ok(());
            }
            _ => {
                write_http(&mut stream, "404 Not Found", "text/plain", b"Not Found").await?;
                return Ok(());
            }
        }
    }

    if method != "GET" {
        write_http(&mut stream, "405 Method Not Allowed", "text/plain", b"Method Not Allowed").await?;
        return Ok(());
    }

    match path {
        "/" | "/index.html" => {
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes()).await?;
        }
        "/style.css" => {
            write_http(&mut stream, "200 OK", "text/css; charset=utf-8", STYLE_CSS.as_bytes()).await?;
        }
        "/app.js" => {
            write_http(&mut stream, "200 OK", "application/javascript; charset=utf-8", APP_JS.as_bytes()).await?;
        }
        "/health" => {
            write_http(&mut stream, "200 OK", "application/json", br#"{"status":"ok"}"#).await?;
        }
        "/api/info" => {
            let x11_ok = crate::x11_ffi::get_x11().is_some();
            let display = cfg
                .display
                .clone()
                .or_else(|| std::env::var("DISPLAY").ok())
                .unwrap_or_default();
            let body = json!({
                "device_id": cfg.id(),
                "hostname": cfg.hostname,
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "version": env!("CARGO_PKG_VERSION"),
                "display": display,
                "x11_loaded": x11_ok,
                "rdp_client": rdp::find_freerdp(),
                "is_hub": cfg.is_hub,
                "allow_anonymous": cfg.allow_anon(),
            })
            .to_string();
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes()).await?;
        }
        "/api/settings" => {
            let authed = cfg.api_tokens.valid(&bearer);
            if !authed {
                write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                return Ok(());
            }
            let body = json!({
                "ok": true,
                "device_id": cfg.id(),
                "alias": cfg.alias_name().unwrap_or_else(|| cfg.hostname.clone()),
                "hostname": cfg.hostname,
                "is_hub": cfg.is_hub,
                "password_is_pin": cfg.secret().len() == 6 && cfg.secret().chars().all(|c| c.is_ascii_digit()),
                "min_password_len": 6,
                "allow_anonymous": cfg.allow_anon(),
            })
            .to_string();
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes()).await?;
        }
        "/api/devices" => {
            let authed = cfg.api_tokens.valid(&bearer);
            let local_alias = cfg.alias_name().unwrap_or_else(|| cfg.hostname.clone());
            let os = format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH);
            let mut list = cfg.devices.list(Some((
                cfg.id(),
                cfg.hostname.clone(),
                os,
                local_alias,
            )));
            if !authed {
                for d in list.iter_mut() {
                    d.ip.clear();
                }
            }
            let body = json!({
                "ok": true,
                "devices": list,
                "local_id": cfg.id(),
                "hub_url": public_base_url(&host_header),
            })
            .to_string();
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes()).await?;
        }
        "/api/hub" => {
            if !cfg.api_tokens.valid(&bearer) {
                write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                return Ok(());
            }
            let base = public_base_url(&host_header);
            let key = cfg.hub_key.clone().unwrap_or_default();
            let cmd = format!(
                "hyperdesk host --relay {} --hub-key {} --alias \"<device-name>\"",
                base, key
            );
            let body = json!({
                "ok": true,
                "hub_url": base,
                "hub_key": key,
                "device_id": cfg.id(),
                "alias": cfg.alias_name().unwrap_or_else(|| cfg.hostname.clone()),
                "register_command": cmd,
            })
            .to_string();
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes()).await?;
        }
        "/api/agent" => {
            if !cfg.api_tokens.valid(&bearer) {
                write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                return Ok(());
            }
            let exe = std::env::current_exe().ok();
            match exe.and_then(|p| std::fs::read(p).ok()) {
                Some(bytes) => {
                    write_http(&mut stream, "200 OK", "application/octet-stream", &bytes).await?;
                }
                None => {
                    write_http(&mut stream, "500 Internal Server Error", "application/json", br#"{"ok":false,"error":"Cannot read agent binary"}"#).await?;
                }
            }
        }
        "/api/access" => {
            if !cfg.api_tokens.valid(&bearer) {
                write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                return Ok(());
            }
            let policy = cfg.access.policy();
            let body = json!({
                "ok": true,
                "require_approval": policy.require_approval,
                "allowed_ids": policy.allowed_ids,
                "pending": cfg.access.list_pending(),
                "timeout_secs": crate::access::APPROVAL_TIMEOUT.as_secs(),
            })
            .to_string();
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes()).await?;
        }
        "/api/rdp" => {
            if !cfg.api_tokens.valid(&bearer) {
                write_http(&mut stream, "401 Unauthorized", "application/json", br#"{"ok":false,"error":"Unauthorized. Unlock with host password."}"#).await?;
                return Ok(());
            }
            let (profiles, active) = cfg.rdp.list();
            let body = json!({
                "ok": true,
                "profiles": profiles,
                "active": active,
                "freerdp": rdp::find_freerdp(),
                "display": cfg.display.clone().or_else(|| std::env::var("DISPLAY").ok()),
            })
            .to_string();
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes()).await?;
        }
        _ => {
            write_http(&mut stream, "404 Not Found", "text/plain", b"Not Found").await?;
        }
    }

    Ok(())
}

fn public_base_url(host_header: &str) -> String {
    if let Ok(v) = std::env::var("HYPERDESK_PUBLIC_URL") {
        let v = v.trim().trim_end_matches('/');
        if !v.is_empty() {
            return v.to_string();
        }
    }
    let h = host_header.trim();
    if h.is_empty() {
        return "http://127.0.0.1:7900".to_string();
    }
    if h.starts_with("localhost") || h.starts_with("127.0.0.1") {
        format!("http://{}", h)
    } else {
        format!("https://{}", h)
    }
}

fn handle_device_action(cfg: &HostConfig, action: &str, req: &Value) -> Value {
    let local_alias = cfg.alias_name().unwrap_or_else(|| cfg.hostname.clone());
    let os = format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH);
    let list_now = |cfg: &HostConfig| -> Vec<crate::devices::PublicDevice> {
        cfg.devices.list(Some((
            cfg.id(),
            cfg.hostname.clone(),
            os.clone(),
            local_alias.clone(),
        )))
    };
    match action {
        "create" => {
            let alias = req.get("alias").and_then(|v| v.as_str()).unwrap_or("");
            let id_opt = req.get("device_id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if !id_opt.is_empty() {
                let id = id_opt.to_string();
                if id == cfg.id() {
                    return json!({"ok": false, "error": "That ID belongs to the hub host itself"});
                }
                if cfg.devices.exists(&id) {
                    return json!({"ok": false, "error": format!("Device ID {} is already registered", id)});
                }
                cfg.devices.mark_online(&id, String::new(), String::new(), alias.to_string(), String::new(), String::new());
                cfg.devices.mark_offline(&id);
                return json!({"ok": true, "device": {"device_id": id, "alias": alias}, "devices": list_now(cfg)});
            }
            match cfg.devices.create(alias) {
                Ok(d) => json!({"ok": true, "device": d, "devices": list_now(cfg)}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "delete" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if id == cfg.id() {
                return json!({"ok": false, "error": "Cannot remove the local hub host"});
            }
            let removed = cfg.devices.delete(id);
            json!({"ok": removed, "removed": removed, "devices": list_now(cfg), "error": if removed { Value::Null } else { json!("Device not found") }})
        }
        "rename" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let alias = req.get("alias").and_then(|v| v.as_str()).unwrap_or("");
            let ok = cfg.devices.rename(id, alias);
            json!({"ok": ok, "devices": list_now(cfg), "error": if ok { Value::Null } else { json!("Device not found") }})
        }
        _ => json!({"ok": false, "error": format!("Unknown action: {}", action)}),
    }
}

async fn handle_rdp_action(cfg: &HostConfig, action: &str, req: &Value) -> Value {
    match action {
        "save" => {
            let input: RdpProfile = match req.get("profile").cloned() {
                Some(v) => match serde_json::from_value(v) {
                    Ok(p) => p,
                    Err(e) => return json!({"ok": false, "error": format!("Invalid profile: {}", e)}),
                },
                None => return json!({"ok": false, "error": "Missing profile"}),
            };
            match cfg.rdp.save(input) {
                Ok(p) => {
                    let (profiles, active) = cfg.rdp.list();
                    json!({"ok": true, "profile": p.public(), "profiles": profiles, "active": active})
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "delete" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let removed = cfg.rdp.delete(id);
            let (profiles, active) = cfg.rdp.list();
            json!({"ok": removed, "removed": removed, "profiles": profiles, "active": active, "error": if removed { Value::Null } else { json!("Profile not found") }})
        }
        "launch" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match cfg.rdp.launch(id).await {
                Ok(sess) => {
                    let (profiles, active) = cfg.rdp.list();
                    json!({"ok": true, "session": sess, "profiles": profiles, "active": active})
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "stop" => {
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match cfg.rdp.stop(id) {
                Ok(msg) => {
                    let (profiles, active) = cfg.rdp.list();
                    json!({"ok": true, "message": msg, "profiles": profiles, "active": active})
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "test" => {
            let host = req.get("host").and_then(|v| v.as_str()).unwrap_or("");
            let port = req.get("port").and_then(|v| v.as_u64()).unwrap_or(3389) as u16;
            match cfg.rdp.test(host, port).await {
                Ok(ms) => json!({"ok": true, "latency_ms": ms, "message": format!("TCP port reachable ({} ms)", ms)}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        _ => json!({"ok": false, "error": format!("Unknown action: {}", action)}),
    }
}

/// Read a single CRLF/LF-terminated line one byte at a time so no extra bytes are
/// consumed from the socket beyond the line terminator.
async fn read_line_slow(stream: &mut TcpStream, out: &mut String) -> std::io::Result<usize> {
    let mut buf = [0u8; 1];
    let mut total = 0usize;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        total += n;
        out.push(buf[0] as char);
        if buf[0] == b'\n' || out.len() > 8192 {
            return Ok(total);
        }
    }
}

async fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

/// Locate an executable on PATH without spawning a shell.
fn which(bin: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Wait for a child process, killing it after `timeout`.
fn wait_with_timeout(mut child: std::process::Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => return None,
        }
    }
}

/// Cheap liveness check for an X display, so a helper that would only exit with a
/// Gtk "cannot open display" error (exit code 1 = same as Cancel) is never spawned.
fn display_reachable(display: &str) -> bool {
    // ":99" or ":99.0" -> /tmp/.X11-unix/X99
    let Some(rest) = display.strip_prefix(':') else { return true };
    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if num.is_empty() {
        return true; // remote/unknown form: let the helper decide
    }
    let sock = std::path::PathBuf::from(format!("/tmp/.X11-unix/X{}", num));
    sock.exists()
}

/// Result of the native host-side prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PromptAnswer {
    Deny,
    Allow(String),
}

// Plain ASCII dashes only: zenity's option parser rejects em dashes in --text.
const ACCESS_LEVELS: [(&str, &str); 4] = [
    ("full", "Full access - control keyboard/mouse, files, terminal, clipboard"),
    ("view", "View only - watch the screen, no input"),
    ("file", "File transfer only - view + files, no control"),
    ("terminal", "Terminal only - view + remote shell, no control"),
];

fn access_label(level: &str) -> &'static str {
    match level {
        "view" => "View only",
        "file" => "File transfer",
        "terminal" => "Terminal",
        _ => "Full access",
    }
}

/// Wake the host screen and dismiss a lock screen before showing a prompt, so the
/// dialog is actually visible on the host desktop instead of hidden behind it.
fn wake_host_screen(display: &str) {
    // 1. logind unlock (works for light-locker even when it never sets LockedHint).
    if let Ok(out) = std::process::Command::new("loginctl")
        .args(["list-sessions", "--no-legend"])
        .output()
    {
        let uid = std::env::var("UID").ok().or_else(|| {
            std::process::Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        });
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 {
                if let Some(ref u) = uid {
                    if cols[1] == u {
                        let _ = std::process::Command::new("loginctl")
                            .args(["unlock-session", cols[0]])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                        break;
                    }
                }
            }
        }
    }
    // 2. DPMS / screensaver on (if xset exists).
    let _ = std::process::Command::new("xset")
        .args(["s", "reset", "dpms", "force", "on"])
        .env("DISPLAY", display)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Repeatedly raise a window with the given title so it stays above a lock screen
/// that may reappear while the dialog is open.
fn raise_window_loop(display: &str, title: &str) {
    let display = display.to_string();
    let title = title.to_string();
    std::thread::spawn(move || {
        for _ in 0..12 {
            std::thread::sleep(Duration::from_millis(700));
            if let Ok(out) = std::process::Command::new("wmctrl")
                .args(["-l"])
                .env("DISPLAY", &display)
                .output()
            {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if line.contains(&title) {
                        if let Some(id) = line.split_whitespace().next() {
                            let _ = std::process::Command::new("wmctrl")
                                .args(["-i", "-a", id])
                                .env("DISPLAY", &display)
                                .status();
                            let _ = std::process::Command::new("xdotool")
                                .args(["windowraise", id])
                                .env("DISPLAY", &display)
                                .status();
                        }
                        break;
                    }
                }
            }
        }
    });
}

/// Show a native "allow this connection?" dialog on the host desktop.
/// The host picks an access level (Full / View only / Files / Terminal) or denies.
/// Returns `None` when no decision could be collected (no helper installed, no
/// usable display, timeout, or the dialog crashed) — never a denial.
fn run_desktop_prompt(
    display: &str,
    title: &str,
    viewer: &str,
    requested: &str,
    hostname: &str,
) -> Option<PromptAnswer> {
    if !display_reachable(display) {
        return None;
    }
    wake_host_screen(display);
    raise_window_loop(display, title);
    let body = format!(
        "{}\n\n{} wants to connect to {} ({}).\nRequested: {}\n\nChoose what to allow:",
        viewer,
        viewer,
        hostname,
        requested,
        access_label(requested)
    );

    // zenity --list is the only cross-desktop way to offer 4 access levels plus Deny.
    if let Some(zenity) = which("zenity") {
        let mut args: Vec<String> = vec![
            "--list".into(),
            "--title".into(), title.into(),
            "--text".into(), body.clone(),
            "--column".into(), "Access level".into(),
            "--column".into(), "What the viewer can do".into(),
            "--hide-column".into(), "1".into(),
            "--print-column".into(), "1".into(),
            "--width".into(), "640".into(),
            "--height".into(), "340".into(),
            "--ok-label".into(), "Allow".into(),
            "--cancel-label".into(), "Deny".into(),
            "--timeout".into(), "60".into(),
        ];
        for (key, desc) in ACCESS_LEVELS {
            args.push(key.into());
            args.push(format!("{}: {}", access_label(key), desc));
        }
        let mut cmd = std::process::Command::new(zenity);
        cmd.args(&args)
            .env("DISPLAY", display)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Ok(mut child) = cmd.spawn() {
            let mut stderr_pipe = child.stderr.take();
            let err_reader = std::thread::spawn(move || {
                let mut buf = String::new();
                if let Some(ref mut pipe) = stderr_pipe {
                    let _ = std::io::Read::read_to_string(pipe, &mut buf);
                }
                buf
            });
            let mut stdout_pipe = child.stdout.take();
            let out_reader = std::thread::spawn(move || {
                let mut buf = String::new();
                if let Some(ref mut pipe) = stdout_pipe {
                    let _ = std::io::Read::read_to_string(pipe, &mut buf);
                }
                buf
            });
            if let Some(status) = wait_with_timeout(child, Duration::from_secs(65)) {
                let stderr = err_reader.join().unwrap_or_default().to_ascii_lowercase();
                let stdout = out_reader.join().unwrap_or_default();
                if !stderr.contains("cannot open display") && !stderr.contains("no display name") {
                    match status.code() {
                        // 0 = a row was picked, 1 = Deny, 5 = timeout (no decision).
                        Some(0) => {
                            let picked = stdout.trim().lines().next().unwrap_or("").trim().to_ascii_lowercase();
                            let level = if matches!(picked.as_str(), "full" | "view" | "file" | "terminal") {
                                picked
                            } else {
                                requested.to_string()
                            };
                            return Some(PromptAnswer::Allow(level));
                        }
                        Some(1) => return Some(PromptAnswer::Deny),
                        // 5 = --timeout elapsed without a decision: do NOT fall through
                        // to the yes/no fallback, that would just prompt again.
                        Some(5) => {
                            println!("[HyperDesk] zenity prompt timed out (no decision)");
                            return None;
                        }
                        other => {
                            println!(
                                "[HyperDesk] zenity exited with {:?} (stderr: {})",
                                other,
                                stderr.lines().next().unwrap_or("")
                            );
                        }
                    }
                } else {
                    println!("[HyperDesk] zenity cannot open display: {}", stderr.trim());
                }
            } else {
                println!("[HyperDesk] zenity timed out");
            }
        } else {
            println!("[HyperDesk] failed to spawn zenity");
        }
    }

    // Fallback: yes/no dialog (cannot pick a level, so the requested one is kept).
    let fallback: Vec<(&str, Vec<String>, fn(i32) -> Option<PromptAnswer>)> = vec![
        (
            "kdialog",
            vec![
                "--title".into(), title.into(),
                "--yesno".into(), body.clone(),
                "--timeout".into(), "60".into(),
            ],
            |code| match code {
                0 => Some(PromptAnswer::Allow(String::new())),
                1 => Some(PromptAnswer::Deny),
                _ => None,
            },
        ),
        (
            "xmessage",
            vec![
                "-center".into(),
                "-title".into(), title.into(),
                "-buttons".into(), "Allow:0,Deny:1".into(),
                "-default".into(), "Allow".into(),
                body.clone(),
            ],
            |code| match code {
                0 => Some(PromptAnswer::Allow(String::new())),
                1 => Some(PromptAnswer::Deny),
                _ => None,
            },
        ),
    ];
    for (bin, args, map_code) in fallback {
        let Some(bin_path) = which(bin) else { continue };
        let mut cmd = std::process::Command::new(bin_path);
        cmd.args(&args)
            .env("DISPLAY", display)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => continue,
        };
        let mut stderr_pipe = child.stderr.take();
        let err_reader = std::thread::spawn(move || {
            let mut buf = String::new();
            if let Some(ref mut pipe) = stderr_pipe {
                let _ = std::io::Read::read_to_string(pipe, &mut buf);
            }
            buf
        });
        let Some(status) = wait_with_timeout(child, Duration::from_secs(65)) else {
            continue;
        };
        let stderr = err_reader.join().unwrap_or_default().to_ascii_lowercase();
        if stderr.contains("cannot open display") || stderr.contains("no display name") {
            continue;
        }
        let code = match status.code() {
            Some(c) => c,
            None => continue,
        };
        if let Some(ans) = map_code(code) {
            return Some(match ans {
                PromptAnswer::Allow(level) if level.is_empty() => {
                    PromptAnswer::Allow(requested.to_string())
                }
                other => other,
            });
        }
    }
    None
}

/// Fire-and-forget desktop approval dialog for a pending viewer request.
fn spawn_desktop_approval_prompt(
    cfg: HostConfig,
    id: String,
    viewer: String,
    access: String,
) {
    let display = cfg
        .display
        .clone()
        .or_else(|| std::env::var("DISPLAY").ok());
    let Some(display) = display else { return };
    let title = "HyperDesk - connection request".to_string();
    let hostname = cfg.hostname.clone();
    let prompt_viewer = viewer.clone();
    let prompt_access = access.clone();
    tokio::spawn(async move {
        let answer = tokio::task::spawn_blocking(move || {
            run_desktop_prompt(&display, &title, &prompt_viewer, &prompt_access, &hostname)
        })
        .await
        .unwrap_or(None);
        // Only apply the desktop answer when nobody has decided through the web UI
        // while the dialog was open.
        if !cfg.access.has_undecided(&id) {
            if answer.is_some() {
                println!(
                    "[HyperDesk] Desktop prompt for {} ignored - request already handled",
                    viewer
                );
            }
            return;
        }
        match answer {
            Some(PromptAnswer::Allow(level)) => {
                cfg.access.decide_with(&id, true, false, Some(&level));
                println!(
                    "[HyperDesk] Desktop prompt: {} APPROVED with {} access",
                    viewer,
                    access_label(&level)
                );
            }
            Some(PromptAnswer::Deny) => {
                cfg.access.decide(&id, false, false);
                println!("[HyperDesk] Desktop prompt: {} DENIED", viewer);
            }
            None => {}
        }
    });
}

pub async fn handle_ws_session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    peer_ip: std::net::IpAddr,
    cfg: HostConfig,
) {
    if cfg.rate_limiter.is_blocked(peer_ip) {
        let err = ServerMsg::AuthError {
            message: "Too many failed attempts. Try again in 30s.".to_string(),
        };
        let _ = ws::write_text(&mut stream, &serde_json::to_string(&err).unwrap()).await;
        return;
    }

    let nonce = auth::generate_nonce();
    let challenge = ServerMsg::AuthChallenge {
        nonce: nonce.clone(),
        device_id: cfg.id(),
        hostname: cfg.hostname.clone(),
        os: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
    };
    if ws::write_text(&mut stream, &serde_json::to_string(&challenge).unwrap())
        .await
        .is_err()
    {
        return;
    }

    // Wait for Auth message
    let mut authed = false;
    let mut requested_access: Option<String> = None;
    let mut client_name: Option<String> = None;
    while let Ok(Some(msg)) = ws::read_frame(&mut stream).await {
        match msg {
            WsMessage::Text(txt) => {
                if let Ok(ClientMsg::Auth { response, client_name: cname, access }) = serde_json::from_str(&txt) {
                    let anon_ok = cfg.allow_anon() && response.trim().is_empty();
                    if anon_ok || auth::verify_hmac_response(&cfg.secret(), &nonce, &response) {
                        cfg.rate_limiter.record_success(peer_ip);
                        requested_access = access;
                        client_name = cname;
                        println!(
                            "[HyperDesk] Authenticated viewer {} ({}){}",
                            peer_ip,
                            client_name.clone().unwrap_or_else(|| "WebClient".to_string()),
                            if anon_ok { " — password-less mode" } else { "" }
                        );
                        authed = true;
                        break;
                    } else {
                        cfg.rate_limiter.record_failure(peer_ip);
                        let err = ServerMsg::AuthError {
                            message: "Invalid password or PIN".to_string(),
                        };
                        let _ = ws::write_text(&mut stream, &serde_json::to_string(&err).unwrap()).await;
                        return;
                    }
                }
            }
            WsMessage::Close => return,
            _ => {}
        }
    }

    if !authed {
        return;
    }

    // AnyDesk-style gate: an unknown viewer must be approved at the host unless it
    // is on the allowlist or approval is switched off.
    let viewer_id = client_name
        .clone()
        .unwrap_or_else(|| format!("Anon-{}", peer_ip));
    let policy = cfg.access.policy();
    if policy.require_approval && !cfg.access.is_allowed(&viewer_id) {
        let access_label = requested_access.clone().unwrap_or_else(|| "full".to_string());
        let pending = cfg.access.create_pending(&viewer_id, &access_label, &peer_ip.to_string());
        spawn_desktop_approval_prompt(
            cfg.clone(),
            pending.id.clone(),
            viewer_id.clone(),
            access_label.clone(),
        );
        let req = ServerMsg::AccessPending {
            id: pending.id.clone(),
            viewer: viewer_id.clone(),
            access: access_label.clone(),
            hostname: cfg.hostname.clone(),
        };
        if ws::write_text(&mut stream, &serde_json::to_string(&req).unwrap())
            .await
            .is_err()
        {
            cfg.access.forget(&pending.id);
            return;
        }
        println!(
            "[HyperDesk] Viewer {} from {} requests '{}' access — waiting for approval",
            viewer_id, peer_ip, access_label
        );
        // Wait for the decision, polling every 250 ms for up to APPROVAL_TIMEOUT.
        let mut decision: Option<(bool, Option<String>)> = None;
        let mut viewer_gone = false;
        for _ in 0..240u32 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if let Some(d) = cfg.access.poll_decision_full(&pending.id) {
                decision = d;
                break;
            }
            // A closed socket means the viewer gave up. Use a short read timeout so
            // a silent viewer never blocks the poll loop.
            match tokio::time::timeout(
                Duration::from_millis(20),
                ws::read_frame(&mut stream),
            )
            .await
            {
                Ok(Ok(Some(WsMessage::Close))) | Ok(Ok(None)) | Ok(Err(_)) => {
                    viewer_gone = true;
                    break;
                }
                _ => {}
            }
        }
        if viewer_gone && decision.is_none() {
            cfg.access.forget(&pending.id);
            return;
        }
        cfg.access.forget(&pending.id);
        let (approved, granted_access, message) = match decision {
            Some((true, level)) => (
                true,
                level,
                "Connection approved".to_string(),
            ),
            Some((false, _)) => (false, None, "Connection denied by the host".to_string()),
            None => (false, None, "Approval timed out".to_string()),
        };
        let res = ServerMsg::AccessResult {
            approved,
            message: message.clone(),
        };
        if ws::write_text(&mut stream, &serde_json::to_string(&res).unwrap())
            .await
            .is_err()
        {
            return;
        }
        if !approved {
            let _ = ws::write_frame(&mut stream, 0x8, &[], false).await;
            return;
        }
        // The host may have picked a different level than the viewer asked for.
        if let Some(level) = granted_access {
            if matches!(level.as_str(), "full" | "view" | "file" | "terminal") {
                requested_access = Some(level);
            }
        }
        println!(
            "[HyperDesk] Viewer {} approved by the host",
            viewer_id
        );
    }

    // Access mode requested by the viewer, clamped by the host's own permissions.
    // "view" = watch only, "file" = view + file transfer, "terminal" = view + PTY,
    // "full" (default) = everything the host allows.
    let access_mode = requested_access
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "view" | "file" | "terminal" | "full"))
        .unwrap_or_else(|| "full".to_string());
    let mut perms = cfg.permissions.clone();
    match access_mode.as_str() {
        "view" => {
            perms.allow_input = false;
            perms.allow_files = false;
            perms.allow_terminal = false;
            perms.allow_clipboard = false;
            perms.allow_audio = true;
        }
        "file" => {
            perms.allow_input = false;
            perms.allow_terminal = false;
        }
        "terminal" => {
            perms.allow_input = false;
            perms.allow_files = false;
        }
        _ => {}
    }
    println!(
        "[HyperDesk] Session access mode '{}' from {} (input={} files={} terminal={} clipboard={} audio={})",
        access_mode, peer_ip,
        perms.allow_input, perms.allow_files, perms.allow_terminal, perms.allow_clipboard, perms.allow_audio
    );

    let mut capturer = ScreenCapturer::new(cfg.display.as_deref());
    let injector = InputInjector::new(cfg.display.as_deref());
    let mut pty_mgr = PtyManager::new();
    let mut file_mgr = FileManager::new();
    let clipboard = ClipboardManager::new();
    let mut telemetry = TelemetryCollector::new();
    let mut audio = AudioStreamer::new();

    let active_mon = capturer.active_monitor().clone();
    let auth_ok = ServerMsg::AuthOk {
        device_id: cfg.id(),
        hostname: cfg.hostname.clone(),
        monitors: capturer.monitors().to_vec(),
        permissions: perms.clone(),
        access_mode: access_mode.clone(),
        screen_w: active_mon.width,
        screen_h: active_mon.height,
    };
    if ws::write_text(&mut stream, &serde_json::to_string(&auth_ok).unwrap())
        .await
        .is_err()
    {
        return;
    }

    let (bin_tx, mut bin_rx) = mpsc::channel::<Vec<u8>>(128);
    let (txt_tx, mut txt_rx) = mpsc::channel::<String>(64);

    let mut target_fps: u8 = 30;
    let mut quality: u8 = 72;
    let mut codec_mode = CodecMode::Auto;
    let mut privacy_mode = false;

    let mut frame_interval = tokio::time::interval(Duration::from_millis(1000 / target_fps as u64));
    frame_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut cursor_interval = tokio::time::interval(Duration::from_millis(25));
    cursor_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut telemetry_interval = tokio::time::interval(Duration::from_secs(1));
    telemetry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut frames_sent_sec: u32 = 0;
    let mut bytes_sent_sec: usize = 0;
    let mut last_dirty: usize = 0;
    let mut last_stat_time = Instant::now();
    let mut told_blank = false;

    loop {
        tokio::select! {
            _ = frame_interval.tick() => {
                if !privacy_mode {
                    if let Some((pkt, dirty)) = capturer.capture_frame(codec_mode, quality) {
                        bytes_sent_sec += pkt.len();
                        frames_sent_sec += 1;
                        last_dirty = dirty;
                        if ws::write_binary(&mut stream, &pkt).await.is_err() {
                            break;
                        }
                    }
                    // Tell the viewer once when the host desktop is locked or the
                    // display is off, so they know why the picture is not moving.
                    let blank = capturer.screen_is_blank();
                    if blank && !told_blank {
                        told_blank = true;
                        let n = ServerMsg::Notification {
                            level: "warn".to_string(),
                            message: "Host screen is locked or the display is off — the picture updates once it is unlocked.".to_string(),
                        };
                        let _ = txt_tx.try_send(serde_json::to_string(&n).unwrap());
                    } else if !blank && told_blank {
                        told_blank = false;
                    }
                }
            }
            _ = cursor_interval.tick() => {
                if let Some(cur) = capturer.capture_cursor() {
                    if ws::write_binary(&mut stream, &cur.data).await.is_err() {
                        break;
                    }
                }
            }
            _ = telemetry_interval.tick() => {
                let dt = last_stat_time.elapsed().as_secs_f32().max(0.1);
                let fps = frames_sent_sec as f32 / dt;
                let bw_kbps = (bytes_sent_sec as f32 / 1024.0) / dt;
                frames_sent_sec = 0;
                bytes_sent_sec = 0;
                last_stat_time = Instant::now();

                let snap = telemetry.sample(fps, bw_kbps, last_dirty);
                let msg = serde_json::to_string(&ServerMsg::Telemetry(snap)).unwrap();
                if ws::write_text(&mut stream, &msg).await.is_err() {
                    break;
                }
            }
            Some(bin) = bin_rx.recv() => {
                if ws::write_binary(&mut stream, &bin).await.is_err() {
                    break;
                }
            }
            Some(txt) = txt_rx.recv() => {
                if ws::write_text(&mut stream, &txt).await.is_err() {
                    break;
                }
            }
            frame = ws::read_frame(&mut stream) => {
                match frame {
                    Ok(Some(WsMessage::Text(txt))) => {
                        if let Ok(cmsg) = serde_json::from_str::<ClientMsg>(&txt) {
                            match cmsg {
                                ClientMsg::Ping { ts } => {
                                    let pong = serde_json::to_string(&ServerMsg::Pong { ts }).unwrap();
                                    let _ = txt_tx.try_send(pong);
                                }
                                ClientMsg::StreamConfig { fps, quality: q, codec, monitor_id, .. } => {
                                    let new_fps = fps.clamp(1, 60);
                                    if new_fps != target_fps {
                                        target_fps = new_fps;
                                        frame_interval = tokio::time::interval(Duration::from_millis((1000 / target_fps as u64).max(16)));
                                        frame_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                                    }
                                    quality = q.clamp(15, 98);
                                    codec_mode = CodecMode::from_str(&codec);
                                    if let Some(mid) = monitor_id {
                                        capturer.set_monitor(mid);
                                    }
                                }
                                ClientMsg::KeyFrame => {
                                    capturer.force_keyframe();
                                }
                                ClientMsg::MouseMove { x, y } if perms.allow_input => {
                                    let mon = capturer.active_monitor();
                                    injector.mouse_move(mon.x + x, mon.y + y);
                                }
                                ClientMsg::MouseButton { button, down, x, y } if perms.allow_input => {
                                    let mon = capturer.active_monitor();
                                    injector.mouse_button(button, down, mon.x + x, mon.y + y);
                                }
                                ClientMsg::MouseScroll { dx, dy } if perms.allow_input => {
                                    injector.mouse_scroll(dx, dy);
                                }
                                ClientMsg::KeyEvent { key, code, down } if perms.allow_input => {
                                    injector.key_event(&key, &code, down);
                                }
                                ClientMsg::TypeText { text } if perms.allow_input => {
                                    injector.type_text(&text);
                                }
                                ClientMsg::SpecialCombo { combo } if perms.allow_input => {
                                    injector.special_combo(&combo);
                                }
                                ClientMsg::ClipboardSet { text } if perms.allow_clipboard => {
                                    clipboard.set_text(&text);
                                }
                                ClientMsg::ClipboardGet if perms.allow_clipboard => {
                                    let text = clipboard.get_text();
                                    let resp = serde_json::to_string(&ServerMsg::ClipboardData { text }).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::PtyOpen { cols, rows } if perms.allow_terminal => {
                                    if let Some(sid) = pty_mgr.open(cols, rows, bin_tx.clone()) {
                                        let resp = serde_json::to_string(&ServerMsg::PtyOpened { session_id: sid }).unwrap();
                                        let _ = txt_tx.try_send(resp);
                                    }
                                }
                                ClientMsg::PtyInput { session_id, data } if perms.allow_terminal => {
                                    pty_mgr.write(session_id, data.as_bytes());
                                }
                                ClientMsg::PtyResize { session_id, cols, rows } if perms.allow_terminal => {
                                    pty_mgr.resize(session_id, cols, rows);
                                }
                                ClientMsg::PtyClose { session_id } if perms.allow_terminal => {
                                    pty_mgr.close(session_id);
                                    let resp = serde_json::to_string(&ServerMsg::PtyClosed { session_id }).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::FileList { path } if perms.allow_files => {
                                    let resp = serde_json::to_string(&file_mgr.list_dir(&path)).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::FileDownload { transfer_id, path } if perms.allow_files => {
                                    file_mgr.start_download(transfer_id, path, bin_tx.clone());
                                }
                                ClientMsg::FileUploadStart { transfer_id, path, .. } if perms.allow_files => {
                                    let resp = serde_json::to_string(&file_mgr.upload_start(transfer_id, &path)).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::FileUploadChunk { transfer_id, data_b64, is_last } if perms.allow_files => {
                                    if let Some(res) = file_mgr.upload_chunk(transfer_id, &data_b64, is_last) {
                                        let _ = txt_tx.try_send(serde_json::to_string(&res).unwrap());
                                    }
                                }
                                ClientMsg::FileMkdir { path } if perms.allow_files => {
                                    let resp = serde_json::to_string(&file_mgr.mkdir(&path)).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::FileDelete { path } if perms.allow_files => {
                                    let resp = serde_json::to_string(&file_mgr.delete(&path)).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::FileRename { from, to } if perms.allow_files => {
                                    let resp = serde_json::to_string(&file_mgr.rename(&from, &to)).unwrap();
                                    let _ = txt_tx.try_send(resp);
                                }
                                ClientMsg::AudioToggle { enabled } if perms.allow_audio => {
                                    if enabled {
                                        let ok = audio.start(bin_tx.clone());
                                        let msg = if ok { "Audio stream started" } else { "parec/PulseAudio not available" };
                                        let notif = ServerMsg::Notification {
                                            level: if ok { "info" } else { "warn" }.to_string(),
                                            message: msg.to_string(),
                                        };
                                        let _ = txt_tx.try_send(serde_json::to_string(&notif).unwrap());
                                    } else {
                                        audio.stop();
                                    }
                                }
                                ClientMsg::PrivacyMode { enabled } => {
                                    privacy_mode = enabled;
                                    if !enabled {
                                        capturer.force_keyframe();
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(Some(WsMessage::Ping(p))) => {
                        let _ = ws::write_frame(&mut stream, 0xA, &p, false).await;
                    }
                    Ok(Some(WsMessage::Close)) | Ok(None) | Err(_) => break,
                    _ => {}
                }
            }
        }
    }

    audio.stop();
    println!("[HyperDesk] Session ended: {}", peer_ip);
}
