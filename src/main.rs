//! HyperDesk: High-Performance Remote Desktop, PTY Terminal, File Manager & Relay Suite.

mod access;
mod audio;
mod auth;
mod capture;
mod clipboard;
mod devices;
mod files;
mod input;
mod protocol;
mod pty;
mod rdp;
mod relay;
mod server;
mod sha1;
mod telemetry;
mod ws;
mod x11_ffi;

use crate::auth::{generate_device_id, generate_pin, RateLimiter};
use crate::protocol::Permissions;
use crate::server::HostConfig;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "hyperdesk", version, about = "High-performance AnyDesk/VNC alternative with built-in PTY, File Manager, Telemetry & Relay")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start HyperDesk Host & Web Viewer Control Center (default)
    Host {
        /// Address to bind HTTP/WebSocket server
        #[arg(short, long, default_value = "0.0.0.0:7900")]
        bind: String,

        /// Unattended access password (or set HYPERDESK_PASSWORD; if omitted, generates a 6-digit PIN)
        #[arg(short, long)]
        password: Option<String>,

        /// X11 DISPLAY to capture (defaults to $DISPLAY)
        #[arg(short, long)]
        display: Option<String>,

        /// Optional Relay/Hub URL (e.g. https://hub.example.com) for NAT traversal and multi-device registration
        #[arg(short, long)]
        relay: Option<String>,

        /// Hub registration key (or set HYPERDESK_HUB_KEY) required when connecting to a hub
        #[arg(long)]
        hub_key: Option<String>,

        /// Override the generated Device ID (persisted to ~/.config/hyperdesk/device_id)
        #[arg(long)]
        device_id: Option<String>,

        /// Display name shown in the hub device directory (or set HYPERDESK_ALIAS)
        #[arg(long)]
        alias: Option<String>,

        /// View-only mode (disable mouse/keyboard injection)
        #[arg(long, default_value_t = false)]
        view_only: bool,

        /// Disable remote PTY terminal
        #[arg(long, default_value_t = false)]
        no_terminal: bool,

        /// Disable remote file manager
        #[arg(long, default_value_t = false)]
        no_files: bool,
    },
    /// Start standalone Rendezvous/Relay server for NAT traversal
    Relay {
        #[arg(short, long, default_value = "0.0.0.0:7901")]
        bind: String,
    },
}

fn config_dir() -> PathBuf {
    std::env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config/hyperdesk"))
        .unwrap_or_else(|_| PathBuf::from("/tmp/hyperdesk"))
}

fn load_or_create_device_id() -> String {
    let dir = config_dir();
    let file = dir.join("device_id");
    let fp_file = dir.join("device_fp");
    let fp = auth::machine_fingerprint();

    let existing = fs::read_to_string(&file)
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty());
    let stored_fp = fs::read_to_string(&fp_file)
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty());

    if let Some(id) = existing {
        match stored_fp {
            // Same machine: keep the persisted ID.
            Some(f) if f == fp => return id,
            // Legacy install (no fingerprint yet): adopt the ID and bind it to this machine.
            None => {
                let _ = fs::create_dir_all(&dir);
                let _ = fs::write(&fp_file, &fp);
                return id;
            }
            // Copied config from another machine: never share its ID.
            Some(_) => {
                eprintln!(
                    "[HyperDesk] Device ID file belongs to another machine (fingerprint mismatch) — generating a new ID."
                );
            }
        }
    }

    let id = generate_device_id();
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(&file, &id);
    let _ = fs::write(&fp_file, &fp);
    id
}

fn load_host_password() -> Option<String> {
    fs::read_to_string(config_dir().join("host_password"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn load_allow_anonymous() -> bool {
    fs::read_to_string(config_dir().join("allow_anonymous"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn load_alias() -> Option<String> {
    fs::read_to_string(config_dir().join("alias"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn load_or_create_hub_key() -> String {
    let dir = std::env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config/hyperdesk"))
        .unwrap_or_else(|_| PathBuf::from("/tmp/hyperdesk"));
    let file = dir.join("hub_key");
    if let Ok(existing) = fs::read_to_string(&file) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let key = auth::generate_nonce();
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(&file, &key);
    key
}

fn store_device_id(id: &str) {
    let dir = config_dir();
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(dir.join("device_id"), id.trim());
}

fn store_fingerprint() {
    let dir = config_dir();
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(dir.join("device_fp"), auth::machine_fingerprint());
}

fn get_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "hyperdesk-host".to_string())
}

fn get_lan_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(out) = std::process::Command::new("hostname").arg("-I").output() {
        if out.status.success() {
            for tok in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                if !tok.contains(':') && tok != "127.0.0.1" {
                    ips.push(tok.to_string());
                }
            }
        }
    }
    ips
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Host {
        bind: "0.0.0.0:7900".to_string(),
        password: None,
        display: None,
        relay: None,
        hub_key: None,
        device_id: None,
        alias: None,
        view_only: false,
        no_terminal: false,
        no_files: false,
    }) {
        Commands::Host {
            bind,
            password,
            display,
            relay: relay_url,
            hub_key,
            device_id: device_id_override,
            alias,
            view_only,
            no_terminal,
            no_files,
        } => {
            let device_id = match device_id_override {
                Some(id) if !id.trim().is_empty() => {
                    let id = id.trim().to_string();
                    store_device_id(&id);
                    id
                }
                _ => load_or_create_device_id(),
            };
            // Bind the persisted ID to this machine so a copied config file can never
            // make two different devices share the same ID.
            store_fingerprint();
            let hostname = get_hostname();
            let env_pw = std::env::var("HYPERDESK_PASSWORD").ok().filter(|s| !s.is_empty());
            let stored_pw = load_host_password();
            // Priority: --password > stored (changed in the UI) > env > generated PIN.
            let (secret, is_pin) = match password.or(stored_pw).or(env_pw) {
                Some(p) => (p, false),
                None => (generate_pin(), true),
            };
            let port = bind.rsplit(':').next().unwrap_or("7900");
            let lan_ips = get_lan_ips();

            println!("====================================================");
            println!("  HyperDesk v{} — Remote Desktop & Control Suite", env!("CARGO_PKG_VERSION"));
            println!("  Hostname  : {}", hostname);
            println!("  Device ID : {}", device_id);
            if is_pin {
                println!("  Session PIN: {} (auto-generated)", secret);
            } else {
                println!("  Auth Mode : Custom Password");
            }
            println!("  Local UI  : http://127.0.0.1:{}", port);
            for ip in &lan_ips {
                println!("  LAN UI    : http://{}:{}", ip, port);
            }
            if let Some(ref r) = relay_url {
                println!("  Relay     : {}", r);
            }
            if let Some(ref k) = hub_key {
                println!("  Hub Key   : {} (device registration key)", k);
            }
            println!("====================================================");

            let rdp_mgr = rdp::RdpManager::new(display.clone());
            if let Some(xf) = rdp::find_freerdp() {
                println!("  RDP Client: {} (RDP Manager enabled)", xf);
            } else {
                println!("  RDP Client: not installed (RDP Manager will report missing xfreerdp)");
            }
            let hub_key = hub_key
                .or_else(|| std::env::var("HYPERDESK_HUB_KEY").ok())
                .filter(|s| !s.is_empty())
                .or_else(|| Some(load_or_create_hub_key()));
            let cfg = HostConfig {
                device_id: Arc::new(std::sync::RwLock::new(device_id.clone())),
                hostname,
                secret: Arc::new(std::sync::RwLock::new(secret)),
                display,
                permissions: Permissions {
                    allow_input: !view_only,
                    allow_files: !no_files,
                    allow_terminal: !no_terminal,
                    allow_clipboard: true,
                    allow_audio: true,
                },
                relay_registry: relay::new_registry(),
                rate_limiter: Arc::new(RateLimiter::new()),
                rdp: rdp_mgr,
                api_tokens: Arc::new(rdp::ApiTokens::new()),
                devices: Arc::new(devices::DeviceDirectory::new()),
                hub_key: hub_key.clone(),
                alias: Arc::new(std::sync::RwLock::new(
                    alias
                        .or_else(load_alias)
                        .or_else(|| std::env::var("HYPERDESK_ALIAS").ok())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_default(),
                )),
                is_hub: relay_url.is_none(),
                allow_anonymous: Arc::new(std::sync::RwLock::new(load_allow_anonymous())),
                access: Arc::new(crate::access::AccessState::new()),
            };

            if let Some(r_url) = relay_url {
                let r_cfg = cfg.clone();
                tokio::spawn(async move {
                    relay::run_relay_client_loop(r_url, r_cfg).await;
                });
            }

            if let Err(e) = server::run_server(&bind, cfg).await {
                eprintln!("[HyperDesk] Fatal server error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Relay { bind } => {
            println!("====================================================");
            println!("  HyperDesk Relay / Rendezvous Server v{}", env!("CARGO_PKG_VERSION"));
            println!("  Listening on ws://{}", bind);
            println!("====================================================");
            let cfg = HostConfig {
                device_id: Arc::new(std::sync::RwLock::new("RELAY".to_string())),
                hostname: get_hostname(),
                secret: Arc::new(std::sync::RwLock::new(String::new())),
                display: None,
                permissions: Permissions::default(),
                relay_registry: relay::new_registry(),
                rate_limiter: Arc::new(RateLimiter::new()),
                rdp: rdp::RdpManager::new(None),
                api_tokens: Arc::new(rdp::ApiTokens::new()),
                devices: Arc::new(devices::DeviceDirectory::new()),
                hub_key: None,
                alias: Arc::new(std::sync::RwLock::new(String::new())),
                is_hub: true,
                allow_anonymous: Arc::new(std::sync::RwLock::new(false)),
                access: Arc::new(crate::access::AccessState::new()),
            };
            if let Err(e) = server::run_server(&bind, cfg).await {
                eprintln!("[HyperDesk Relay] Fatal error: {}", e);
                std::process::exit(1);
            }
        }
    }
}
