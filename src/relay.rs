//! Built-in Rendezvous / Relay Server for NAT traversal by Device ID.
//! Hosts register under `/relay/host/<device_id>`, Viewers connect to `/relay/view/<device_id>`.

use crate::devices::percent_encode;
use crate::server::{handle_ws_session, HostConfig};
use crate::ws::{self, WsMessage};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio_rustls::TlsConnector;

pub type RelayRegistry = Arc<Mutex<HashMap<String, mpsc::Sender<RelayPacket>>>>;

#[derive(Debug, Clone)]
pub enum RelayPacket {
    Msg(WsMessage),
    ViewerConnected(mpsc::Sender<WsMessage>),
}

pub fn new_registry() -> RelayRegistry {
    Arc::new(Mutex::new(HashMap::new()))
}

pub async fn handle_relay_host<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    device_id: String,
    registry: RelayRegistry,
) {
    let (tx, mut rx) = mpsc::channel::<RelayPacket>(256);
    {
        let mut reg = registry.lock().await;
        reg.insert(device_id.clone(), tx);
    }
    println!("[Relay] Host registered: {}", device_id);

    let mut viewer_tx: Option<mpsc::Sender<WsMessage>> = None;
    // Buffer host->viewer messages that arrive before a viewer is paired
    // (e.g. the auth_challenge sent immediately by the host on connect).
    let mut pending: Vec<WsMessage> = Vec::new();

    loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some(RelayPacket::ViewerConnected(vtx)) => {
                        viewer_tx = Some(vtx);
                        let v = viewer_tx.as_ref().unwrap();
                        let to_flush = std::mem::take(&mut pending);
                        let mut failed = false;
                        for m in to_flush {
                            let ok = match m {
                                WsMessage::Text(t) => v.send(WsMessage::Text(t)).await.is_ok(),
                                WsMessage::Binary(b) => v.send(WsMessage::Binary(b)).await.is_ok(),
                                WsMessage::Ping(p) => v.send(WsMessage::Ping(p)).await.is_ok(),
                                WsMessage::Pong(p) => v.send(WsMessage::Pong(p)).await.is_ok(),
                                WsMessage::Close => false,
                            };
                            if !ok { failed = true; break; }
                        }
                        if failed { break; }
                    }
                    Some(RelayPacket::Msg(msg)) => {
                        // Viewer -> host direction: forward the frame onto the agent's
                        // WebSocket stream (the host session reads it there).
                        let ok = match &msg {
                            WsMessage::Text(t) => ws::write_text(&mut stream, t).await.is_ok(),
                            WsMessage::Binary(b) => ws::write_binary(&mut stream, b).await.is_ok(),
                            WsMessage::Ping(p) => ws::write_frame(&mut stream, 0x9, p, false).await.is_ok(),
                            WsMessage::Pong(p) => ws::write_frame(&mut stream, 0xA, p, false).await.is_ok(),
                            WsMessage::Close => ws::write_frame(&mut stream, 0x8, &[], false).await.is_ok(),
                        };
                        if !ok { break; }
                    }
                    None => break,
                }
            }
            frame = ws::read_frame(&mut stream) => {
                match frame {
                    Ok(Some(WsMessage::Close)) | Ok(None) | Err(_) => break,
                    Ok(Some(msg)) => {
                        if let Some(ref vtx) = viewer_tx {
                            if vtx.send(msg).await.is_err() {
                                break;
                            }
                        } else if pending.len() < 64 {
                            // No viewer paired yet (e.g. the auth_challenge the host
                            // sends right after connecting): replay it on pairing.
                            pending.push(msg);
                        }
                    }
                }
            }
        }
    }

    let mut reg = registry.lock().await;
    reg.remove(&device_id);
    println!("[Relay] Host disconnected: {}", device_id);
}

/// Outbound host connection to a HyperDesk Relay server for NAT traversal across different networks.
/// Supports both `ws://host:port` and `wss://host` (TLS) via `--relay https://hub`.
pub async fn run_relay_client_loop(relay_addr: String, cfg: HostConfig) {
    let target = match parse_relay_addr(&relay_addr) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[HyperDesk] Invalid relay address '{}': {}", relay_addr, e);
            return;
        }
    };

    loop {
        match connect_relay(&target, &cfg).await {
            Ok(RelayConnect::Collision(reason)) => {
                let old = cfg.id();
                let fresh = crate::auth::generate_device_id();
                println!(
                    "[HyperDesk] Device ID {} rejected by hub ({}); switching to a new ID {}",
                    old, reason, fresh
                );
                cfg.set_id(&fresh);
                // Reconnect immediately with the new ID.
                continue;
            }
            Ok(RelayConnect::Connected(stream)) => {
                println!(
                    "[HyperDesk] Connected to Relay {}://{} as ID {}",
                    if target.tls { "wss" } else { "ws" },
                    target.host,
                    cfg.id()
                );
                let ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                handle_ws_session(stream, ip, cfg.clone()).await;
                println!("[HyperDesk] Relay session ended, reconnecting...");
            }
            Err(e) => {
                eprintln!("[HyperDesk] Relay connect ({}://{}) failed: {}", if target.tls { "wss" } else { "ws" }, target.host, e);
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

struct RelayTarget {
    tls: bool,
    host: String,
    port: u16,
}

enum RelayStream {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl AsyncRead for RelayStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            RelayStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            RelayStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            RelayStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            RelayStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            RelayStream::Plain(s) => Pin::new(s).poll_flush(cx),
            RelayStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            RelayStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            RelayStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn parse_relay_addr(addr: &str) -> Result<RelayTarget, String> {
    let s = addr.trim().trim_end_matches('/');
    if s.is_empty() {
        return Err("empty relay address".to_string());
    }
    let (tls, rest) = if let Some(r) = s.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else if s.ends_with(":443") {
        (true, s)
    } else {
        (false, s)
    };
    let hostport = rest.split('/').next().unwrap_or(rest);
    let (host, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("bad port in {}", hostport))?;
        (h.to_string(), port)
    } else {
        (hostport.to_string(), if tls { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err("missing host".to_string());
    }
    Ok(RelayTarget { tls, host, port })
}

enum RelayConnect {
    Connected(RelayStream),
    Collision(String),
}

async fn connect_relay(target: &RelayTarget, cfg: &HostConfig) -> Result<RelayConnect, String> {
    let tcp = TcpStream::connect(format!("{}:{}", target.host, target.port))
        .await
        .map_err(|e| e.to_string())?;
    let _ = tcp.set_nodelay(true);

    let mut stream = if target.tls {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("invalid server name: {}", e))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {}", e))?;
        RelayStream::Tls(tls)
    } else {
        RelayStream::Plain(tcp)
    };

    // Register host with metadata so the hub directory can list this device.
    let alias = cfg.alias.clone().unwrap_or_default();
    let os = format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH);
    let fp = crate::auth::machine_fingerprint();
    let path = format!(
        "/relay/host/{}?hostname={}&os={}&alias={}&fp={}",
        cfg.id(),
        percent_encode(&cfg.hostname),
        percent_encode(&os),
        percent_encode(&alias),
        percent_encode(&fp),
    );
    let rand_key: [u8; 16] = rand::random();
    let ws_key = B64.encode(rand_key);
    let host_header = if target.port == 443 || target.port == 80 {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let hub_key = cfg.hub_key.clone().unwrap_or_default();
    let mut req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        path, host_header, ws_key
    );
    if !hub_key.is_empty() {
        req.push_str(&format!("X-HyperDesk-Hub-Key: {}\r\n", hub_key));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).await.map_err(|e| e.to_string())?;
    if !status.contains("101") {
        let reason = status.trim().to_string();
        if reason.contains("409") || reason.to_lowercase().contains("conflict") {
            return Ok(RelayConnect::Collision(reason));
        }
        return Err(format!("relay rejected handshake: {}", reason));
    }
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).await.map_err(|e| e.to_string())?;
        if n == 0 || h == "\r\n" || h == "\n" {
            break;
        }
    }
    Ok(RelayConnect::Connected(reader.into_inner()))
}

pub async fn handle_relay_viewer<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    device_id: String,
    registry: RelayRegistry,
) {
    let host_tx = {
        let reg = registry.lock().await;
        reg.get(&device_id).cloned()
    };

    let Some(host_tx) = host_tx else {
        let _ = ws::write_text(
            &mut stream,
            r#"{"type":"auth_error","message":"Device ID is offline on the hub. Make sure the agent is running."}"#,
        )
        .await;
        let _ = ws::write_frame(&mut stream, 0x8, &[], false).await;
        return;
    };

    let (vtx, mut vrx) = mpsc::channel::<WsMessage>(512);
    if host_tx.send(RelayPacket::ViewerConnected(vtx)).await.is_err() {
        return;
    }
    println!("[Relay] Viewer paired with host: {}", device_id);

    loop {
        tokio::select! {
            msg = vrx.recv() => {
                match msg {
                    Some(WsMessage::Text(t)) => {
                        if ws::write_text(&mut stream, &t).await.is_err() { break; }
                    }
                    Some(WsMessage::Binary(b)) => {
                        if ws::write_binary(&mut stream, &b).await.is_err() { break; }
                    }
                    Some(WsMessage::Ping(p)) => {
                        if ws::write_frame(&mut stream, 0x9, &p, false).await.is_err() { break; }
                    }
                    Some(WsMessage::Pong(p)) => {
                        if ws::write_frame(&mut stream, 0xA, &p, false).await.is_err() { break; }
                    }
                    Some(WsMessage::Close) | None => break,
                    _ => {}
                }
            }
            frame = ws::read_frame(&mut stream) => {
                match frame {
                    Ok(Some(WsMessage::Close)) | Ok(None) | Err(_) => break,
                    Ok(Some(msg)) => {
                        if host_tx.send(RelayPacket::Msg(msg)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
}
