//! Wire protocol definitions for HyperDesk.
//! Binary frame format for ultra-low-latency video/cursor/file/pty streaming,
//! plus JSON control messages.

use serde::{Deserialize, Serialize};

/// Binary message type tags (first byte of binary WebSocket frames)
pub mod bin_tag {
    /// Video frame:
    /// [1B tag=0x01][2B width u16 LE][2B height u16 LE][1B codec: 0=JPEG, 1=ZlibRGBA][2B tile_count u16 LE]
    /// Followed by `tile_count` tiles:
    ///   [2B x u16 LE][2B y u16 LE][2B w u16 LE][2B h u16 LE][4B data_len u32 LE][data_len bytes]
    pub const VIDEO_TILES: u8 = 0x01;

    /// Hardware cursor update:
    /// [1B tag=0x02][2B x u16 LE][2B y u16 LE][2B hot_x u16 LE][2B hot_y u16 LE][2B w u16 LE][2B h u16 LE][1B has_sprite][w*h*4 RGBA if has_sprite==1]
    pub const CURSOR: u8 = 0x02;

    /// PTY Terminal output bytes:
    /// [1B tag=0x03][4B session_id u32 LE][raw ANSI bytes]
    pub const PTY_OUT: u8 = 0x03;

    /// File download chunk:
    /// [1B tag=0x04][4B transfer_id u32 LE][8B offset u64 LE][8B total_size u64 LE][1B is_last][raw chunk bytes]
    pub const FILE_CHUNK: u8 = 0x04;

    /// Audio PCM/Opus chunk:
    /// [1B tag=0x05][4B sample_rate u32 LE][1B channels][raw s16le PCM bytes]
    pub const AUDIO_PCM: u8 = 0x05;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: usize,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permissions {
    pub allow_input: bool,
    pub allow_files: bool,
    pub allow_terminal: bool,
    pub allow_clipboard: bool,
    pub allow_audio: bool,
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            allow_input: true,
            allow_files: true,
            allow_terminal: true,
            allow_clipboard: true,
            allow_audio: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub cpu_percent: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub net_rx_kbps: f32,
    pub net_tx_kbps: f32,
    pub load_avg: [f32; 3],
    pub fps: f32,
    pub bandwidth_kbps: f32,
    pub dirty_tiles: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: u64,
    pub permissions: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Authenticate with HMAC-SHA256(nonce, token_or_password_hash)
    Auth {
        response: String,
        client_name: Option<String>,
        /// Requested access level: "full" (default), "view", "file", "terminal".
        /// The host intersects it with its own configured permissions.
        #[serde(default)]
        access: Option<String>,
    },
    /// Stream quality & codec settings
    StreamConfig {
        fps: u8,
        quality: u8,
        codec: String, // "auto" | "jpeg" | "lossless"
        monitor_id: Option<usize>,
        scale: Option<f32>,
    },
    /// Request full keyframe
    KeyFrame,
    /// Ping for RTT measurement
    Ping { ts: u64 },
    /// Mouse events
    MouseMove { x: i32, y: i32 },
    MouseButton { button: u8, down: bool, x: i32, y: i32 },
    MouseScroll { dx: i32, dy: i32 },
    /// Keyboard events
    KeyEvent { key: String, code: String, down: bool },
    /// Type Unicode string directly
    TypeText { text: String },
    /// Special key combo e.g. "ctrl_alt_del", "alt_tab", "super"
    SpecialCombo { combo: String },
    /// Clipboard sync from client to host
    ClipboardSet { text: String },
    /// Request host clipboard
    ClipboardGet,
    /// PTY terminal control
    PtyOpen { cols: u16, rows: u16 },
    PtyInput { session_id: u32, data: String },
    PtyResize { session_id: u32, cols: u16, rows: u16 },
    PtyClose { session_id: u32 },
    /// File manager operations
    FileList { path: String },
    FileDownload { transfer_id: u32, path: String },
    FileUploadStart { transfer_id: u32, path: String, size: u64 },
    FileUploadChunk { transfer_id: u32, data_b64: String, is_last: bool },
    FileMkdir { path: String },
    FileDelete { path: String },
    FileRename { from: String, to: String },
    /// Audio toggle
    AudioToggle { enabled: bool },
    /// Privacy curtain / blank remote screen toggle
    PrivacyMode { enabled: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    AuthChallenge {
        nonce: String,
        device_id: String,
        hostname: String,
        os: String,
    },
    AuthOk {
        device_id: String,
        hostname: String,
        monitors: Vec<MonitorInfo>,
        permissions: Permissions,
        /// Effective access mode granted for this session.
        #[serde(default)]
        access_mode: String,
        screen_w: u32,
        screen_h: u32,
    },
    AuthError {
        message: String,
    },
    /// The host is waiting for a human decision before letting this viewer in.
    AccessPending {
        id: String,
        viewer: String,
        access: String,
        hostname: String,
    },
    /// The decision was made (or the request expired).
    AccessResult {
        approved: bool,
        message: String,
    },
    Pong {
        ts: u64,
    },
    Monitors {
        monitors: Vec<MonitorInfo>,
    },
    Telemetry(TelemetrySnapshot),
    ClipboardData {
        text: String,
    },
    PtyOpened {
        session_id: u32,
    },
    PtyClosed {
        session_id: u32,
    },
    FileListResult {
        path: String,
        parent: Option<String>,
        entries: Vec<FileEntry>,
        error: Option<String>,
    },
    FileOpResult {
        op: String,
        ok: bool,
        message: String,
    },
    Notification {
        level: String,
        message: String,
    },
}
