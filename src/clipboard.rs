//! Bidirectional clipboard helper using xclip/xsel with in-memory fallback.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

pub struct ClipboardManager {
    fallback: Mutex<String>,
}

impl ClipboardManager {
    pub fn new() -> Self {
        Self {
            fallback: Mutex::new(String::new()),
        }
    }

    pub fn set_text(&self, text: &str) {
        if let Ok(mut guard) = self.fallback.lock() {
            *guard = text.to_string();
        }
        // Try xclip
        if let Ok(mut child) = Command::new("xclip")
            .args(["-selection", "clipboard", "-i"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
            return;
        }
        // Try xsel
        if let Ok(mut child) = Command::new("xsel")
            .args(["--clipboard", "--input"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }

    pub fn get_text(&self) -> String {
        if let Ok(out) = Command::new("xclip")
            .args(["-selection", "clipboard", "-o"])
            .output()
        {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout).into_owned();
            }
        }
        if let Ok(out) = Command::new("xsel")
            .args(["--clipboard", "--output"])
            .output()
        {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout).into_owned();
            }
        }
        self.fallback.lock().map(|g| g.clone()).unwrap_or_default()
    }
}
