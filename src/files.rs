//! High-speed remote file manager and chunked transfer engine.

use crate::protocol::{bin_tag, FileEntry, ServerMsg};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tokio::sync::mpsc;

pub struct FileManager {
    uploads: HashMap<u32, File>,
}

impl FileManager {
    pub fn new() -> Self {
        Self {
            uploads: HashMap::new(),
        }
    }

    pub fn list_dir(&self, raw_path: &str) -> ServerMsg {
        let target = if raw_path.trim().is_empty() {
            std::env::var("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/"))
        } else {
            PathBuf::from(raw_path)
        };

        let canonical = fs::canonicalize(&target).unwrap_or(target);
        let parent = canonical.parent().map(|p| p.to_string_lossy().into_owned());
        let path_str = canonical.to_string_lossy().into_owned();

        match fs::read_dir(&canonical) {
            Ok(rd) => {
                let mut entries = Vec::new();
                for entry in rd.flatten() {
                    let meta = match entry.metadata() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path().to_string_lossy().into_owned();
                    let modified = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let mode = meta.permissions().mode();
                    let perm = format_mode(mode, meta.is_dir());
                    entries.push(FileEntry {
                        name,
                        path: full,
                        is_dir: meta.is_dir(),
                        size: meta.len(),
                        modified,
                        permissions: perm,
                    });
                }
                entries.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });
                ServerMsg::FileListResult {
                    path: path_str,
                    parent,
                    entries,
                    error: None,
                }
            }
            Err(e) => ServerMsg::FileListResult {
                path: path_str,
                parent,
                entries: Vec::new(),
                error: Some(e.to_string()),
            },
        }
    }

    pub fn start_download(&self, transfer_id: u32, path: String, out_tx: mpsc::Sender<Vec<u8>>) {
        std::thread::spawn(move || {
            let Ok(mut f) = File::open(&path) else {
                return;
            };
            let total = f.metadata().map(|m| m.len()).unwrap_or(0);
            let mut offset: u64 = 0;
            let mut buf = vec![0u8; 64 * 1024];

            loop {
                match f.read(&mut buf) {
                    Ok(0) => {
                        if offset == 0 {
                            let mut pkt = Vec::with_capacity(22);
                            pkt.push(bin_tag::FILE_CHUNK);
                            pkt.extend_from_slice(&transfer_id.to_le_bytes());
                            pkt.extend_from_slice(&0u64.to_le_bytes());
                            pkt.extend_from_slice(&total.to_le_bytes());
                            pkt.push(1);
                            let _ = out_tx.blocking_send(pkt);
                        }
                        break;
                    }
                    Ok(n) => {
                        let next_offset = offset + n as u64;
                        let is_last = if total > 0 && next_offset >= total { 1 } else { 0 };
                        let mut pkt = Vec::with_capacity(22 + n);
                        pkt.push(bin_tag::FILE_CHUNK);
                        pkt.extend_from_slice(&transfer_id.to_le_bytes());
                        pkt.extend_from_slice(&offset.to_le_bytes());
                        pkt.extend_from_slice(&total.to_le_bytes());
                        pkt.push(is_last);
                        pkt.extend_from_slice(&buf[..n]);
                        if out_tx.blocking_send(pkt).is_err() {
                            break;
                        }
                        offset = next_offset;
                    }
                    Err(_) => break,
                }
            }
        });
    }

    pub fn upload_start(&mut self, transfer_id: u32, path: &str) -> ServerMsg {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        match OpenOptions::new().create(true).write(true).truncate(true).open(p) {
            Ok(f) => {
                self.uploads.insert(transfer_id, f);
                ServerMsg::FileOpResult {
                    op: "upload_start".to_string(),
                    ok: true,
                    message: format!("Uploading {}", path),
                }
            }
            Err(e) => ServerMsg::FileOpResult {
                op: "upload_start".to_string(),
                ok: false,
                message: e.to_string(),
            },
        }
    }

    pub fn upload_chunk(&mut self, transfer_id: u32, data_b64: &str, is_last: bool) -> Option<ServerMsg> {
        let data = match B64.decode(data_b64) {
            Ok(d) => d,
            Err(e) => {
                self.uploads.remove(&transfer_id);
                return Some(ServerMsg::FileOpResult {
                    op: "upload".to_string(),
                    ok: false,
                    message: e.to_string(),
                });
            }
        };

        if let Some(f) = self.uploads.get_mut(&transfer_id) {
            if let Err(e) = f.write_all(&data) {
                self.uploads.remove(&transfer_id);
                return Some(ServerMsg::FileOpResult {
                    op: "upload".to_string(),
                    ok: false,
                    message: e.to_string(),
                });
            }
        }

        if is_last {
            self.uploads.remove(&transfer_id);
            Some(ServerMsg::FileOpResult {
                op: "upload".to_string(),
                ok: true,
                message: "Upload complete".to_string(),
            })
        } else {
            None
        }
    }

    pub fn mkdir(&self, path: &str) -> ServerMsg {
        match fs::create_dir_all(path) {
            Ok(_) => ServerMsg::FileOpResult {
                op: "mkdir".to_string(),
                ok: true,
                message: format!("Created {}", path),
            },
            Err(e) => ServerMsg::FileOpResult {
                op: "mkdir".to_string(),
                ok: false,
                message: e.to_string(),
            },
        }
    }

    pub fn delete(&self, path: &str) -> ServerMsg {
        let p = Path::new(path);
        let res = if p.is_dir() {
            fs::remove_dir_all(p)
        } else {
            fs::remove_file(p)
        };
        match res {
            Ok(_) => ServerMsg::FileOpResult {
                op: "delete".to_string(),
                ok: true,
                message: format!("Deleted {}", path),
            },
            Err(e) => ServerMsg::FileOpResult {
                op: "delete".to_string(),
                ok: false,
                message: e.to_string(),
            },
        }
    }

    pub fn rename(&self, from: &str, to: &str) -> ServerMsg {
        match fs::rename(from, to) {
            Ok(_) => ServerMsg::FileOpResult {
                op: "rename".to_string(),
                ok: true,
                message: format!("Renamed to {}", to),
            },
            Err(e) => ServerMsg::FileOpResult {
                op: "rename".to_string(),
                ok: false,
                message: e.to_string(),
            },
        }
    }
}

fn format_mode(mode: u32, is_dir: bool) -> String {
    let mut s = String::with_capacity(10);
    s.push(if is_dir { 'd' } else { '-' });
    let flags = [
        (0o400, 'r'), (0o200, 'w'), (0o100, 'x'),
        (0o040, 'r'), (0o020, 'w'), (0o010, 'x'),
        (0o004, 'r'), (0o002, 'w'), (0o001, 'x'),
    ];
    for (bit, ch) in flags {
        s.push(if (mode & bit) != 0 { ch } else { '-' });
    }
    s
}
