//! Optional PulseAudio/PipeWire live audio streamer (s16le PCM over WebSocket).

use crate::protocol::bin_tag;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct AudioStreamer {
    running: Arc<AtomicBool>,
    child: Option<Child>,
}

impl AudioStreamer {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            child: None,
        }
    }

    pub fn start(&mut self, out_tx: mpsc::Sender<Vec<u8>>) -> bool {
        if self.running.load(Ordering::Relaxed) {
            return true;
        }

        // Try parec (PulseAudio/PipeWire) first
        let spawn = Command::new("parec")
            .args([
                "--format=s16le",
                "--rate=44100",
                "--channels=2",
                "--latency-msec=20",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();

        let Ok(mut child) = spawn else {
            return false;
        };

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            return false;
        };

        self.running.store(true, Ordering::Relaxed);
        let flag = self.running.clone();

        std::thread::spawn(move || {
            let mut buf = [0u8; 3528]; // ~20ms at 44.1kHz stereo s16le
            while flag.load(Ordering::Relaxed) {
                match stdout.read_exact(&mut buf) {
                    Ok(_) => {
                        let mut pkt = Vec::with_capacity(6 + buf.len());
                        pkt.push(bin_tag::AUDIO_PCM);
                        pkt.extend_from_slice(&44100u32.to_le_bytes());
                        pkt.push(2u8);
                        pkt.extend_from_slice(&buf);
                        if out_tx.blocking_send(pkt).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            flag.store(false, Ordering::Relaxed);
        });

        self.child = Some(child);
        true
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for AudioStreamer {
    fn drop(&mut self) {
        self.stop();
    }
}
