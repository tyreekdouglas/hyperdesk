//! Native Linux PTY (pseudo-terminal) manager using libc::openpty + fork.

use crate::protocol::bin_tag;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct PtySession {
    master_write: Arc<Mutex<File>>,
    master_fd: i32,
    child_pid: libc::pid_t,
}

impl PtySession {
    pub fn write_input(&self, data: &[u8]) {
        if let Ok(mut f) = self.master_write.lock() {
            let _ = f.write_all(data);
            let _ = f.flush();
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let ws = libc::winsize {
            ws_row: rows.max(4),
            ws_col: cols.max(10),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            libc::ioctl(self.master_fd, libc::TIOCSWINSZ, &ws);
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.child_pid, libc::SIGHUP);
            libc::kill(self.child_pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.child_pid, &mut status, libc::WNOHANG);
        }
    }
}

pub struct PtyManager {
    sessions: HashMap<u32, PtySession>,
    next_id: u32,
}

impl PtyManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            next_id: 1,
        }
    }

    pub fn open(&mut self, cols: u16, rows: u16, out_tx: mpsc::Sender<Vec<u8>>) -> Option<u32> {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let mut ws = libc::winsize {
            ws_row: rows.max(4),
            ws_col: cols.max(10),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };

        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        if rc != 0 || master < 0 || slave < 0 {
            return None;
        }

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(master);
                libc::close(slave);
            }
            return None;
        }

        if pid == 0 {
            // Child process
            unsafe {
                libc::close(master);
                libc::setsid();
                libc::ioctl(slave, libc::TIOCSCTTY, 0);
                libc::dup2(slave, 0);
                libc::dup2(slave, 1);
                libc::dup2(slave, 2);
                if slave > 2 {
                    libc::close(slave);
                }

                let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
                let c_shell = CString::new(shell.as_str()).unwrap_or_else(|_| CString::new("/bin/bash").unwrap());
                let c_arg0 = CString::new("-l").unwrap();
                let c_term = CString::new("TERM=xterm-256color").unwrap();
                libc::putenv(c_term.into_raw());

                let argv = [c_shell.as_ptr(), c_arg0.as_ptr(), std::ptr::null()];
                libc::execvp(c_shell.as_ptr(), argv.as_ptr());
                libc::_exit(127);
            }
        }

        // Parent process
        unsafe {
            libc::close(slave);
        }

        let id = self.next_id;
        self.next_id += 1;

        let read_fd = unsafe { libc::dup(master) };
        let mut reader = unsafe { File::from_raw_fd(read_fd) };
        let writer = unsafe { File::from_raw_fd(master) };

        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut pkt = Vec::with_capacity(5 + n);
                        pkt.push(bin_tag::PTY_OUT);
                        pkt.extend_from_slice(&id.to_le_bytes());
                        pkt.extend_from_slice(&buf[..n]);
                        if out_tx.blocking_send(pkt).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        self.sessions.insert(
            id,
            PtySession {
                master_write: Arc::new(Mutex::new(writer)),
                master_fd: master,
                child_pid: pid,
            },
        );
        Some(id)
    }

    pub fn write(&self, id: u32, data: &[u8]) {
        if let Some(s) = self.sessions.get(&id) {
            s.write_input(data);
        }
    }

    pub fn resize(&self, id: u32, cols: u16, rows: u16) {
        if let Some(s) = self.sessions.get(&id) {
            s.resize(cols, rows);
        }
    }

    pub fn close(&mut self, id: u32) {
        self.sessions.remove(&id);
    }
}
