//! High-performance X11 screen capture with MIT-SHM zero-copy,
//! multi-monitor support, hardware cursor separation, tile-diffing,
//! and adaptive JPEG / Lossless Zlib-RGBA encoding.

use crate::protocol::{bin_tag, MonitorInfo};
use crate::x11_ffi::{self, Display, Window, X11Libs, XImage, XShmSegmentInfo, ALL_PLANES, ZPIXMAP};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::codecs::jpeg::JpegEncoder;
use image::ColorType;
use libc::c_void;
use std::ffi::CString;
use std::io::Write;
use std::time::Instant;

pub const TILE_SIZE: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecMode {
    Auto,
    Jpeg,
    Lossless,
}

impl CodecMode {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "jpeg" => Self::Jpeg,
            "lossless" => Self::Lossless,
            _ => Self::Auto,
        }
    }
}

pub struct CursorPacket {
    pub data: Vec<u8>,
}

pub struct ScreenCapturer {
    libs: Option<&'static X11Libs>,
    dpy: *mut Display,
    root: Window,
    monitors: Vec<MonitorInfo>,
    active_monitor: usize,
    shm: Option<(*mut XImage, XShmSegmentInfo)>,
    use_shm: bool,
    shm_w: u32,
    shm_h: u32,
    rgba_buf: Vec<u8>,
    prev_hashes: Vec<u64>,
    last_cursor_serial: u64,
    last_cursor_pos: (i32, i32),
    synthetic_mode: bool,
    synthetic_tick: u64,
    start_time: Instant,
}

unsafe impl Send for ScreenCapturer {}

impl ScreenCapturer {
    pub fn new(display_name: Option<&str>) -> Self {
        let libs = x11_ffi::get_x11();
        let mut dpy: *mut Display = std::ptr::null_mut();

        if let Some(l) = libs {
            let disp_cstr = display_name
                .and_then(|s| CString::new(s).ok())
                .or_else(|| std::env::var("DISPLAY").ok().and_then(|s| CString::new(s).ok()));
            unsafe {
                dpy = match disp_cstr {
                    Some(ref c) => (l.XOpenDisplay)(c.as_ptr()),
                    None => (l.XOpenDisplay)(std::ptr::null()),
                };
            }
        }

        if dpy.is_null() || libs.is_none() {
            // Fallback: Headless / Virtual framebuffer mode so HyperDesk remains usable/testable anywhere
            let disp = std::env::var("DISPLAY").unwrap_or_else(|_| "<unset>".to_string());
            eprintln!(
                "[HyperDesk] WARNING: cannot open X11 display {} (x11 libs loaded: {}). Using static virtual framebuffer.",
                disp,
                libs.is_some()
            );
            let mon = MonitorInfo {
                id: 0,
                name: "Virtual-Display-1".to_string(),
                x: 0,
                y: 0,
                width: 1280,
                height: 720,
                primary: true,
            };
            return Self {
                libs: None,
                dpy: std::ptr::null_mut(),
                root: 0,
                monitors: vec![mon],
                active_monitor: 0,
                shm: None,
                use_shm: false,
                shm_w: 0,
                shm_h: 0,
                rgba_buf: vec![0; 1280 * 720 * 4],
                prev_hashes: Vec::new(),
                last_cursor_serial: 0,
                last_cursor_pos: (-1, -1),
                synthetic_mode: true,
                synthetic_tick: 0,
                start_time: Instant::now(),
            };
        }

        let l = libs.unwrap();
        let root = unsafe {
            let screen = (l.XDefaultScreen)(dpy);
            (l.XRootWindow)(dpy, screen)
        };

        let monitors = Self::query_monitors(l, dpy, root);
        let active_monitor = monitors.iter().position(|m| m.primary).unwrap_or(0);
        let (w, h) = (monitors[active_monitor].width, monitors[active_monitor].height);
        // XGetImage is the default transport: MIT-SHM can raise a fatal BadShmSeg X error
        // on some Xvfb builds. Set HYPERDESK_SHM=1 to opt in to shared-memory capture.
        let use_shm = std::env::var("HYPERDESK_SHM").map(|v| v == "1").unwrap_or(false);
        let shm = if use_shm {
            x11_ffi::shm_create_attach(l, dpy, w, h)
        } else {
            None
        };
        let has_shm = shm.is_some();

        Self {
            libs: Some(l),
            dpy,
            root,
            monitors,
            active_monitor,
            shm,
            use_shm,
            shm_w: if has_shm { w } else { 0 },
            shm_h: if has_shm { h } else { 0 },
            rgba_buf: vec![0; (w * h * 4) as usize],
            prev_hashes: Vec::new(),
            last_cursor_serial: 0,
            last_cursor_pos: (-1, -1),
            synthetic_mode: false,
            synthetic_tick: 0,
            start_time: Instant::now(),
        }
    }

    fn query_monitors(l: &X11Libs, dpy: *mut Display, root: Window) -> Vec<MonitorInfo> {
        let mut out = Vec::new();
        unsafe {
            if let (Some(get_mon), Some(free_mon)) = (l.XRRGetMonitors, l.XRRFreeMonitors) {
                let mut count: libc::c_int = 0;
                let ptr = (get_mon)(dpy, root, 1, &mut count);
                if !ptr.is_null() && count > 0 {
                    let slice = std::slice::from_raw_parts(ptr, count as usize);
                    for (idx, m) in slice.iter().enumerate() {
                        out.push(MonitorInfo {
                            id: idx,
                            name: x11_ffi::atom_to_string(l, dpy, m.name),
                            x: m.x,
                            y: m.y,
                            width: m.width.max(1) as u32,
                            height: m.height.max(1) as u32,
                            primary: m.primary != 0,
                        });
                    }
                    (free_mon)(ptr);
                }
            }
            if out.is_empty() {
                let screen = (l.XDefaultScreen)(dpy);
                let w = (l.XDisplayWidth)(dpy, screen).max(1) as u32;
                let h = (l.XDisplayHeight)(dpy, screen).max(1) as u32;
                out.push(MonitorInfo {
                    id: 0,
                    name: "Default-0".to_string(),
                    x: 0,
                    y: 0,
                    width: w,
                    height: h,
                    primary: true,
                });
            }
        }
        out
    }

    pub fn monitors(&self) -> &[MonitorInfo] {
        &self.monitors
    }

    pub fn active_monitor(&self) -> &MonitorInfo {
        &self.monitors[self.active_monitor]
    }

    pub fn is_synthetic(&self) -> bool {
        self.synthetic_mode
    }

    pub fn set_monitor(&mut self, id: usize) {
        if id < self.monitors.len() && id != self.active_monitor {
            self.active_monitor = id;
            self.prev_hashes.clear();
            self.ensure_shm();
        }
    }

    pub fn force_keyframe(&mut self) {
        self.prev_hashes.clear();
    }

    fn ensure_shm(&mut self) {
        if !self.use_shm {
            return;
        }
        let Some(l) = self.libs else { return };
        let mon = &self.monitors[self.active_monitor];
        if self.shm_w == mon.width && self.shm_h == mon.height && self.shm.is_some() {
            return;
        }
        if let Some((img, mut info)) = self.shm.take() {
            x11_ffi::shm_detach_destroy(l, self.dpy, img, &mut info);
        }
        self.shm = x11_ffi::shm_create_attach(l, self.dpy, mon.width, mon.height);
        if self.shm.is_some() {
            self.shm_w = mon.width;
            self.shm_h = mon.height;
        } else {
            self.shm_w = 0;
            self.shm_h = 0;
        }
        self.rgba_buf.resize((mon.width * mon.height * 4) as usize, 0);
    }

    /// Capture current screen and return encoded VIDEO_TILES binary packet (None if 0 dirty tiles).
    pub fn capture_frame(
        &mut self,
        codec_mode: CodecMode,
        quality: u8,
    ) -> Option<(Vec<u8>, usize)> {
        let mon = self.monitors[self.active_monitor].clone();
        let w = mon.width;
        let h = mon.height;

        if self.synthetic_mode {
            self.render_synthetic_frame(w, h);
        } else if self.capture_x11_rgba(&mon).is_none() {
            // X11 capture failed mid-session (SHM/XGetImage error). Never leave the
            // viewer with a permanently black canvas: paint a status frame instead.
            self.synthetic_mode = true;
            self.render_synthetic_frame(w, h);
        }

        let cols = w.div_ceil(TILE_SIZE);
        let rows = h.div_ceil(TILE_SIZE);
        let total_tiles = (cols * rows) as usize;
        let force_all = self.prev_hashes.len() != total_tiles;
        if force_all {
            self.prev_hashes = vec![0; total_tiles];
        }

        let mut dirty_coords: Vec<(u32, u32, u32, u32, usize)> = Vec::new();
        for ty in 0..rows {
            for tx in 0..cols {
                let x = tx * TILE_SIZE;
                let y = ty * TILE_SIZE;
                let tw = (w - x).min(TILE_SIZE);
                let th = (h - y).min(TILE_SIZE);
                let hash = hash_tile_rgba(&self.rgba_buf, w, x, y, tw, th);
                let idx = (ty * cols + tx) as usize;
                if force_all || self.prev_hashes[idx] != hash {
                    self.prev_hashes[idx] = hash;
                    dirty_coords.push((x, y, tw, th, idx));
                }
            }
        }

        if dirty_coords.is_empty() {
            return None;
        }

        let use_lossless = match codec_mode {
            CodecMode::Lossless => true,
            CodecMode::Jpeg => false,
            CodecMode::Auto => !force_all && dirty_coords.len() <= 24,
        };

        let codec_byte: u8 = if use_lossless { 1 } else { 0 };
        let dirty_count = dirty_coords.len();

        let mut pkt = Vec::with_capacity(8 + dirty_count * 1024);
        pkt.push(bin_tag::VIDEO_TILES);
        pkt.extend_from_slice(&(w as u16).to_le_bytes());
        pkt.extend_from_slice(&(h as u16).to_le_bytes());
        pkt.push(codec_byte);
        pkt.extend_from_slice(&(dirty_count as u16).to_le_bytes());

        let mut tile_rgba = Vec::with_capacity((TILE_SIZE * TILE_SIZE * 4) as usize);
        let mut tile_rgb = Vec::with_capacity((TILE_SIZE * TILE_SIZE * 3) as usize);
        let mut encoded = Vec::with_capacity(8192);

        for (x, y, tw, th, _) in dirty_coords {
            encoded.clear();
            if use_lossless {
                tile_rgba.clear();
                for row in 0..th {
                    let start = (((y + row) * w + x) * 4) as usize;
                    let end = start + (tw * 4) as usize;
                    tile_rgba.extend_from_slice(&self.rgba_buf[start..end]);
                }
                let mut enc = ZlibEncoder::new(&mut encoded, Compression::fast());
                let _ = enc.write_all(&tile_rgba);
                let _ = enc.finish();
            } else {
                tile_rgb.clear();
                for row in 0..th {
                    let start = (((y + row) * w + x) * 4) as usize;
                    let end = start + (tw * 4) as usize;
                    for px in self.rgba_buf[start..end].chunks_exact(4) {
                        tile_rgb.push(px[0]);
                        tile_rgb.push(px[1]);
                        tile_rgb.push(px[2]);
                    }
                }
                let mut enc = JpegEncoder::new_with_quality(&mut encoded, quality.clamp(15, 98));
                let _ = enc.encode(&tile_rgb, tw, th, ColorType::Rgb8.into());
            }

            pkt.extend_from_slice(&(x as u16).to_le_bytes());
            pkt.extend_from_slice(&(y as u16).to_le_bytes());
            pkt.extend_from_slice(&(tw as u16).to_le_bytes());
            pkt.extend_from_slice(&(th as u16).to_le_bytes());
            pkt.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            pkt.extend_from_slice(&encoded);
        }

        Some((pkt, dirty_count))
    }

    fn capture_x11_rgba(&mut self, mon: &MonitorInfo) -> Option<()> {
        let l = self.libs?;
        self.ensure_shm();

        let w = mon.width;
        let h = mon.height;
        self.rgba_buf.resize((w * h * 4) as usize, 255);

        unsafe {
            if let (Some((img, _)), Some(shm_get)) = (self.shm.as_ref(), l.XShmGetImage) {
                if (shm_get)(self.dpy, self.root, *img, mon.x, mon.y, ALL_PLANES) != 0 {
                    let stride = (**img).bytes_per_line as usize;
                    let bpp = (**img).bits_per_pixel;
                    let data = std::slice::from_raw_parts((**img).data as *const u8, stride * h as usize);
                    bgra_to_rgba(data, stride, bpp, w as usize, h as usize, &mut self.rgba_buf);
                    return Some(());
                }
            }

            // Fallback to XGetImage
            let img = (l.XGetImage)(self.dpy, self.root, mon.x, mon.y, w, h, ALL_PLANES, ZPIXMAP);
            if img.is_null() {
                return None;
            }
            let stride = (*img).bytes_per_line as usize;
            let bpp = (*img).bits_per_pixel;
            let data = std::slice::from_raw_parts((*img).data as *const u8, stride * h as usize);
            bgra_to_rgba(data, stride, bpp, w as usize, h as usize, &mut self.rgba_buf);
            if let Some(destroy) = l.XDestroyImage {
                (destroy)(img);
            }
        }
        Some(())
    }

    /// Capture hardware cursor position and sprite (if changed).
    pub fn capture_cursor(&mut self) -> Option<CursorPacket> {
        if self.synthetic_mode {
            return None;
        }
        let l = self.libs?;
        let get_cursor = l.XFixesGetCursorImage?;
        let mon = &self.monitors[self.active_monitor];

        unsafe {
            let cur = (get_cursor)(self.dpy);
            if cur.is_null() {
                return None;
            }
            let cx = (*cur).x as i32 - mon.x;
            let cy = (*cur).y as i32 - mon.y;
            let serial = (*cur).cursor_serial as u64;
            let cw = (*cur).width as u16;
            let ch = (*cur).height as u16;
            let hot_x = (*cur).xhot as u16;
            let hot_y = (*cur).yhot as u16;

            let sprite_changed = serial != self.last_cursor_serial;
            let pos_changed = (cx, cy) != self.last_cursor_pos;

            if !sprite_changed && !pos_changed {
                (l.XFree)(cur as *mut c_void);
                return None;
            }

            self.last_cursor_pos = (cx, cy);
            let mut pkt = Vec::with_capacity(14 + if sprite_changed { (cw as usize) * (ch as usize) * 4 } else { 0 });
            pkt.push(bin_tag::CURSOR);
            pkt.extend_from_slice(&(cx.clamp(0, u16::MAX as i32) as u16).to_le_bytes());
            pkt.extend_from_slice(&(cy.clamp(0, u16::MAX as i32) as u16).to_le_bytes());
            pkt.extend_from_slice(&hot_x.to_le_bytes());
            pkt.extend_from_slice(&hot_y.to_le_bytes());
            pkt.extend_from_slice(&cw.to_le_bytes());
            pkt.extend_from_slice(&ch.to_le_bytes());

            if sprite_changed && !(*cur).pixels.is_null() && cw > 0 && ch > 0 && cw <= 128 && ch <= 128 {
                self.last_cursor_serial = serial;
                pkt.push(1);
                let count = (cw as usize) * (ch as usize);
                let pixels = std::slice::from_raw_parts((*cur).pixels, count);
                for &p in pixels {
                    let a = ((p >> 24) & 0xFF) as u8;
                    let r = ((p >> 16) & 0xFF) as u8;
                    let g = ((p >> 8) & 0xFF) as u8;
                    let b = (p & 0xFF) as u8;
                    pkt.push(r);
                    pkt.push(g);
                    pkt.push(b);
                    pkt.push(a);
                }
            } else {
                pkt.push(0);
            }

            (l.XFree)(cur as *mut c_void);
            Some(CursorPacket { data: pkt })
        }
    }

    fn render_synthetic_frame(&mut self, w: u32, h: u32) {
        self.synthetic_tick = self.synthetic_tick.wrapping_add(1);
        // Static placeholder only (no animated overlay) so a headless host does not flicker.
        if self.synthetic_tick > 1 {
            return;
        }
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                let grid = (x % 64 == 0) || (y % 64 == 0);
                let border = x < 4 || y < 4 || x + 4 >= w || y + 4 >= h;
                let (r, g, b) = if border {
                    (56, 189, 248)
                } else if grid {
                    (32, 42, 62)
                } else {
                    (15, 23, 42)
                };
                self.rgba_buf[idx] = r;
                self.rgba_buf[idx + 1] = g;
                self.rgba_buf[idx + 2] = b;
                self.rgba_buf[idx + 3] = 255;
            }
        }
    }
}

impl Drop for ScreenCapturer {
    fn drop(&mut self) {
        if let Some(l) = self.libs {
            if let Some((img, mut info)) = self.shm.take() {
                x11_ffi::shm_detach_destroy(l, self.dpy, img, &mut info);
            }
            if !self.dpy.is_null() {
                unsafe {
                    (l.XCloseDisplay)(self.dpy);
                }
            }
        }
    }
}

#[inline]
fn bgra_to_rgba(src: &[u8], stride: usize, bpp: i32, w: usize, h: usize, dst: &mut [u8]) {
    if bpp == 32 {
        for y in 0..h {
            let srow = &src[y * stride..y * stride + w * 4];
            let drow = &mut dst[y * w * 4..(y + 1) * w * 4];
            for (sp, dp) in srow.chunks_exact(4).zip(drow.chunks_exact_mut(4)) {
                dp[0] = sp[2]; // R
                dp[1] = sp[1]; // G
                dp[2] = sp[0]; // B
                dp[3] = 255;   // A
            }
        }
    } else if bpp == 24 {
        for y in 0..h {
            let srow = &src[y * stride..y * stride + w * 3];
            let drow = &mut dst[y * w * 4..(y + 1) * w * 4];
            for (sp, dp) in srow.chunks_exact(3).zip(drow.chunks_exact_mut(4)) {
                dp[0] = sp[2];
                dp[1] = sp[1];
                dp[2] = sp[0];
                dp[3] = 255;
            }
        }
    }
}

#[inline]
fn hash_tile_rgba(buf: &[u8], screen_w: u32, x: u32, y: u32, tw: u32, th: u32) -> u64 {
    // Fast FNV-1a over 64-bit chunks
    let mut h: u64 = 0xcbf29ce484222325;
    for row in 0..th {
        let start = (((y + row) * screen_w + x) * 4) as usize;
        let len = (tw * 4) as usize;
        let slice = &buf[start..start + len];
        for chunk in slice.chunks_exact(8) {
            let v = u64::from_ne_bytes(chunk.try_into().unwrap());
            h ^= v;
            h = h.wrapping_mul(0x100000001b3);
        }
        let rem = slice.len() & 7;
        if rem > 0 {
            for &b in &slice[slice.len() - rem..] {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
    }
    h
}
