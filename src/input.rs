//! Native XTest input injection (mouse, scroll, keyboard, special combos, Unicode typing).

use crate::x11_ffi::{self, Display, X11Libs, CURRENT_TIME};
use std::ffi::CString;

pub struct InputInjector {
    libs: Option<&'static X11Libs>,
    dpy: *mut Display,
}

unsafe impl Send for InputInjector {}

impl InputInjector {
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

        Self { libs, dpy }
    }

    pub fn mouse_move(&self, abs_x: i32, abs_y: i32) {
        let (Some(l), false) = (self.libs, self.dpy.is_null()) else { return };
        if let Some(f) = l.XTestFakeMotionEvent {
            unsafe {
                (f)(self.dpy, -1, abs_x, abs_y, CURRENT_TIME);
                (l.XFlush)(self.dpy);
            }
        }
    }

    pub fn mouse_button(&self, button: u8, down: bool, abs_x: i32, abs_y: i32) {
        let (Some(l), false) = (self.libs, self.dpy.is_null()) else { return };
        unsafe {
            if let Some(mv) = l.XTestFakeMotionEvent {
                (mv)(self.dpy, -1, abs_x, abs_y, CURRENT_TIME);
            }
            if let Some(btn) = l.XTestFakeButtonEvent {
                // Browser button: 0=left(1), 1=middle(2), 2=right(3), 3=back(8), 4=forward(9)
                let xbtn = match button {
                    0 => 1,
                    1 => 2,
                    2 => 3,
                    3 => 8,
                    4 => 9,
                    other => other as u32,
                };
                (btn)(self.dpy, xbtn, if down { 1 } else { 0 }, CURRENT_TIME);
            }
            (l.XFlush)(self.dpy);
        }
    }

    pub fn mouse_scroll(&self, dx: i32, dy: i32) {
        let (Some(l), false) = (self.libs, self.dpy.is_null()) else { return };
        let Some(btn) = l.XTestFakeButtonEvent else { return };
        unsafe {
            if dy < 0 {
                (btn)(self.dpy, 4, 1, CURRENT_TIME);
                (btn)(self.dpy, 4, 0, CURRENT_TIME);
            } else if dy > 0 {
                (btn)(self.dpy, 5, 1, CURRENT_TIME);
                (btn)(self.dpy, 5, 0, CURRENT_TIME);
            }
            if dx < 0 {
                (btn)(self.dpy, 6, 1, CURRENT_TIME);
                (btn)(self.dpy, 6, 0, CURRENT_TIME);
            } else if dx > 0 {
                (btn)(self.dpy, 7, 1, CURRENT_TIME);
                (btn)(self.dpy, 7, 0, CURRENT_TIME);
            }
            (l.XFlush)(self.dpy);
        }
    }

    pub fn key_event(&self, key: &str, code: &str, down: bool) {
        let (Some(l), false) = (self.libs, self.dpy.is_null()) else { return };
        let Some(key_fn) = l.XTestFakeKeyEvent else { return };
        let Some(keysym_name) = map_dom_key_to_x11(key, code) else { return };

        if let Ok(cstr) = CString::new(keysym_name) {
            unsafe {
                let ks = (l.XStringToKeysym)(cstr.as_ptr());
                if ks != 0 {
                    let kc = (l.XKeysymToKeycode)(self.dpy, ks);
                    if kc != 0 {
                        (key_fn)(self.dpy, kc as u32, if down { 1 } else { 0 }, CURRENT_TIME);
                        (l.XFlush)(self.dpy);
                    }
                }
            }
        }
    }

    pub fn special_combo(&self, combo: &str) {
        match combo {
            "ctrl_alt_del" => {
                self.send_combo(&["Control_L", "Alt_L", "Delete"]);
            }
            "alt_tab" => {
                self.send_combo(&["Alt_L", "Tab"]);
            }
            "super" => {
                self.send_combo(&["Super_L"]);
            }
            "ctrl_shift_esc" => {
                self.send_combo(&["Control_L", "Shift_L", "Escape"]);
            }
            _ => {}
        }
    }

    fn send_combo(&self, keysyms: &[&str]) {
        let (Some(l), false) = (self.libs, self.dpy.is_null()) else { return };
        let Some(key_fn) = l.XTestFakeKeyEvent else { return };
        unsafe {
            let mut keycodes = Vec::new();
            for name in keysyms {
                if let Ok(cstr) = CString::new(*name) {
                    let ks = (l.XStringToKeysym)(cstr.as_ptr());
                    if ks != 0 {
                        let kc = (l.XKeysymToKeycode)(self.dpy, ks);
                        if kc != 0 {
                            keycodes.push(kc as u32);
                        }
                    }
                }
            }
            for &kc in &keycodes {
                (key_fn)(self.dpy, kc, 1, CURRENT_TIME);
            }
            for &kc in keycodes.iter().rev() {
                (key_fn)(self.dpy, kc, 0, CURRENT_TIME);
            }
            (l.XFlush)(self.dpy);
        }
    }

    pub fn type_text(&self, text: &str) {
        for ch in text.chars() {
            let s = ch.to_string();
            let sym = match ch {
                ' ' => "space",
                '\n' | '\r' => "Return",
                '\t' => "Tab",
                _ => s.as_str(),
            };
            self.key_event(sym, "", true);
            self.key_event(sym, "", false);
        }
    }
}

impl Drop for InputInjector {
    fn drop(&mut self) {
        if let Some(l) = self.libs {
            if !self.dpy.is_null() {
                unsafe {
                    (l.XCloseDisplay)(self.dpy);
                }
            }
        }
    }
}

fn map_dom_key_to_x11<'a>(key: &'a str, code: &'a str) -> Option<&'a str> {
    match key {
        "Enter" => Some("Return"),
        "Backspace" => Some("BackSpace"),
        "Tab" => Some("Tab"),
        "Escape" => Some("Escape"),
        "Delete" => Some("Delete"),
        "Insert" => Some("Insert"),
        "Home" => Some("Home"),
        "End" => Some("End"),
        "PageUp" => Some("Page_Up"),
        "PageDown" => Some("Page_Down"),
        "ArrowUp" => Some("Up"),
        "ArrowDown" => Some("Down"),
        "ArrowLeft" => Some("Left"),
        "ArrowRight" => Some("Right"),
        "CapsLock" => Some("Caps_Lock"),
        "Shift" => Some(if code == "ShiftRight" { "Shift_R" } else { "Shift_L" }),
        "Control" => Some(if code == "ControlRight" { "Control_R" } else { "Control_L" }),
        "Alt" => Some(if code == "AltRight" { "Alt_R" } else { "Alt_L" }),
        "Meta" => Some(if code == "MetaRight" { "Super_R" } else { "Super_L" }),
        "ContextMenu" => Some("Menu"),
        " " => Some("space"),
        "F1" => Some("F1"),
        "F2" => Some("F2"),
        "F3" => Some("F3"),
        "F4" => Some("F4"),
        "F5" => Some("F5"),
        "F6" => Some("F6"),
        "F7" => Some("F7"),
        "F8" => Some("F8"),
        "F9" => Some("F9"),
        "F10" => Some("F10"),
        "F11" => Some("F11"),
        "F12" => Some("F12"),
        "!" => Some("exclam"),
        "@" => Some("at"),
        "#" => Some("numbersign"),
        "$" => Some("dollar"),
        "%" => Some("percent"),
        "^" => Some("asciicircum"),
        "&" => Some("ampersand"),
        "*" => Some("asterisk"),
        "(" => Some("parenleft"),
        ")" => Some("parenright"),
        "-" => Some("minus"),
        "_" => Some("underscore"),
        "=" => Some("equal"),
        "+" => Some("plus"),
        "[" => Some("bracketleft"),
        "]" => Some("bracketright"),
        "{" => Some("braceleft"),
        "}" => Some("braceright"),
        "\\" => Some("backslash"),
        "|" => Some("bar"),
        ";" => Some("semicolon"),
        ":" => Some("colon"),
        "'" => Some("apostrophe"),
        "\"" => Some("quotedbl"),
        "," => Some("comma"),
        "<" => Some("less"),
        "." => Some("period"),
        ">" => Some("greater"),
        "/" => Some("slash"),
        "?" => Some("question"),
        "`" => Some("grave"),
        "~" => Some("asciitilde"),
        _ => {
            if key.len() == 1 && key.is_ascii() {
                Some(key)
            } else {
                None
            }
        }
    }
}
