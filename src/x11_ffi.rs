//! Dynamic FFI bindings to X11, Xext (MIT-SHM), Xtst (XTest), Xrandr, and Xfixes.
//! Uses dlopen/dlsym so no C -dev header packages are required at compile time.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use libc::{c_char, c_int, c_short, c_uint, c_ulong, c_ushort, c_void, RTLD_LAZY};
use std::ffi::{CStr, CString};
use std::sync::OnceLock;

pub type Display = c_void;
pub type Window = c_ulong;
pub type Drawable = c_ulong;
pub type Atom = c_ulong;
pub type KeySym = c_ulong;
pub type KeyCode = u8;
pub type Bool = c_int;
pub type Status = c_int;
pub type ShmSeg = c_ulong;
pub type RROutput = c_ulong;

pub const ZPIXMAP: c_int = 2;
pub const ALL_PLANES: c_ulong = !0;
pub const CURRENT_TIME: c_ulong = 0;

#[repr(C)]
pub struct XImage {
    pub width: c_int,
    pub height: c_int,
    pub xoffset: c_int,
    pub format: c_int,
    pub data: *mut c_char,
    pub byte_order: c_int,
    pub bitmap_unit: c_int,
    pub bitmap_bit_order: c_int,
    pub bitmap_pad: c_int,
    pub depth: c_int,
    pub bytes_per_line: c_int,
    pub bits_per_pixel: c_int,
    pub red_mask: c_ulong,
    pub green_mask: c_ulong,
    pub blue_mask: c_ulong,
    pub obdata: *mut c_void,
}

#[repr(C)]
pub struct XShmSegmentInfo {
    pub shmseg: ShmSeg,
    pub shmid: c_int,
    pub shmaddr: *mut c_char,
    pub readOnly: Bool,
}

#[repr(C)]
pub struct XFixesCursorImage {
    pub x: c_short,
    pub y: c_short,
    pub width: c_ushort,
    pub height: c_ushort,
    pub xhot: c_ushort,
    pub yhot: c_ushort,
    pub cursor_serial: c_ulong,
    pub pixels: *mut c_ulong,
    pub atom: Atom,
    pub name: *const c_char,
}

#[repr(C)]
pub struct XRRMonitorInfo {
    pub name: Atom,
    pub primary: Bool,
    pub automatic: Bool,
    pub noutput: c_int,
    pub x: c_int,
    pub y: c_int,
    pub width: c_int,
    pub height: c_int,
    pub mwidth: c_int,
    pub mheight: c_int,
    pub outputs: *mut RROutput,
}

pub struct X11Libs {
    pub XOpenDisplay: unsafe extern "C" fn(*const c_char) -> *mut Display,
    pub XCloseDisplay: unsafe extern "C" fn(*mut Display) -> c_int,
    pub XDefaultScreen: unsafe extern "C" fn(*mut Display) -> c_int,
    pub XRootWindow: unsafe extern "C" fn(*mut Display, c_int) -> Window,
    pub XDisplayWidth: unsafe extern "C" fn(*mut Display, c_int) -> c_int,
    pub XDisplayHeight: unsafe extern "C" fn(*mut Display, c_int) -> c_int,
    pub XDefaultDepth: unsafe extern "C" fn(*mut Display, c_int) -> c_int,
    pub XDefaultVisual: unsafe extern "C" fn(*mut Display, c_int) -> *mut c_void,
    pub XGetImage: unsafe extern "C" fn(
        *mut Display,
        Drawable,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_ulong,
        c_int,
    ) -> *mut XImage,
    pub XDestroyImage: Option<unsafe extern "C" fn(*mut XImage) -> c_int>,
    pub XFree: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub XFlush: unsafe extern "C" fn(*mut Display) -> c_int,
    pub XSync: unsafe extern "C" fn(*mut Display, Bool) -> c_int,
    pub XGetAtomName: unsafe extern "C" fn(*mut Display, Atom) -> *mut c_char,
    pub XStringToKeysym: unsafe extern "C" fn(*const c_char) -> KeySym,
    pub XKeysymToKeycode: unsafe extern "C" fn(*mut Display, KeySym) -> KeyCode,
    pub XInitThreads: unsafe extern "C" fn() -> Status,
    pub XForceScreenSaver: Option<unsafe extern "C" fn(*mut Display, c_int) -> c_int>,
    /// Xext DPMSForceLevel (optional; libXext may not expose it on every build).
    pub DPMSForceLevel: Option<unsafe extern "C" fn(*mut Display, c_ushort) -> c_int>,

    // Xext (MIT-SHM)
    pub XShmQueryExtension: Option<unsafe extern "C" fn(*mut Display) -> Bool>,
    pub XShmCreateImage: Option<
        unsafe extern "C" fn(
            *mut Display,
            *mut c_void,
            c_uint,
            c_int,
            *mut c_char,
            *mut XShmSegmentInfo,
            c_uint,
            c_uint,
        ) -> *mut XImage,
    >,
    pub XShmAttach: Option<unsafe extern "C" fn(*mut Display, *mut XShmSegmentInfo) -> Bool>,
    pub XShmDetach: Option<unsafe extern "C" fn(*mut Display, *mut XShmSegmentInfo) -> Bool>,
    pub XShmGetImage: Option<
        unsafe extern "C" fn(*mut Display, Drawable, *mut XImage, c_int, c_int, c_ulong) -> Bool,
    >,

    // Xtst (XTest)
    pub XTestFakeMotionEvent:
        Option<unsafe extern "C" fn(*mut Display, c_int, c_int, c_int, c_ulong) -> c_int>,
    pub XTestFakeButtonEvent:
        Option<unsafe extern "C" fn(*mut Display, c_uint, Bool, c_ulong) -> c_int>,
    pub XTestFakeKeyEvent:
        Option<unsafe extern "C" fn(*mut Display, c_uint, Bool, c_ulong) -> c_int>,

    // Xrandr
    pub XRRGetMonitors:
        Option<unsafe extern "C" fn(*mut Display, Window, Bool, *mut c_int) -> *mut XRRMonitorInfo>,
    pub XRRFreeMonitors: Option<unsafe extern "C" fn(*mut XRRMonitorInfo)>,

    // Xfixes
    pub XFixesGetCursorImage: Option<unsafe extern "C" fn(*mut Display) -> *mut XFixesCursorImage>,
}

unsafe impl Send for X11Libs {}
unsafe impl Sync for X11Libs {}

unsafe fn dlopen_any(names: &[&str]) -> *mut c_void {
    for name in names {
        if let Ok(cstr) = CString::new(*name) {
            let handle = libc::dlopen(cstr.as_ptr(), RTLD_LAZY);
            if !handle.is_null() {
                return handle;
            }
        }
    }
    std::ptr::null_mut()
}

unsafe fn sym<T>(handle: *mut c_void, name: &str) -> Option<T> {
    if handle.is_null() {
        return None;
    }
    let cstr = CString::new(name).ok()?;
    let ptr = libc::dlsym(handle, cstr.as_ptr());
    if ptr.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy(&ptr))
    }
}

static X11_LIBS: OnceLock<Option<X11Libs>> = OnceLock::new();

pub fn get_x11() -> Option<&'static X11Libs> {
    X11_LIBS
        .get_or_init(|| unsafe {
            let x11 = dlopen_any(&["libX11.so.6", "libX11.so"]);
            if x11.is_null() {
                return None;
            }
            let xext = dlopen_any(&["libXext.so.6", "libXext.so"]);
            let xtst = dlopen_any(&["libXtst.so.6", "libXtst.so"]);
            let xrandr = dlopen_any(&["libXrandr.so.2", "libXrandr.so"]);
            let xfixes = dlopen_any(&["libXfixes.so.3", "libXfixes.so"]);

            let libs = X11Libs {
                XOpenDisplay: sym(x11, "XOpenDisplay")?,
                XCloseDisplay: sym(x11, "XCloseDisplay")?,
                XDefaultScreen: sym(x11, "XDefaultScreen")?,
                XRootWindow: sym(x11, "XRootWindow")?,
                XDisplayWidth: sym(x11, "XDisplayWidth")?,
                XDisplayHeight: sym(x11, "XDisplayHeight")?,
                XDefaultDepth: sym(x11, "XDefaultDepth")?,
                XDefaultVisual: sym(x11, "XDefaultVisual")?,
                XGetImage: sym(x11, "XGetImage")?,
                XDestroyImage: sym(x11, "XDestroyImage"),
                XFree: sym(x11, "XFree")?,
                XFlush: sym(x11, "XFlush")?,
                XSync: sym(x11, "XSync")?,
                XGetAtomName: sym(x11, "XGetAtomName")?,
                XStringToKeysym: sym(x11, "XStringToKeysym")?,
                XKeysymToKeycode: sym(x11, "XKeysymToKeycode")?,
                XInitThreads: sym(x11, "XInitThreads")?,
                XForceScreenSaver: sym(x11, "XForceScreenSaver"),
                DPMSForceLevel: sym(xext, "DPMSForceLevel"),

                XShmQueryExtension: sym(xext, "XShmQueryExtension"),
                XShmCreateImage: sym(xext, "XShmCreateImage"),
                XShmAttach: sym(xext, "XShmAttach"),
                XShmDetach: sym(xext, "XShmDetach"),
                XShmGetImage: sym(xext, "XShmGetImage"),

                XTestFakeMotionEvent: sym(xtst, "XTestFakeMotionEvent"),
                XTestFakeButtonEvent: sym(xtst, "XTestFakeButtonEvent"),
                XTestFakeKeyEvent: sym(xtst, "XTestFakeKeyEvent"),

                XRRGetMonitors: sym(xrandr, "XRRGetMonitors"),
                XRRFreeMonitors: sym(xrandr, "XRRFreeMonitors"),

                XFixesGetCursorImage: sym(xfixes, "XFixesGetCursorImage"),
            };
            (libs.XInitThreads)();
            Some(libs)
        })
        .as_ref()
}

pub unsafe fn atom_to_string(libs: &X11Libs, dpy: *mut Display, atom: Atom) -> String {
    if atom == 0 {
        return "Display".to_string();
    }
    let ptr = (libs.XGetAtomName)(dpy, atom);
    if ptr.is_null() {
        return "Monitor".to_string();
    }
    let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    (libs.XFree)(ptr as *mut c_void);
    s
}

pub fn shm_create_attach(
    libs: &X11Libs,
    dpy: *mut Display,
    width: u32,
    height: u32,
) -> Option<(*mut XImage, XShmSegmentInfo)> {
    unsafe {
        let query = libs.XShmQueryExtension?;
        if (query)(dpy) == 0 {
            return None;
        }
        let create = libs.XShmCreateImage?;
        let attach = libs.XShmAttach?;

        let screen = (libs.XDefaultScreen)(dpy);
        let depth = (libs.XDefaultDepth)(dpy, screen) as c_uint;
        let visual = (libs.XDefaultVisual)(dpy, screen);

        let mut shminfo = XShmSegmentInfo {
            shmseg: 0,
            shmid: -1,
            shmaddr: std::ptr::null_mut(),
            readOnly: 0,
        };

        let img = (create)(
            dpy,
            visual,
            depth,
            ZPIXMAP,
            std::ptr::null_mut(),
            &mut shminfo,
            width,
            height,
        );
        if img.is_null() {
            return None;
        }

        let size = ((*img).bytes_per_line as usize) * ((*img).height as usize);
        shminfo.shmid = libc::shmget(libc::IPC_PRIVATE, size, libc::IPC_CREAT | 0o600);
        if shminfo.shmid < 0 {
            if let Some(destroy) = libs.XDestroyImage {
                (destroy)(img);
            }
            return None;
        }

        shminfo.shmaddr = libc::shmat(shminfo.shmid, std::ptr::null(), 0) as *mut c_char;
        if shminfo.shmaddr as isize == -1 {
            libc::shmctl(shminfo.shmid, libc::IPC_RMID, std::ptr::null_mut());
            if let Some(destroy) = libs.XDestroyImage {
                (destroy)(img);
            }
            return None;
        }

        (*img).data = shminfo.shmaddr;
        if (attach)(dpy, &mut shminfo) == 0 {
            libc::shmdt(shminfo.shmaddr as *const c_void);
            libc::shmctl(shminfo.shmid, libc::IPC_RMID, std::ptr::null_mut());
            if let Some(destroy) = libs.XDestroyImage {
                (destroy)(img);
            }
            return None;
        }
        (libs.XSync)(dpy, 0);
        // Mark segment for auto-removal once detached
        libc::shmctl(shminfo.shmid, libc::IPC_RMID, std::ptr::null_mut());

        Some((img, shminfo))
    }
}

pub fn shm_detach_destroy(libs: &X11Libs, dpy: *mut Display, img: *mut XImage, shminfo: &mut XShmSegmentInfo) {
    unsafe {
        if let Some(detach) = libs.XShmDetach {
            (detach)(dpy, shminfo);
        }
        if !img.is_null() {
            (*img).data = std::ptr::null_mut();
            if let Some(destroy) = libs.XDestroyImage {
                (destroy)(img);
            }
        }
        if !shminfo.shmaddr.is_null() && shminfo.shmaddr as isize != -1 {
            libc::shmdt(shminfo.shmaddr as *const c_void);
            shminfo.shmaddr = std::ptr::null_mut();
        }
    }
}
