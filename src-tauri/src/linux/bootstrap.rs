//! Must run before GTK, Tokio or any other thread is started.
pub fn initialize() {
    // Native TLS with vendored OpenSSL still needs the host's trust store.
    openssl_probe::init_ssl_cert_env_vars();
    let requested = std::env::args().any(|arg| arg == "--software-render");
    let nvidia_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
        && std::path::Path::new("/proc/driver/nvidia/version").exists();
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() && (requested || nvidia_wayland)
    {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
}

/// libappindicator-sys loads these at runtime. Check first so a missing optional
/// desktop library cannot panic inside the tray backend before its Result exists.
pub fn tray_library_available() -> bool {
    for library in [
        b"libayatana-appindicator3.so.1\0".as_slice(),
        b"libappindicator3.so.1\0".as_slice(),
    ] {
        unsafe {
            let handle = libc::dlopen(library.as_ptr().cast(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if !handle.is_null() {
                libc::dlclose(handle);
                return true;
            }
        }
    }
    false
}
