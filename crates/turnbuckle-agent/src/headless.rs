//! Automatic headless environment detection across Linux, Windows, and macOS.

pub fn is_headless_environment(cli_headless: bool) -> bool {
    if cli_headless {
        return true;
    }
    if std::env::var("TURNBUCKLE_HEADLESS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let has_x11 = std::env::var_os("DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        return !has_x11 && !has_wayland;
    }
    #[cfg(target_os = "windows")]
    {
        // Running inside Session 0 Windows Service or SSH non-interactive session
        if let Ok(sess) = std::env::var("SESSIONNAME") {
            if sess.eq_ignore_ascii_case("Services") {
                return true;
            }
        }
        if std::env::var_os("SSH_CONNECTION").is_some() {
            return true;
        }
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        if std::env::var_os("SSH_CONNECTION").is_some() {
            return true;
        }
        return false;
    }
    #[allow(unreachable_code)]
    false
}
