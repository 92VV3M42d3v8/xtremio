//! Qubes OS security hardening policies for Xtremio.
//! Isolated in a standalone module to minimize upstream merge conflicts.

use std::ffi::{c_char, c_int, c_void, CString};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Mutex;

use stream_server::{ServerConfig, ServerHandle};
use url::Url;

static CACHE_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Records the active cache directory so it can be wiped on shutdown.
pub fn record_cache_dir(path: PathBuf) {
    if let Ok(mut guard) = CACHE_DIR.lock() {
        *guard = Some(path);
    }
}

/// Deletes the recorded cache directory on application exit.
pub fn wipe_cache_dir() {
    if let Ok(mut guard) = CACHE_DIR.lock() {
        if let Some(dir) = guard.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Applies strict Qubes OS isolation defaults to `ServerConfig`.
pub fn apply_server_config(cfg: &mut ServerConfig) {
    cfg.lan_media_addr = None;
    cfg.pins = Some(Vec::new());
    cfg.drive_refresh_endpoint = None;
    cfg.enable_local_service_discovery = false;
}

/// Locks down a freshly started `ServerHandle` (no seeding, no LAN listener, bounded peers).
pub fn apply_runtime_server_lockdown(handle: &ServerHandle) {
    let _ = handle.set_idle_sharing_held(true);
    let _ = handle.update_settings(serde_json::json!({
        "lanMediaEnabled": false,
        "seedingEnabled": false,
        "btMaxConnections": 24,
    }));
}

/// Blocks outbound non-HTTPS requests, local hostnames, RFC1918/link-local IPs,
/// and Qubes OS internal virtual interfaces (10.137.0.0/16, 10.138.0.0/16).
pub fn validate_outbound_url(url: &Url) -> Result<(), String> {
    if crate::server::is_embedded_url(url) {
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err("only HTTPS URLs are permitted".to_string());
    }
    let host = url.host_str().ok_or_else(|| "missing host".to_string())?;
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if clean.eq_ignore_ascii_case("localhost") || clean.ends_with(".local") {
        return Err("local hostnames are blocked".to_string());
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || (v4.octets()[0] == 10 && (v4.octets()[1] == 137 || v4.octets()[1] == 138))
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
            }
        };
        if blocked {
            return Err("private or Qubes internal IP blocked".to_string());
        }
    }
    Ok(())
}

/// Blocks archive, FTP, and Drive paths from being registered as media streams.
pub fn validate_streaming_url(url: &Url) -> anyhow::Result<()> {
    let path = url.path().to_ascii_lowercase();
    for blocked in [
        "/rar/", "/zip/", "/7z/", "/7zip/", "/tar/", "/tgz/", "/iso/", "/ftp/", "/drive/",
    ] {
        if path.contains(blocked) {
            anyhow::bail!("blocked media route in Qubes hardened mode");
        }
    }
    Ok(())
}

/// `mpv_set_option_string` C signature.
pub type SetOptionStringFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;

/// Locks down `libmpv` protocols, scripts, demuxer extensions, and Linux X11 rendering.
///
/// # Safety
/// `ctx` must be a valid live `mpv_handle` pointer and `set_opt` a resolved `mpv_set_option_string`.
pub unsafe fn harden_mpv_handle(ctx: usize, set_opt: SetOptionStringFn) -> anyhow::Result<()> {
    let mut options = vec![
        ("protocol-whitelist", "xtremio,memory"),
        ("ytdl", "no"),
        ("load-scripts", "no"),
        ("save-position-on-quit", "no"),
        (
            "demuxer-lavf-o",
            "allowed_extensions=mkv,mp4,m4v,webm,srt,vtt,ass",
        ),
    ];

    #[cfg(target_os = "linux")]
    {
        options.extend_from_slice(&[
            ("vo", "x11"),
            ("hwdec", "no"),
            ("profile", "sw-fast"),
            ("demuxer-max-bytes", "157286400"),
        ]);
    }

    for (key, val) in options {
        let c_key = CString::new(key)?;
        let c_val = CString::new(val)?;
        // SAFETY: Caller guarantees `ctx` is a valid live `mpv_handle`.
        let code = unsafe { (set_opt)(ctx as *mut c_void, c_key.as_ptr(), c_val.as_ptr()) };
        if code < 0 {
            anyhow::bail!("mpv refused security option {key}={val} (error {code})");
        }
    }
    Ok(())
}

/// Helper for `set_lan_media` stub.
pub fn disabled_lan_addr() -> anyhow::Result<Option<SocketAddr>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn server_config_enforces_qubes_lockdown() {
        let mut cfg = ServerConfig {
            lan_media_addr: Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
            drive_refresh_endpoint: Some(Url::parse("https://web.app").unwrap()),
            enable_local_service_discovery: true,
            pins: None,
            ..ServerConfig::default()
        };
        apply_server_config(&mut cfg);

        assert_eq!(cfg.lan_media_addr, None);
        assert_eq!(cfg.drive_refresh_endpoint, None);
        assert!(!cfg.enable_local_service_discovery);
        assert_eq!(cfg.pins, Some(Vec::new()));
    }

    #[test]
    fn outbound_url_blocks_http_localhost_private_and_qubes_subnets() {
        for blocked in [
            "http://example.com",
            "https://localhost/manifest.json",
            "https://printer.local",
            "https://127.0.0",
            "https://192.168.1",
            "https://10.0.0",
            "https://10.137.0",
            "https://10.138.0",
            "https://169.254.169",
            "https://::1",
        ] {
            let url = Url::parse(blocked).unwrap();
            assert!(validate_outbound_url(&url).is_err(), "should block {blocked}");
        }

        let valid = Url::parse("https://strem.io").unwrap();
        assert!(validate_outbound_url(&valid).is_ok());
    }

    #[test]
    fn streaming_url_blocks_archives_ftp_and_drive() {
        for blocked in [
            "http://127.0.0",
            "http://127.0.0",
            "http://127.0.0",
            "http://127.0.0",
            "http://127.0.0",
            "http://127.0.0",
            "http://127.0.0",
        ] {
            let url = Url::parse(blocked).unwrap();
            assert!(validate_streaming_url(&url).is_err(), "should block {blocked}");
        }

        let allowed = Url::parse("http://127.0.0").unwrap();
        assert!(validate_streaming_url(&allowed).is_ok());
    }
}
