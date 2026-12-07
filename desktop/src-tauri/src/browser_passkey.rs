//! Passkeys on the desktop through the person's own browser.
//!
//! A passkey for Clavium belongs to Clavium's web domain, so the desktop
//! app lets the browser use it (Windows Hello, a security key, or a phone
//! via QR) on a Clavium page, the same pattern Microsoft and Google use for
//! desktop sign-in (RFC 8252, loopback redirect with PKCE):
//!
//! 1. The app listens on 127.0.0.1 at a random port and opens the page,
//!    passing a random `state` and the SHA-256 of a secret `verifier`.
//! 2. After the passkey check, the page sends the browser back to that
//!    local address with a one-time code.
//! 3. The app swaps code + verifier for its device token. Another program
//!    that catches the code cannot use it without the verifier.

use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};

fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    B64URL.encode(b)
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[derive(Serialize)]
pub struct BrowserSignIn {
    pub code: String,
    pub verifier: String,
}

const PAGE_DONE: &str = "<!doctype html><meta charset=utf-8><title>Clavium</title><body style=\"font-family:system-ui;background:#060E1C;color:#E9EDF5;display:flex;align-items:center;justify-content:center;height:100vh;margin:0\"><div><h2>Signed in to Clavium</h2><p>You can close this tab and go back to the app.</p></div>";

fn wait_for_code(server: tiny_http::Server, state: &str) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(300);
    while Instant::now() < deadline {
        let req = match server.recv_timeout(Duration::from_millis(500)) {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(e) => return Err(format!("local sign-in listener failed: {e}")),
        };
        let url = url::Url::parse(&format!("http://127.0.0.1{}", req.url())).ok();
        let get = |k: &str| url.as_ref().and_then(|u| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned()));
        if url.as_ref().map(|u| u.path()) != Some("/cb") {
            let _ = req.respond(tiny_http::Response::empty(404));
            continue;
        }
        if get("state").as_deref() != Some(state) {
            let _ = req.respond(tiny_http::Response::from_string("This sign-in is not for this app.").with_status_code(400));
            continue;
        }
        let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
        let _ = req.respond(tiny_http::Response::from_string(PAGE_DONE).with_header(header));
        return get("code").ok_or_else(|| "The browser did not send a sign-in code.".to_string());
    }
    Err("The passkey sign-in timed out. Try again.".into())
}

/// Sign in with a passkey in the browser. Returns the one-time code and
/// the verifier; the frontend swaps them for a session at /handoff/.
#[tauri::command]
pub async fn passkey_browser_sign_in(server: String, client_device_id: String, name: String, platform: String) -> Result<BrowserSignIn, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let listener = tiny_http::Server::http("127.0.0.1:0").map_err(|e| format!("could not listen locally: {e}"))?;
        let port = listener.server_addr().to_ip().map(|a| a.port()).ok_or("no local port")?;
        let state = random_b64(24);
        let verifier = random_b64(32);
        let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
        let url = format!(
            "{}/passkey?mode=signin&redirect={}&state={}&challenge={}&device={}&name={}&platform={}",
            server.trim_end_matches('/'),
            enc(&format!("http://127.0.0.1:{port}/cb")),
            enc(&state),
            enc(&challenge),
            enc(&client_device_id),
            enc(&name),
            enc(&platform),
        );
        tauri_plugin_opener::open_url(&url, None::<&str>).map_err(|e| format!("could not open the browser: {e}"))?;
        let code = wait_for_code(listener, &state)?;
        Ok(BrowserSignIn { code, verifier })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Open the browser page that adds a passkey (with a ticket from the server).
#[tauri::command]
pub fn passkey_browser_add(server: String, ticket: String, name: String) -> Result<(), String> {
    let url = format!("{}/passkey?mode=add&ticket={}&name={}", server.trim_end_matches('/'), enc(&ticket), enc(&name));
    tauri_plugin_opener::open_url(&url, None::<&str>).map_err(|e| format!("could not open the browser: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_accepts_only_its_own_state() {
        let listener = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = listener.server_addr().to_ip().unwrap().port();
        let t = std::thread::spawn(move || wait_for_code(listener, "good-state"));
        let get = |path: &str| {
            use std::io::{Read, Write};
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        assert!(get("/cb?code=x&state=evil").starts_with("HTTP/1.1 400"));
        assert!(get("/other").starts_with("HTTP/1.1 404"));
        assert!(get("/cb?code=the-code&state=good-state").contains("Signed in to Clavium"));
        assert_eq!(t.join().unwrap().unwrap(), "the-code");
    }
}
