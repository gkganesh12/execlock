//! The one HTTP client setup execlock uses for its few network features.

use std::time::Duration;

/// HTTPS anywhere, plain HTTP only to this machine.
pub fn allowed_url(url: &str) -> bool {
    url.starts_with("https://") || crate::mcp_pin::is_loopback_url(url)
}

/// An agent that never follows redirects (they could forward credentials or
/// downgrade to HTTP) and returns non-2xx statuses instead of erroring.
pub fn agent(timeout: Duration) -> ureq::Agent {
    // ring rather than aws-lc: pure Rust, so release cross-builds need no C
    // toolchain. rustls deprecates it for lacking post-quantum key exchange.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into()
}

#[cfg(test)]
pub mod testserver {
    //! A tiny HTTP server for tests: answers each request by exact path.
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    pub struct Reply {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    pub fn ok(body: &str) -> Reply {
        Reply {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    /// Serve until the test process ends. Returns `http://127.0.0.1:<port>`.
    pub fn serve(routes: HashMap<String, Reply>) -> String {
        serve_fn(move |_, path, _| match routes.get(path) {
            Some(r) => Reply {
                status: r.status,
                headers: r.headers.clone(),
                body: r.body.clone(),
            },
            None => Reply {
                status: 404,
                headers: vec![],
                body: b"not found".to_vec(),
            },
        })
    }

    /// Like `serve`, answering with `f(method, path, body)`.
    pub fn serve_fn(f: impl Fn(&str, &str, &[u8]) -> Reply + Send + 'static) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                if r.read_line(&mut first).is_err() {
                    continue;
                }
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                let _ = std::io::Read::read_exact(&mut r, &mut body);
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").to_string();
                let rep = f(method, &path, &body);
                let rep = &rep;
                let mut out = format!(
                    "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    rep.status,
                    rep.body.len()
                );
                for (k, v) in &rep.headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let _ = s.write_all(out.as_bytes());
                if method != "HEAD" {
                    let _ = s.write_all(&rep.body);
                }
            }
        });
        base
    }
}
