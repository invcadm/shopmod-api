//! HTTP client construction and logged request helper (the Rust equivalent of
//! `LoggedSession` in `ap.py`).

use crate::config::Config;
use crate::logging::FileLogger;
use crate::models::USER_AGENTS;
use reqwest::cookie::Jar;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Build a reqwest client with the configured timeouts, optional proxy and
/// optional cookie jar (checkout flow needs cookies shared across requests).
pub fn build_client(
    cfg: &Config,
    proxy_url: Option<&str>,
    with_cookies: bool,
) -> Result<Client, String> {
    // ap.py only passes the total REQUEST_TIMEOUT to the session;
    // CONNECT_TIMEOUT is parsed in config but never applied.
    let mut builder = Client::builder()
        .timeout(Duration::from_secs_f64(cfg.request_timeout.max(0.001)))
        .redirect(reqwest::redirect::Policy::limited(30))
        .user_agent(USER_AGENTS[0]);
    if with_cookies {
        builder = builder.cookie_provider(Arc::new(Jar::default()));
    }
    if let Some(p) = proxy_url {
        if !p.is_empty() {
            let proxy = reqwest::Proxy::all(p).map_err(|e| format!("ProxyError: {}", e))?;
            builder = builder.proxy(proxy);
        }
    }
    // Optional custom CA for local mock/differential testing. Unset or
    // unreadable/invalid SSL_CERT_FILE leaves the default trust store intact.
    if let Ok(cert_path) = std::env::var("SSL_CERT_FILE") {
        if !cert_path.is_empty() {
            if let Ok(pem) = std::fs::read(&cert_path) {
                if let Ok(cert) = reqwest::Certificate::from_pem(&pem) {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
    }
    builder
        .build()
        .map_err(|e| format!("ClientBuildError: {}", e))
}

pub fn build_headers(pairs: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            map.insert(n, v);
        }
    }
    map
}

#[derive(Debug, Clone)]
pub struct LoggedResponse {
    pub status: u16,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub text: String,
}

impl LoggedResponse {
    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Perform an HTTP request, logging the exchange to `LOG_FILE` with the same
/// entry format as `LoggedSession._call` in `ap.py`.
#[allow(clippy::too_many_arguments)]
pub async fn send_logged(
    logger: &FileLogger,
    client: &Client,
    method: Method,
    url: &str,
    headers: HeaderMap,
    query: Option<&[(&str, &str)]>,
    json_body: Option<&Value>,
    raw_body: Option<Vec<u8>>,
    label: &str,
) -> Result<LoggedResponse, reqwest::Error> {
    let method_str = method.as_str().to_string();
    let req_body_log: Option<String> = if let Some(j) = json_body {
        serde_json::to_string(j).ok()
    } else {
        raw_body
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).to_string())
    };

    let t0 = Instant::now();
    let mut req = client.request(method, url).headers(headers);
    if let Some(q) = query {
        req = req.query(q);
    }
    if let Some(j) = json_body {
        req = req.json(j);
    } else if let Some(b) = raw_body {
        req = req.body(b);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let elapsed = t0.elapsed();
            let ex_type = if e.is_timeout() {
                "TimeoutError"
            } else {
                "RequestsError"
            };
            let msg = format!("EXCEPTION: {}: {}", ex_type, e);
            logger.log_outgoing(
                &method_str,
                url,
                req_body_log.as_deref(),
                0,
                &msg,
                elapsed,
                label,
            );
            return Err(e);
        }
    };

    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let mut headers_lower = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers_lower.insert(k.as_str().to_lowercase(), s.to_string());
        }
    }

    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            let elapsed = t0.elapsed();
            logger.log_outgoing(
                &method_str,
                url,
                req_body_log.as_deref(),
                status,
                "<unreadable>",
                elapsed,
                label,
            );
            return Err(e);
        }
    };
    let elapsed = t0.elapsed();
    let text = String::from_utf8_lossy(&bytes).to_string();
    logger.log_outgoing(
        &method_str,
        url,
        req_body_log.as_deref(),
        status,
        &text,
        elapsed,
        label,
    );

    Ok(LoggedResponse {
        status,
        url: final_url,
        headers: headers_lower,
        body: bytes.to_vec(),
        text,
    })
}
