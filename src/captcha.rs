//! Captcha detection and realapi.dev solver, ported from `ap.py`.

use crate::util::{py_str, py_truthy};
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

static HCAPTCHA_SITEKEY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"data-sitekey=["']([^"']+)["']"#).expect("valid hcaptcha regex"));
static RECAPTCHA_EXECUTE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"grecaptcha\.execute\(["']([^"']+)["']"#).expect("valid recaptcha regex")
});
static TURNSTILE_CF: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"cf-turnstile[^>]*data-sitekey=["']([^"']+)["']"#)
        .expect("valid turnstile cf regex")
});
static TURNSTILE_RENDER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"turnstile\.render\([^,]+,\s*\{\s*sitekey:\s*["']([^"']+)["']"#)
        .expect("valid turnstile render regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptchaOutcome {
    Token(String),
    Error(String),
}

impl CaptchaOutcome {
    pub fn token(&self) -> Option<String> {
        match self {
            CaptchaOutcome::Token(t) => Some(t.clone()),
            CaptchaOutcome::Error(_) => None,
        }
    }
}

/// Build the `create_task` JSON payload (exposed for tests).
pub fn build_captcha_payload(captcha_type: &str, page_url: &str, site_key: &str) -> Value {
    json!({
        "captcha_type": captcha_type,
        "captcha_data": {"url": page_url, "sitekey": site_key},
    })
}

/// Detect a captcha type and its sitekey in HTML, matching the branch order
/// and regexes of `detect_and_solve_captcha` in `ap.py`.
pub fn detect_captcha(html: &str) -> Option<(&'static str, String)> {
    let html_lower = html.to_lowercase();

    if html_lower.contains("hcaptcha") {
        if let Some(m) = HCAPTCHA_SITEKEY.captures(html) {
            if let Some(sitekey) = m.get(1) {
                return Some(("hcaptcha_motion", sitekey.as_str().to_string()));
            }
        }
    }

    if html_lower.contains("recaptcha") {
        let m = RECAPTCHA_EXECUTE
            .captures(html)
            .or_else(|| HCAPTCHA_SITEKEY.captures(html));
        if let Some(caps) = m {
            if let Some(sitekey) = caps.get(1) {
                return Some(("recaptchaV3", sitekey.as_str().to_string()));
            }
        }
    }

    if html_lower.contains("turnstile") {
        let m = TURNSTILE_CF
            .captures(html)
            .or_else(|| TURNSTILE_RENDER.captures(html));
        if let Some(caps) = m {
            if let Some(sitekey) = caps.get(1) {
                return Some(("turnstile", sitekey.as_str().to_string()));
            }
        }
    }

    None
}

/// Solve hCaptcha / reCAPTCHA v3 / Turnstile via realapi.dev.
#[allow(clippy::too_many_arguments)]
pub async fn captcha_solver(
    page_url: &str,
    site_key: &str,
    captcha_type: &str,
    api_key: &str,
    api_base: &str,
    poll_interval: Duration,
    max_wait: Duration,
    debug: bool,
) -> CaptchaOutcome {
    let headers = [
        ("x-api-key", api_key.to_string()),
        ("Content-Type", "application/json".to_string()),
    ];
    let payload = build_captcha_payload(captcha_type, page_url, site_key);

    let client = match reqwest::Client::builder()
        .timeout(max_wait + Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => return CaptchaOutcome::Error(format!("create_task failed: {}", e)),
    };

    let create_url = format!("{}/create_task", api_base);
    let create_resp = client
        .post(&create_url)
        .headers(build_headers(&headers))
        .json(&payload)
        .send()
        .await;
    let create: Value = match create_resp {
        Ok(resp) => match resp.json::<Value>().await {
            Ok(v) => v,
            Err(e) => return CaptchaOutcome::Error(format!("create_task failed: {}", e)),
        },
        Err(e) => return CaptchaOutcome::Error(format!("create_task failed: {}", e)),
    };

    let task_id = create.get("task_id");
    if !task_id.map(py_truthy).unwrap_or(false) {
        let err_str = match create.get("error") {
            Some(v) => py_str(v),
            None => "no task_id".to_string(),
        };
        return CaptchaOutcome::Error(err_str);
    }
    let task_id_str = py_str(task_id.expect("checked truthy"));

    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let url = format!("{}/getCaptchaResult?task_id={}", api_base, task_id_str);
        let res: Value = match client.get(&url).send().await {
            Ok(r) => match r.json::<Value>().await {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }
            },
            Err(_) => {
                tokio::time::sleep(poll_interval).await;
                continue;
            }
        };

        let status = res
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if debug && (status == "processing" || status == "pending") {
            eprintln!(
                "[WARN] shopify: [CAPTCHA] task={} status={} type={}",
                task_id_str, status, captcha_type
            );
        }

        if let Some(err) = res.get("error") {
            if py_truthy(err) {
                return CaptchaOutcome::Error(py_str(err));
            }
        }
        if status == "success" {
            return match res.get("token") {
                Some(tok) if py_truthy(tok) => {
                    CaptchaOutcome::Token(py_str(tok).trim().to_string())
                }
                _ => CaptchaOutcome::Error("no token in success response".to_string()),
            };
        }

        tokio::time::sleep(poll_interval).await;
    }

    let secs = max_wait.as_secs_f64();
    CaptchaOutcome::Error(format!("timeout after {:.0}s", secs))
}

fn build_headers(pairs: &[(&str, String)]) -> reqwest::header::HeaderMap {
    let mut map = reqwest::header::HeaderMap::new();
    for (name, value) in pairs {
        if let (Ok(n), Ok(v)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(value),
        ) {
            map.insert(n, v);
        }
    }
    map
}

/// Detect and solve any captcha present on the page; returns the token.
pub async fn detect_and_solve_captcha(
    site_url: &str,
    html: &str,
    debug: bool,
    api_key: &str,
    api_base: &str,
) -> Option<String> {
    let (captcha_type, sitekey) = detect_captcha(html)?;
    if debug {
        eprintln!(
            "[WARN] shopify: [CAPTCHA] {} sitekey={}",
            captcha_type, sitekey
        );
    }
    let outcome = captcha_solver(
        site_url,
        &sitekey,
        captcha_type,
        api_key,
        api_base,
        Duration::from_secs_f64(2.0),
        Duration::from_secs_f64(60.0),
        debug,
    )
    .await;
    outcome.token()
}
