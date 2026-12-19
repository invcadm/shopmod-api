//! Request/response file logging, mirroring the `LoggedSession` behaviour in
//! `ap.py`: every outgoing HTTP exchange is appended to `LOG_FILE` under an
//! async lock, with request bodies truncated to 1500 chars and responses to
//! 3000 chars. Writes are fire-and-forget (`tokio::spawn`), matching
//! `asyncio.create_task(_write_log(entry))`.

use chrono::Local;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

const SEP: &str = "======================================================================"; // "=" * 70
const SEP_LEN: usize = 70;

fn separator() -> &'static str {
    // Guard against accidental drift in the literal above.
    debug_assert_eq!(SEP.len(), SEP_LEN);
    SEP
}

/// Python `text[:limit] + f"\n... [truncated {len-limit} chars]"`.
pub fn truncate_log(text: &str, limit: usize) -> String {
    let char_count = text.chars().count();
    if char_count > limit {
        let prefix: String = text.chars().take(limit).collect();
        format!("{}\n... [truncated {} chars]", prefix, char_count - limit)
    } else {
        text.to_string()
    }
}

fn now_string() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn build_outgoing_entry(
    method: &str,
    url: &str,
    req_body: Option<&str>,
    status_code: u16,
    resp_text: &str,
    elapsed_ms: f64,
    label: &str,
) -> String {
    let now = now_string();
    let rb = req_body.unwrap_or("");
    let label_part = if label.is_empty() {
        String::new()
    } else {
        format!("  [{}]", label)
    };
    format!(
        "\n{sep}\n[{now}]  OUTGOING  {method} {url}{label_part}\nStatus   : {status}\nTime     : {elapsed:.1}ms\nReq Body :\n{req}\nResponse :\n{resp}\n{sep}\n",
        sep = separator(),
        now = now,
        method = method,
        url = url,
        label_part = label_part,
        status = status_code,
        elapsed = elapsed_ms,
        req = truncate_log(rb, 1500),
        resp = truncate_log(resp_text, 3000),
    )
}

#[derive(Clone)]
pub struct FileLogger {
    path: String,
    lock: Arc<Mutex<()>>,
}

impl FileLogger {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    async fn write_entry(&self, entry: String) {
        let _guard = self.lock.lock().await;
        match tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
        {
            Ok(mut file) => {
                if let Err(ex) = file.write_all(entry.as_bytes()).await {
                    eprintln!("[WARN] shopify: Failed to write request log: {}", ex);
                }
            }
            Err(ex) => {
                eprintln!("[WARN] shopify: Failed to write request log: {}", ex);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_outgoing(
        &self,
        method: &str,
        url: &str,
        req_body: Option<&str>,
        status_code: u16,
        resp_text: &str,
        elapsed: Duration,
        label: &str,
    ) {
        let entry = build_outgoing_entry(
            method,
            url,
            req_body,
            status_code,
            resp_text,
            elapsed.as_secs_f64() * 1000.0,
            label,
        );
        let this = self.clone();
        tokio::spawn(async move {
            this.write_entry(entry).await;
        });
    }
}
