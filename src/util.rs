//! Utility helpers ported from `ap.py`.

use crate::models::{address_book, Card, C2C, EMAIL_DOMAINS, FIRST_NAMES, LAST_NAMES};
use rand::seq::SliceRandom;
use serde_json::Value;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Python-like value helpers (for messages and truthiness)
// ---------------------------------------------------------------------------

/// Python truthiness for JSON values.
pub fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub fn opt_truthy(v: Option<&Value>) -> bool {
    v.map(py_truthy).unwrap_or(false)
}

fn escape_repr(s: &str, quote: char) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn py_repr_string(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{}\"", escape_repr(s, '"'))
    } else {
        format!("'{}'", escape_repr(s, '\''))
    }
}

/// Approximate Python `repr(value)` for JSON values.
pub fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => py_repr_string(s),
        Value::Array(arr) => {
            let inner: Vec<String> = arr.iter().map(py_repr).collect();
            format!("[{}]", inner.join(", "))
        }
        Value::Object(map) => {
            let inner: Vec<String> = map
                .iter()
                .map(|(k, val)| format!("{}: {}", py_repr_string(k), py_repr(val)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

/// Approximate Python `str(value)` for JSON values.
pub fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => py_repr(v),
    }
}

/// Python `str(x or "")`.
pub fn py_str_or_empty(v: Option<&Value>) -> String {
    match v {
        Some(val) if py_truthy(val) => py_str(val),
        _ => String::new(),
    }
}

/// Python `str(errors[:1])` for a GraphQL `errors` array.
pub fn py_first_error_list_str(errors: &[Value]) -> String {
    match errors.first() {
        Some(first) => format!("[{}]", py_repr(first)),
        None => "[]".to_string(),
    }
}

/// Python `str(x)[:limit]` (char based).
pub fn truncate_chars(s: &str, limit: usize) -> String {
    s.chars().take(limit).collect()
}

// ---------------------------------------------------------------------------
// Cards / proxies / sites
// ---------------------------------------------------------------------------

/// Parse `cc|mm|yy|cvv` or `cc|mm|yyyy|cvv`.
pub fn parse_card(raw: &str) -> Option<Card> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let compact = raw.replace(' ', "");
    let parts: Vec<&str> = compact.split('|').collect();
    if parts.len() != 4 {
        return None;
    }
    let cc_num = parts[0].trim();
    let mon = parts[1].trim();
    let mut yr = parts[2].trim();
    let cvv = parts[3].trim();
    let all_digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if !(all_digits(cc_num) && all_digits(mon) && all_digits(yr) && all_digits(cvv)) {
        return None;
    }
    if yr.len() == 4 {
        yr = &yr[2..];
    }
    if yr.len() != 2 {
        return None;
    }
    let month_num: i64 = mon.parse().ok()?;
    if !(1..=12).contains(&month_num) {
        return None;
    }
    if cc_num.len() < 13 || cc_num.len() > 19 {
        return None;
    }
    // Keep month/year as zero-padded strings, exactly like ap.py.
    if mon.is_empty() {
        return None;
    }
    Some(Card {
        cc: cc_num.to_string(),
        month: mon.to_string(),
        year: yr.to_string(),
        cvv: cvv.to_string(),
    })
}

/// Parse any of the supported proxy formats into a proxy URL.
pub fn parse_proxy(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains("://") {
        return Some(s.to_string());
    }
    if s.contains('@') && s.contains(':') {
        return Some(format!("http://{}", s));
    }
    let parts_ws: Vec<&str> = s.split_whitespace().collect();
    if parts_ws.len() == 4 {
        let (user, pwd, host, port) = (parts_ws[0], parts_ws[1], parts_ws[2], parts_ws[3]);
        return Some(format!("http://{}:{}@{}:{}", user, pwd, host, port));
    }
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() == 2 {
        return Some(format!("http://{}:{}", parts[0], parts[1]));
    }
    if parts.len() == 4 {
        let (ip, port, user, password) = (parts[0], parts[1], parts[2], parts[3]);
        return Some(format!("http://{}:{}@{}:{}", user, password, ip, port));
    }
    None
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode `%XX` escapes; malformed escapes are left literal. Does not
/// treat `+` as space (callers decide whether query `+` decoding applies).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Normalize a site entry from `sites.txt`.
pub fn normalize_site(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('/');
    if s.is_empty() {
        return None;
    }
    if s.starts_with("http") {
        Some(s.to_string())
    } else {
        Some(format!("https://{}", s))
    }
}

/// Netloc equivalent of Python `urllib.parse.urlparse(url).netloc`.
///
/// Literal slice after the scheme separator up to `/`, `?` or `#`, keeping
/// original case, explicit/default ports and userinfo untouched. Inputs
/// without `://` fall back to the substring after leading `//`, else the
/// whole input (still cut at `/`, `?`, `#`).
pub fn netloc_of(url: &str) -> String {
    let authority = if let Some((_, rest)) = url.split_once("://") {
        rest
    } else if let Some(rest) = url.strip_prefix("//") {
        rest
    } else {
        url
    };
    authority
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_string()
}

/// Pick an address from the address book by store TLD, then currency, then DEFAULT.
pub fn pick_address(url: &str, currency: Option<&str>) -> &'static crate::models::Address {
    let netloc = netloc_of(url);
    let host = netloc.split(':').next().unwrap_or("");
    let tld = host.rsplit('.').next().unwrap_or("").to_uppercase();
    if let Some(entries) = address_book(&tld) {
        return pick_from(entries);
    }
    if let Some(cur) = currency {
        if !cur.is_empty() {
            if let Some(cc) = C2C.get(cur.to_uppercase().as_str()) {
                if let Some(entries) = address_book(cc) {
                    return pick_from(entries);
                }
            }
        }
    }
    pick_from(address_book("DEFAULT").expect("DEFAULT address book"))
}

fn pick_from(entries: &'static [crate::models::Address]) -> &'static crate::models::Address {
    let mut rng = rand::thread_rng();
    entries
        .choose(&mut rng)
        .expect("address book is never empty")
}

/// Generate a random buyer identity: (first, last, email).
pub fn random_identity() -> (String, String, String) {
    let mut rng = rand::thread_rng();
    let first = *FIRST_NAMES.choose(&mut rng).unwrap_or(&"James");
    let last = *LAST_NAMES.choose(&mut rng).unwrap_or(&"Smith");
    let domain = *EMAIL_DOMAINS.choose(&mut rng).unwrap_or(&"gmail.com");
    let num = rand::Rng::gen_range(&mut rng, 1..=9999);
    let email = format!(
        "{}.{}{}@{}",
        first.to_lowercase(),
        last.to_lowercase(),
        num,
        domain
    );
    (first.to_string(), last.to_string(), email)
}

// ---------------------------------------------------------------------------
// HTML extraction
// ---------------------------------------------------------------------------

/// Find `start`, then return the text up to the next `end` (None if empty/missing).
pub fn extract(text: &str, start: &str, end: &str) -> Option<String> {
    let idx = text.find(start)?;
    let sub = &text[idx + start.len()..];
    let end_idx = sub.find(end)?;
    let val = &sub[..end_idx];
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Extract the checkout session token from headers or page HTML.
pub fn extract_sst(text: &str, headers_lower: &HashMap<String, String>) -> Option<String> {
    if let Some(v) = headers_lower.get("x-checkout-one-session-token") {
        return Some(v.clone());
    }
    let patterns: [(&str, &str); 7] = [
        (
            "name=\"serialized-sessionToken\" content=\"&quot;",
            "&quot;",
        ),
        ("name=\"serialized-sessionToken\" content=\"", "\""),
        ("\"serializedSessionToken\":\"", "\""),
        ("\"sessionToken\":\"", "\""),
        ("sessionToken&quot;:&quot;", "&quot;"),
        ("data-session-token=\"", "\""),
        ("\"checkout_session_token\":\"", "\""),
    ];
    for (s, e) in patterns.iter() {
        if let Some(val) = extract(text, s, e) {
            if val.len() > 10 {
                return Some(val);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// GraphQL error / gateway response normalization
// ---------------------------------------------------------------------------

/// Normalize a gateway/GraphQL response string into a known verdict.
pub fn normalize_response(raw: Option<&str>) -> String {
    let raw = match raw {
        Some(r) if !r.is_empty() => r,
        _ => return "CARD_DECLINED".to_string(),
    };
    let msg = raw.to_uppercase();
    let any_in = |keys: &[&str]| keys.iter().any(|k| msg.contains(k));

    if any_in(&[
        "ORDER_PLACED",
        "PROCESSEDRECEIPT",
        "PAYMENT_COMPLETE",
        "ORDER_CREATED",
    ]) {
        return "ORDER_PLACED".to_string();
    }
    if any_in(&[
        "ACTION_REQUIRED",
        "ACTIONREQUIRED",
        "3DS",
        "OTP",
        "REDIRECT_TO_3DS",
        "COMPLETE_PAYMENT",
        "CHALLENGE",
        "AUTHENTICATION_REQUIRED",
        "THREEDSSECURE",
        "THREE_D_SECURE",
        "3D_SECURE",
        "SCA_REQUIRED",
    ]) {
        return "3DS_REQUIRED".to_string();
    }
    if any_in(&[
        "INVALID_CVC",
        "INVALID_SECURITY_CODE",
        "CVC_FAILURE",
        "SECURITY_CODE",
        "CVV_FAILURE",
        "INCORRECT_CVC",
        "CVC_CHECK_FAILED",
        "CVV_CHECK_FAILED",
    ]) {
        return "INVALID_CVC".to_string();
    }
    if any_in(&[
        "INSUFFICIENT_FUNDS",
        "INSUFFICIENT",
        "DO_NOT_HONOR",
        "NOT_SUFFICIENT_FUNDS",
        "EXCEEDS_BALANCE",
    ]) {
        return "INSUFFICIENT_FUNDS".to_string();
    }
    if any_in(&["EXPIRED", "EXPIRY", "INVALID_EXPIRY", "EXPIRATION"]) {
        return "EXPIRED_CARD".to_string();
    }
    if any_in(&[
        "INVALID_NUMBER",
        "NO_SUCH_ISSUER",
        "INVALID_CARD",
        "INCORRECT_NUMBER",
        "BAD_NUMBER",
        "INVALID_ACCOUNT",
        "CARD_NOT_SUPPORTED",
    ]) {
        return "INVALID_CARD".to_string();
    }
    if any_in(&["LOST", "STOLEN", "PICKUP", "RESTRICTED", "REVOCATION"]) {
        return "CARD_DECLINED".to_string();
    }
    if any_in(&["CALL_ISSUER", "REFER_TO_ISSUER", "CONTACT_ISSUER"]) {
        return "CARD_DECLINED".to_string();
    }
    if any_in(&[
        "GENERIC_DECLINE",
        "TRANSACTION_NOT_ALLOWED",
        "NOT_PERMITTED",
        "SERVICE_NOT_ALLOWED",
        "TRY_AGAIN_LATER",
        "LIMIT_EXCEEDED",
    ]) {
        return "CARD_DECLINED".to_string();
    }
    if any_in(&[
        "CAPTCHA",
        "RECAPTCHA",
        "HCAPTCHA",
        "BOT_DETECTION",
        "CHALLENGE_REQUIRED",
    ]) {
        return "CAPTCHA_REQUIRED".to_string();
    }
    "CARD_DECLINED".to_string()
}

/// Interpret a GraphQL `errors` array into a verdict code.
pub fn parse_gql_errors(errors: &[Value]) -> String {
    for err in errors {
        let obj = match err.as_object() {
            Some(o) => o,
            None => continue,
        };
        for field in [
            "code",
            "nonLocalizedMessage",
            "localizedMessage",
            "message",
            "localizedMessageHtml",
            "messageUntranslated",
        ] {
            let raw = py_str_or_empty(obj.get(field));
            if raw.is_empty() {
                continue;
            }
            let norm = normalize_response(Some(&raw));
            if norm != "CARD_DECLINED" {
                return norm;
            }
            let upper = raw.to_uppercase();
            let any_in = |keys: &[&str]| keys.iter().any(|k| upper.contains(k));
            if any_in(&[
                "CAPTCHA",
                "RECAPTCHA",
                "HCAPTCHA",
                "BOT_DETECTION",
                "CHALLENGE_REQUIRED",
            ]) {
                return "CAPTCHA_REQUIRED".to_string();
            }
            if any_in(&["INSUFFICIENT_FUNDS", "INSUFFICIENT", "EXCEEDS_BALANCE"]) {
                return "INSUFFICIENT_FUNDS".to_string();
            }
            if any_in(&[
                "INVALID_CVC",
                "INVALID_SECURITY_CODE",
                "CVC_FAILURE",
                "CVV_FAILURE",
                "INCORRECT_CVC",
            ]) {
                return "INVALID_CVC".to_string();
            }
            if any_in(&[
                "PAYMENT_DECLINED",
                "CARD_DECLINED",
                "CHARGE_DECLINED",
                "CARD_WAS_DECLINED",
                "FRAUD",
            ]) {
                return "CARD_DECLINED".to_string();
            }
            if any_in(&["CHECKOUT_ALREADY_COMPLETED", "ALREADY_ACCEPTED"]) {
                return "CARD_DECLINED".to_string();
            }
            if any_in(&[
                "SESSION_EXPIRED",
                "SESSION_INVALID",
                "TOKEN_EXPIRED",
                "INVALID_SESSION",
            ]) {
                return "SESSION_EXPIRED".to_string();
            }
            if any_in(&["LOGIN_REQUIRED", "ACCOUNT_REQUIRED", "CUSTOMER_DISABLED"]) {
                return "SITE_REQUIRES_LOGIN".to_string();
            }
            if any_in(&[
                "OUT_OF_STOCK",
                "SOLD_OUT",
                "INVENTORY_CLAIM",
                "INVENTORY_RESERVATION",
            ]) {
                return "NO_PRODUCT".to_string();
            }
            if any_in(&[
                "THROTTLED",
                "RATE_LIMIT",
                "TOO_MANY_REQUESTS",
                "RATE_LIMITED",
                "RETRY_LATER",
            ]) {
                return "THROTTLED".to_string();
            }
        }
    }
    "GRAPHQL_ERROR".to_string()
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Python `str(float)` display, e.g. `5.0` -> `"5.0"`, `5.5` -> `"5.5"`.
pub fn py_float_display(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f.is_sign_positive() {
            "inf".to_string()
        } else {
            "-inf".to_string()
        };
    }
    let s = f.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{}.0", s)
    }
}

/// Python `f"{round(seconds, 2)}s"`.
pub fn format_python_time(seconds: f64) -> String {
    let rounded = (seconds * 100.0).round() / 100.0;
    let mut s = format!("{:.2}", rounded);
    while s.ends_with('0') && !s.ends_with(".0") {
        s.pop();
    }
    format!("{}s", s)
}

/// Parse a numeric amount from a JSON value the way `float(value)` would.
pub fn value_to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.replace(',', "").trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Convert a JSON amount (usually a string) to a Python-like string.
pub fn amount_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b {
            "True".to_string()
        } else {
            "False".to_string()
        }),
        Value::Null => None,
        _ => Some(py_str(v)),
    }
}
