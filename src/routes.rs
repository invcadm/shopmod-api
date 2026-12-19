//! Axum HTTP routes matching `ap.py` (including the autoshopify-compat `/`).

use crate::checkout::validate_card;
use crate::models::retry_phrase;
use crate::models::{AUTOSHOPIFY_APPROVED, AUTOSHOPIFY_CHARGED, AUTOSHOPIFY_DEAD, LIVE_RESPONSES};
use crate::state::AppState;
use crate::util::{parse_card, percent_decode, py_str, py_truthy};
use axum::extract::{Query, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::seq::SliceRandom;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

fn json_response(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

fn parse_max_price(params: &HashMap<String, String>) -> Result<Option<f64>, Response> {
    match params.get("max_price") {
        None => Ok(None),
        Some(raw) => match raw.trim().parse::<f64>() {
            Ok(v) => Ok(Some(v)),
            Err(_) => Err(json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({
                    "detail": [{
                        "type": "float_parsing",
                        "loc": ["query", "max_price"],
                        "msg": "Input should be a valid number, unable to parse string as a number",
                        "input": raw
                    }]
                }),
            )),
        },
    }
}

async fn pick_site(state: &AppState, site: Option<String>) -> Result<String, Response> {
    if let Some(s) = site.filter(|s| !s.is_empty()) {
        return Ok(s);
    }
    let sites = state.get_sites(false).await;
    if sites.is_empty() {
        return Err(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": "No sites available — sites.txt empty or missing",
                "Response": "NO_SITES"
            }),
        ));
    }
    Ok(sites
        .choose(&mut rand::thread_rng())
        .cloned()
        .unwrap_or_default())
}

fn pick_card(state: &AppState, cc: Option<String>) -> Result<crate::models::Card, Response> {
    if let Some(raw) = cc.filter(|s| !s.is_empty()) {
        match parse_card(&raw) {
            Some(c) => Ok(c),
            None => Err(json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "Bad card format. Use cc|mm|yy|cvv or cc|mm|yyyy|cvv"}),
            )),
        }
    } else {
        let cards = state.get_cards();
        if cards.is_empty() {
            return Err(json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "No cards available. Create cards.txt with one cc|mm|yy|cvv per line."}),
            ));
        }
        Ok(cards
            .choose(&mut rand::thread_rng())
            .cloned()
            .unwrap_or_else(|| crate::models::Card {
                cc: String::new(),
                month: String::new(),
                year: String::new(),
                cvv: String::new(),
            }))
    }
}

/// Shared handler for `/shopify` and `/shopify_v2`.
async fn handle_check(
    state: Arc<AppState>,
    site: Option<String>,
    cc: Option<String>,
    proxy: Option<String>,
    max_price: Option<f64>,
) -> Response {
    let site = match pick_site(&state, site).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let card = match pick_card(&state, cc) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let result = validate_card(
        &state,
        &card.cc,
        &card.month,
        &card.year,
        &card.cvv,
        &site,
        None,
        proxy.as_deref(),
        max_price,
    )
    .await;
    let response_code = result
        .get("Response")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "UNKNOWN".to_string());
    state.inc_stat(&format!("response_{}", response_code));
    json_response(StatusCode::OK, result)
}

async fn shopify_route(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let max_price = match parse_max_price(&params) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    handle_check(
        state,
        params.get("site").cloned(),
        params.get("cc").cloned(),
        params.get("proxy").cloned(),
        max_price,
    )
    .await
}

async fn shopify_v2_route(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let max_price = match parse_max_price(&params) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    handle_check(
        state,
        params.get("site").cloned(),
        params.get("cc").cloned(),
        params.get("proxy").cloned(),
        max_price,
    )
    .await
}

async fn check_route(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let max_price = match parse_max_price(&params) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let site = match pick_site(&state, params.get("site").cloned()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let card_param = params
        .get("card")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| params.get("cc").filter(|s| !s.is_empty()).cloned());
    let card = match pick_card(&state, card_param) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let site = site.trim();
    let ourl = if site.starts_with("http") {
        site.to_string()
    } else {
        format!("https://{}", site)
    };
    let proxy = params.get("proxy").cloned();
    let result = validate_card(
        &state,
        &card.cc,
        &card.month,
        &card.year,
        &card.cvv,
        &ourl,
        None,
        proxy.as_deref(),
        max_price,
    )
    .await;

    let response_code = result
        .get("Response")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_default();
    let stat_code = if response_code.is_empty() {
        "UNKNOWN"
    } else {
        response_code.as_str()
    };
    state.inc_stat(&format!("response_{}", stat_code));

    let get_or =
        |key: &str, default: Value| -> Value { result.get(key).cloned().unwrap_or(default) };
    let response_val = if response_code.is_empty() {
        get_or("Response", json!(""))
    } else {
        json!(response_code)
    };
    let gateway = get_or("Gateway", json!("Shopify Payments"));
    let gate = result
        .get("Gate")
        .cloned()
        .unwrap_or_else(|| gateway.clone());
    let price = get_or("Price", json!("0.00"));
    let valid = LIVE_RESPONSES.contains(&response_code.as_str());
    let out = json!({
        "Response": response_val,
        "Message": result.get("Message").cloned().unwrap_or_else(|| response_val.clone()),
        "code": response_val,
        "decline_code": response_val,
        "Gateway": gateway,
        "Gate": gate,
        "Price": price,
        "Proxy": get_or("Proxy", json!("Live")),
        "Status": get_or("Status", json!(false)),
        "CC": get_or("CC", json!("")),
        "Product": get_or("Product", json!("")),
        "Site": get_or("Site", json!(ourl)),
        "Charged": get_or("Charged", json!("False")),
        "Approved": get_or("Approved", json!("False")),
        "Time": get_or("Time", json!("")),
        "Retry": get_or("Retry", json!(false)),
        "card_response": response_val,
        "gate": gate,
        "price": price,
        "valid": valid,
    });
    json_response(StatusCode::OK, out)
}

// ---------------------------------------------------------------------------
// autoshopify-compat: GET /?CARD|MM|YY|CVV&proxy=HOST:PORT:USER:PASS
// ---------------------------------------------------------------------------

/// Raw query string → (card_str, proxy_str). No URL-decoding, matching ap.py.
pub fn parse_autoshopify_query(raw_qs: &str) -> (Option<String>, Option<String>) {
    if raw_qs.is_empty() || !raw_qs.contains('|') {
        return (None, None);
    }
    let mut parts = raw_qs.splitn(2, '&');
    let card_raw = parts.next().unwrap_or("").trim().to_string();
    let mut proxy_raw: Option<String> = None;
    if let Some(rest) = parts.next() {
        for chunk in rest.split('&') {
            if let Some(val) = chunk.strip_prefix("proxy=") {
                proxy_raw = Some(val.trim().to_string());
                break;
            }
        }
    }
    if !card_raw.contains('|') {
        return (None, None);
    }
    (Some(card_raw), proxy_raw)
}

struct ResolvedRootQuery {
    card: String,
    proxy: Option<String>,
    site: Option<String>,
    max_price: Option<f64>,
}

#[derive(Default, Clone)]
struct NamedRootParams {
    card: Option<String>,
    cc: Option<String>,
    proxy: Option<String>,
    site: Option<String>,
    max_price: Option<f64>,
}

impl NamedRootParams {
    /// `card` wins over `cc` when both are non-empty.
    fn chosen_card(&self) -> Option<String> {
        self.card
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.cc.as_ref().filter(|s| !s.trim().is_empty()))
            .cloned()
    }
}

fn decode_query_component(raw: &str) -> String {
    // Standard query decoding: '+' is space before %XX decoding so %2B stays '+'.
    let plus_decoded = raw.replace('+', " ");
    percent_decode(&plus_decoded)
}

/// Parse named root query params (`card`, `cc`, `proxy`, `site`, `max_price`)
/// using standard per-component query decoding.
fn parse_named_root_params(raw_qs: &str) -> NamedRootParams {
    let mut params = NamedRootParams::default();
    let mut max_price_raw: Option<String> = None;
    for chunk in raw_qs.split('&') {
        if chunk.is_empty() {
            continue;
        }
        let (k, v) = chunk.split_once('=').unwrap_or((chunk, ""));
        let key = decode_query_component(k);
        let value = decode_query_component(v);
        match key.as_str() {
            "card" => params.card = Some(value),
            "cc" => params.cc = Some(value),
            "proxy" => params.proxy = Some(value),
            "site" => params.site = Some(value),
            "max_price" => max_price_raw = Some(value),
            _ => {}
        }
    }
    params.max_price = max_price_raw.and_then(|v| v.trim().parse::<f64>().ok());
    params
}

fn query_starts_with_named_card(qs: &str) -> bool {
    let first = qs.split('&').next().unwrap_or("").trim();
    let key = first.split_once('=').map(|(k, _)| k).unwrap_or(first);
    let decoded_key = decode_query_component(key);
    decoded_key == "card" || decoded_key == "cc"
}

fn decoded_query_looks_raw_pipe(qs: &str) -> bool {
    let first = qs.split('&').next().unwrap_or("").trim();
    first.contains('|') && !first.contains('=')
}

/// Order-independent raw-pipe scan on an already percent-decoded query:
/// first trimmed `&`-separated chunk containing `|` and no `=`.
fn find_raw_pipe_chunk(decoded_qs: &str) -> Option<String> {
    decoded_qs
        .split('&')
        .map(str::trim)
        .find(|chunk| chunk.contains('|') && !chunk.contains('='))
        .map(str::to_string)
}

/// Map a validate_card() result → autoshopify-shape JSON.
pub fn autoshopify_response(result: &Value) -> Value {
    let code = result
        .get("Response")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "CARD_DECLINED".to_string())
        .to_uppercase();
    let price = result
        .get("Price")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "0.00".to_string());
    let gate = result
        .get("Gateway")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .or_else(|| result.get("Gate").filter(|v| py_truthy(v)).map(py_str))
        .unwrap_or_else(|| "Shopify Payments".to_string());
    let tm = result
        .get("Time")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "0.00s".to_string());
    let proxy = result
        .get("Proxy")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "Live".to_string());
    let site = result
        .get("Site")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_default();
    let cc = result
        .get("CC")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_default();
    let msg = result
        .get("Message")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| code.clone());
    let prod = result
        .get("Product")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_default();
    let mut retry = result.get("Retry").map(py_truthy).unwrap_or(false);

    let (charged, approved, response_str, status_bool): (&str, &str, String, bool) =
        if AUTOSHOPIFY_CHARGED.contains(&code.as_str()) {
            ("True", "True", code.clone(), true)
        } else if AUTOSHOPIFY_APPROVED.contains(&code.as_str()) {
            ("False", "True", code.clone(), true)
        } else if AUTOSHOPIFY_DEAD.contains(&code.as_str()) {
            ("False", "False", code.clone(), true)
        } else {
            retry = true;
            let phrase = match retry_phrase(&code) {
                Some(p) => p.to_string(),
                None => {
                    if !msg.is_empty() {
                        msg.clone()
                    } else {
                        format!("site error — {}", code.to_lowercase())
                    }
                }
            };
            ("False", "False", phrase, false)
        };

    json!({
        "Response": response_str,
        "Message": response_str,
        "code": response_str,
        "decline_code": response_str,
        "Gateway": gate,
        "Gate": gate,
        "Price": price,
        "Proxy": proxy,
        "Status": status_bool,
        "CC": cc,
        "Product": prod,
        "Site": site,
        "Charged": charged,
        "Approved": approved,
        "Time": tm,
        "Retry": retry,
    })
}

async fn autoshopify_route(
    state: &AppState,
    card_raw: &str,
    proxy_raw: Option<&str>,
    site_override: Option<&str>,
    max_price: Option<f64>,
) -> Response {
    let card = match parse_card(card_raw) {
        Some(c) => c,
        None => {
            let synth = json!({
                "Response": "CARD_DECLINED",
                "Message": "Invalid card format",
                "Price": "0.00",
                "Gateway": "Shopify Payments",
                "Time": "0.00s",
                "Site": "",
                "CC": card_raw,
                "Retry": false,
            });
            return json_response(StatusCode::OK, autoshopify_response(&synth));
        }
    };

    let site = match site_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => {
            let sites = state.get_sites(false).await;
            if sites.is_empty() {
                let synth = json!({
                    "Response": "SITE_ERROR",
                    "Message": "No sites available",
                    "Price": "0.00",
                    "Gateway": "Shopify Payments",
                    "Time": "0.00s",
                    "Site": "",
                    "CC": format!("{}|{}|{}|{}", card.cc, card.month, card.year, card.cvv),
                    "Retry": true,
                });
                return json_response(StatusCode::OK, autoshopify_response(&synth));
            }
            sites
                .choose(&mut rand::thread_rng())
                .cloned()
                .unwrap_or_default()
        }
    };
    let result = validate_card(
        state,
        &card.cc,
        &card.month,
        &card.year,
        &card.cvv,
        &site,
        None,
        proxy_raw,
        max_price,
    )
    .await;
    let response_code = result
        .get("Response")
        .filter(|v| py_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "UNKNOWN".to_string());
    state.inc_stat(&format!("response_{}", response_code));
    json_response(StatusCode::OK, autoshopify_response(&result))
}

// ---------------------------------------------------------------------------
// Other routes
// ---------------------------------------------------------------------------

async fn sites_route(State(state): State<Arc<AppState>>) -> Response {
    let sites = state.get_sites(false).await;
    let out = json!({
        "count": sites.len(),
        "sites": sites,
        "loaded_at": state.sites_loaded_at(),
        "source": state.config.sites_file,
    });
    json_response(StatusCode::OK, out)
}

async fn sites_reload_route(State(state): State<Arc<AppState>>) -> Response {
    let sites = state.get_sites(true).await;
    json_response(
        StatusCode::OK,
        json!({"count": sites.len(), "sites": sites}),
    )
}

async fn health_route(State(state): State<Arc<AppState>>) -> Response {
    let cards = state.get_cards();
    let sites = state.get_sites(false).await;
    let cfg = &state.config;
    let out = json!({
        "status": "ok",
        "cards_loaded": cards.len(),
        "sites_loaded": sites.len(),
        "sites_source": cfg.sites_file,
        "pool_size": cfg.pool_size,
        "pool_per_host": cfg.pool_per_host,
        "site_concurrency": cfg.site_concurrency,
        "cache_ttl": cfg.cache_ttl,
        "max_price": cfg.max_price,
        "captcha_enabled": true,
    });
    json_response(StatusCode::OK, out)
}

async fn stats_route(State(state): State<Arc<AppState>>) -> Response {
    let snap = state.stats_snapshot();
    let mut map = serde_json::Map::new();
    for (k, v) in snap {
        map.insert(k, json!(v));
    }
    json_response(StatusCode::OK, Value::Object(map))
}

async fn cache_clear_route(State(state): State<Arc<AppState>>) -> Response {
    let count = {
        let mut cache = state.product_cache.lock();
        let len = cache.len();
        cache.clear();
        len
    };
    json_response(StatusCode::OK, json!({"cleared": count}))
}

async fn reload_route(State(state): State<Arc<AppState>>) -> Response {
    state.reload_cards();
    let loaded = state.cached_cards_len();
    json_response(StatusCode::OK, json!({"cards_loaded": loaded}))
}

async fn root_route(State(state): State<Arc<AppState>>, RawQuery(raw_qs): RawQuery) -> Response {
    let raw_qs = raw_qs.unwrap_or_default();
    let decoded_qs = percent_decode(&raw_qs);
    let named = parse_named_root_params(&raw_qs);
    let mut resolved: Option<ResolvedRootQuery> = None;

    // Normal named card/cc parameters always win when present.
    if let Some(card_raw) = named.chosen_card() {
        resolved = Some(ResolvedRootQuery {
            card: card_raw,
            proxy: named.proxy.clone(),
            site: named.site.clone(),
            max_price: named.max_price,
        });
    }

    // 1. Existing raw-pipe query form (skip when it is actually a named
    //    card/cc parameter so literal pipes in named values still work).
    if resolved.is_none() && !query_starts_with_named_card(&raw_qs) {
        let (card_raw, proxy_raw) = parse_autoshopify_query(&raw_qs);
        if let Some(card_raw) = card_raw {
            resolved = Some(ResolvedRootQuery {
                card: percent_decode(&card_raw),
                proxy: proxy_raw
                    .map(|p| percent_decode(&p))
                    .or_else(|| named.proxy.clone()),
                site: named.site.clone(),
                max_price: named.max_price,
            });
        }
    }

    // 2. Percent-decode the whole raw query and retry the raw-pipe parser
    //    (handles clients that URL-encode the pipe separators).
    if resolved.is_none()
        && !query_starts_with_named_card(&decoded_qs)
        && decoded_query_looks_raw_pipe(&decoded_qs)
    {
        let (card_raw, proxy_raw) = parse_autoshopify_query(&decoded_qs);
        if let Some(card_raw) = card_raw {
            resolved = Some(ResolvedRootQuery {
                card: card_raw,
                proxy: proxy_raw.or_else(|| named.proxy.clone()),
                site: named.site.clone(),
                max_price: named.max_price,
            });
        }
    }

    // 3. Order-independent fallback: find a raw-pipe card chunk anywhere in
    //    the decoded query and take proxy/site/max_price from named params.
    if resolved.is_none() {
        if let Some(card_raw) = find_raw_pipe_chunk(&decoded_qs) {
            resolved = Some(ResolvedRootQuery {
                card: card_raw,
                proxy: named.proxy.clone(),
                site: named.site.clone(),
                max_price: named.max_price,
            });
        }
    }

    if let Some(resolved) = resolved {
        return autoshopify_route(
            &state,
            &resolved.card,
            resolved.proxy.as_deref(),
            resolved.site.as_deref(),
            resolved.max_price,
        )
        .await;
    }
    json_response(
        StatusCode::OK,
        json!({
            "status": "online",
            "endpoints": {
                "/": "GET ?CARD|MM|YY|CVV&proxy=HOST:PORT:USER:PASS  (autoshopify-compat, bot.py default)",
                "/shopify": "GET ?site=site.com&cc=cc|mm|yy|cvv  (site optional)",
                "/shopify_v2": "GET ?site=site.com&cc=cc|mm|yy|cvv  (site optional)",
                "/check": "GET ?site=site.com&card=cc|mm|yy|cvv  (site optional)",
                "/sites": "GET  — current site list",
                "/sites/reload": "GET  — force-refresh from sites.txt",
                "/health": "GET",
                "/stats": "GET",
                "/docs": "Swagger UI"
            },
            "auth": "none",
            "captcha": "enabled"
        }),
    )
}

async fn docs_route() -> Html<&'static str> {
    Html(
        r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Shopify Validator — Docs</title></head>
<body>
<h1>Shopify Validator API v3.6.0</h1>
<p>No API key required on any endpoint.</p>
<ul>
<li><code>GET /?CARD|MM|YY|CVV&amp;proxy=HOST:PORT:USER:PASS</code> — autoshopify-compat</li>
<li><code>GET /shopify?site=site.com&amp;cc=cc|mm|yy|cvv&amp;proxy=...&amp;max_price=...</code></li>
<li><code>GET /shopify_v2?...</code></li>
<li><code>GET /check?site=site.com&amp;card=cc|mm|yy|cvv</code></li>
<li><code>GET /sites</code>, <code>GET /sites/reload</code></li>
<li><code>GET /health</code>, <code>GET /stats</code></li>
<li><code>POST /cache/clear</code>, <code>POST /reload</code></li>
</ul>
</body></html>"#,
    )
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::mirror_request())
        .allow_credentials(true)
        .allow_methods(AllowMethods::mirror_request())
        .allow_headers(AllowHeaders::mirror_request());
    Router::new()
        .route("/", get(root_route))
        .route("/shopify", get(shopify_route))
        .route("/shopify_v2", get(shopify_v2_route))
        .route("/check", get(check_route))
        .route("/sites", get(sites_route))
        .route("/sites/reload", get(sites_reload_route))
        .route("/health", get(health_route))
        .route("/stats", get(stats_route))
        .route("/cache/clear", post(cache_clear_route))
        .route("/reload", post(reload_route))
        .route("/docs", get(docs_route))
        .layer(cors)
        .with_state(state)
}
