//! Product fetching (`/products.json` with sitemap fallback), TTL cache and
//! variant selection helpers, ported from `_fetch_products` in `ap.py`.

use crate::http::{build_client, build_headers, send_logged};
use crate::state::{unix_now, AppState, CachedProducts};
use crate::util::{netloc_of, parse_proxy, py_str, py_truthy};
use once_cell::sync::Lazy;
use quick_xml::events::Event;
use quick_xml::Reader;
use rand::seq::SliceRandom;
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Value};

static SITEMAP_VARIANT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#""id":(\d+).*?"inStock":true.*?,"price":([\d.]+)"#)
        .expect("valid sitemap variant regex")
});

#[derive(Debug, Default)]
pub struct Collected {
    pub any_variant: Vec<Value>,
    pub candidates: Vec<Value>,
    pub best: Option<Value>,
    pub cheapest_any: Option<Value>,
}

/// Extract direct-child `<url><loc>...</loc></url>` entries from sitemap XML.
pub fn extract_sitemap_urls(xml: &[u8]) -> Vec<String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut depth: i32 = 0;
    let mut in_url = false;
    let mut in_loc = false;
    let mut loc_buf = String::new();
    let mut urls: Vec<String> = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                depth += 1;
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or("");
                if depth == 2 && local.ends_with("url") {
                    in_url = true;
                } else if depth == 3 && in_url && local.ends_with("loc") {
                    in_loc = true;
                    loc_buf.clear();
                }
            }
            Ok(Event::Text(e)) if in_loc => {
                if let Ok(t) = e.unescape() {
                    loc_buf.push_str(&t);
                }
            }
            Ok(Event::CData(e)) if in_loc => {
                loc_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or("");
                if in_loc && depth == 3 && local.ends_with("loc") {
                    urls.push(std::mem::take(&mut loc_buf));
                    in_loc = false;
                } else if in_url && depth == 2 && local.ends_with("url") {
                    in_url = false;
                }
                depth -= 1;
            }
            Ok(Event::Eof) => break,
            Err(_) => return Vec::new(),
            _ => {}
        }
        buf.clear();
    }
    urls
}

/// Scan product page HTML for `"id":<digits> ... "inStock":true ... "price":<num>`.
pub fn scan_sitemap_product_text(text: &str, base_url: &str) -> Vec<Value> {
    let mut entries = Vec::new();
    for caps in SITEMAP_VARIANT_RE.captures_iter(text) {
        let variant_id = match caps.get(1) {
            Some(m) => m.as_str(),
            None => continue,
        };
        let price = match caps.get(2).and_then(|m| m.as_str().parse::<f64>().ok()) {
            Some(p) => p,
            None => continue,
        };
        if !price.is_finite() || price <= 0.0 {
            continue;
        }
        entries.push(json!({
            "site": base_url,
            "price": format!("{:.2}", price),
            "price_f": price,
            "variant_id": variant_id,
            "title": "Product",
            "handle": "",
        }));
    }
    entries
}

/// Collect variants from a `/products.json` `products` array.
pub fn collect_product_variants(
    products: &[Value],
    base_url: &str,
    max_price: f64,
) -> Result<Collected, String> {
    let mut out = Collected::default();
    let mut best_price = f64::INFINITY;
    let mut cheapest_any_price = f64::INFINITY;

    for product in products {
        let variants = match product.get("variants").and_then(|v| v.as_array()) {
            Some(v) if !v.is_empty() => v,
            _ => continue,
        };
        for variant in variants {
            // Python: avail = variant.get("available", True); if avail is False: continue
            if matches!(variant.get("available"), Some(Value::Bool(false))) {
                continue;
            }
            // Python: raw_price = variant.get("price") or "0"
            let raw_price = variant.get("price").filter(|v| py_truthy(v));
            let price = match raw_price {
                None => Some(0.0),
                Some(Value::String(s)) => s.replace(',', "").trim().parse::<f64>().ok(),
                Some(Value::Number(n)) => n.as_f64(),
                Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
                Some(_) => None,
            };
            let price = match price {
                Some(p) if p.is_finite() => p,
                _ => continue,
            };
            if price <= 0.0 {
                continue;
            }
            let variant_id_val = match variant.get("id") {
                Some(v) => v.clone(),
                None => return Err("'id'".to_string()),
            };
            let title = product
                .get("title")
                .cloned()
                .unwrap_or_else(|| Value::String("Product".to_string()));
            let handle = product
                .get("handle")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new()));

            let entry = json!({
                "site": base_url,
                "price": format!("{:.2}", price),
                "price_f": price,
                "variant_id": py_str(&variant_id_val),
                "title": title,
                "handle": handle,
            });

            if price < cheapest_any_price {
                cheapest_any_price = price;
                out.cheapest_any = Some(entry.clone());
            }
            out.any_variant.push(entry.clone());

            if price <= max_price {
                out.candidates.push(entry.clone());
                if price < best_price {
                    best_price = price;
                    out.best = Some(entry);
                }
            }
        }
    }
    Ok(out)
}

fn cache_put(
    state: &AppState,
    hostname: &str,
    product: Option<Value>,
    candidates: Vec<Value>,
    err: Option<String>,
    ts: f64,
    fallback: bool,
) {
    state.product_cache.lock().insert(
        hostname.to_string(),
        CachedProducts {
            product,
            candidates,
            err,
            ts,
            fallback,
        },
    );
}

/// Fetch products for `base_url` with TTL cache, `/products.json` first and
/// `sitemap_products_1.xml` fallback. Returns `(best, candidates, err)`.
pub async fn fetch_products(
    state: &AppState,
    base_url: &str,
    proxy_str: Option<&str>,
) -> (Option<Value>, Vec<Value>, Option<String>) {
    let base_url = if base_url.starts_with("http") {
        base_url.to_string()
    } else {
        format!("https://{}", base_url)
    };
    let hostname = netloc_of(&base_url);
    let now = unix_now();

    {
        let cache = state.product_cache.lock();
        if let Some(cached) = cache.get(&hostname) {
            if (now - cached.ts) < state.config.cache_ttl {
                return (
                    cached.product.clone(),
                    cached.candidates.clone(),
                    cached.err.clone(),
                );
            }
        }
    }

    let cfg = &state.config;
    let max_price = cfg.max_price;
    let proxy_url = parse_proxy(proxy_str);
    let client = match build_client(cfg, proxy_url.as_deref(), false) {
        Ok(c) => c,
        Err(e) => return (None, Vec::new(), Some(e)),
    };
    let logger = &state.logger;

    // 1. /products.json (two URL variants)
    let mut all_variants: Vec<Value> = Vec::new();
    let urls_to_try = [
        format!(
            "{}/products.json?limit=250&sort_by=price-ascending",
            base_url
        ),
        format!("{}/products.json?limit=250", base_url),
    ];
    for url in &urls_to_try {
        match send_logged(
            logger,
            &client,
            Method::GET,
            url,
            build_headers(&[]),
            None,
            None,
            None,
            "",
        )
        .await
        {
            Ok(resp) => {
                if resp.status == 200 {
                    match resp.json() {
                        Ok(data) => {
                            if let Some(products) = data.get("products").and_then(|v| v.as_array())
                            {
                                if !products.is_empty() {
                                    all_variants = products.clone();
                                    break;
                                }
                            }
                        }
                        Err(_) => continue,
                    }
                } else if resp.status == 429 || resp.status == 430 {
                    let err = "THROTTLED".to_string();
                    cache_put(
                        state,
                        &hostname,
                        None,
                        Vec::new(),
                        Some(err.clone()),
                        now,
                        false,
                    );
                    return (None, Vec::new(), Some(err));
                }
            }
            Err(_) => continue,
        }
    }

    let mut candidates: Vec<Value> = Vec::new();
    let mut any_variant: Vec<Value> = Vec::new();
    let mut best: Option<Value> = None;
    let mut best_price = f64::INFINITY;
    let mut cheapest_any: Option<Value> = None;
    let mut cheapest_any_price = f64::INFINITY;

    if all_variants.is_empty() {
        // 2. Sitemap fallback
        let sitemap_url = format!("{}/sitemap_products_1.xml", base_url);
        if let Ok(smap_resp) = send_logged(
            logger,
            &client,
            Method::GET,
            &sitemap_url,
            build_headers(&[]),
            None,
            None,
            None,
            "",
        )
        .await
        {
            if smap_resp.status == 200 {
                let urls = extract_sitemap_urls(&smap_resp.body);
                if !urls.is_empty() {
                    let sample_urls: Vec<String> = {
                        // Keep the !Send ThreadRng scoped so it is not held
                        // across the request awaits below.
                        let mut rng = rand::thread_rng();
                        let sample_count = 25.min(urls.len());
                        urls.choose_multiple(&mut rng, sample_count)
                            .cloned()
                            .collect()
                    };
                    for purl in sample_urls {
                        let p_resp = match send_logged(
                            logger,
                            &client,
                            Method::GET,
                            &purl,
                            build_headers(&[]),
                            None,
                            None,
                            None,
                            "",
                        )
                        .await
                        {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        let entries = scan_sitemap_product_text(&p_resp.text, &base_url);
                        for entry in entries {
                            let price =
                                entry.get("price_f").and_then(|v| v.as_f64()).unwrap_or(0.0);
                            any_variant.push(entry.clone());
                            if price < cheapest_any_price {
                                cheapest_any_price = price;
                                cheapest_any = Some(entry.clone());
                            }
                            if price <= max_price {
                                candidates.push(entry.clone());
                                if price < best_price {
                                    best_price = price;
                                    best = Some(entry);
                                }
                            }
                        }
                    }
                }
            }
        }

        if any_variant.is_empty() {
            let err = "No products found".to_string();
            cache_put(
                state,
                &hostname,
                None,
                Vec::new(),
                Some(err.clone()),
                now,
                false,
            );
            return (None, Vec::new(), Some(err));
        }
    } else {
        match collect_product_variants(&all_variants, &base_url, max_price) {
            Ok(collected) => {
                any_variant = collected.any_variant;
                candidates = collected.candidates;
                best = collected.best;
                cheapest_any = collected.cheapest_any;
                // Recompute prices for the fallback check/logging comparisons.
                cheapest_any_price = cheapest_any
                    .as_ref()
                    .and_then(|v| v.get("price_f"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(f64::INFINITY);
                best_price = best
                    .as_ref()
                    .and_then(|v| v.get("price_f"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(f64::INFINITY);
            }
            Err(e) => return (None, Vec::new(), Some(e)),
        }
    }
    let _ = (best_price, any_variant);

    let mut fallback_used = false;
    if candidates.is_empty() {
        if let Some(cheapest) = cheapest_any {
            candidates = vec![cheapest.clone()];
            best = Some(cheapest);
            fallback_used = true;
            eprintln!(
                "[WARN] shopify: [API] No variant under ${:.2} on {} — falling back to cheapest (${:.2})",
                max_price, hostname, cheapest_any_price
            );
        }
    }

    let best = match best {
        Some(b) => b,
        None => {
            let err = format!("No products under ${:.2} and no alternatives", max_price);
            cache_put(
                state,
                &hostname,
                None,
                Vec::new(),
                Some(err.clone()),
                now,
                false,
            );
            return (None, Vec::new(), Some(err));
        }
    };

    cache_put(
        state,
        &hostname,
        Some(best.clone()),
        candidates.clone(),
        None,
        now,
        fallback_used,
    );
    (Some(best), candidates, None)
}
