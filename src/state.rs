//! Process-level state: cards cache, sites TTL cache, product cache,
//! per-host semaphores and response stats.

use crate::config::Config;
use crate::logging::FileLogger;
use crate::models::Card;
use crate::util::{normalize_site, parse_card};
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug, Clone)]
pub struct CachedProducts {
    pub product: Option<Value>,
    pub candidates: Vec<Value>,
    pub err: Option<String>,
    pub ts: f64,
    #[allow(dead_code)]
    pub fallback: bool,
}

#[derive(Debug, Default)]
struct CardsCache {
    cards: Vec<Card>,
    loaded_at: f64,
}

#[derive(Debug, Default)]
struct SitesCache {
    sites: Vec<String>,
    loaded_at: f64,
}

/// Read `sites.txt`: one per line, `#` starts a comment, blanks skipped,
/// duplicates dropped, URLs normalized.
pub fn load_sites_from_file(path: &str) -> Vec<String> {
    if !std::path::Path::new(path).exists() {
        eprintln!("[WARN] shopify: [SITES] file not found: {}", path);
        return Vec::new();
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(ex) => {
            eprintln!("[WARN] shopify: [SITES] read failed: {}", ex);
            return Vec::new();
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    parse_sites_text(&text)
}

/// Read `cards.txt`: one `cc|mm|yy|cvv` (or `cc|mm|yyyy|cvv`) per line.
pub fn load_cards_from_file(path: &str) -> Vec<Card> {
    if !std::path::Path::new(path).exists() {
        return Vec::new();
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut cards = Vec::new();
    for line in text.lines() {
        if let Some(card) = parse_card(line.trim()) {
            cards.push(card);
        }
    }
    cards
}

/// Read `sites.txt`-style content directly (used by tests).
pub fn parse_sites_text(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let raw = line.split('#').next().unwrap_or("").trim();
        if raw.is_empty() {
            continue;
        }
        if let Some(n) = normalize_site(raw) {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

pub struct AppState {
    pub config: Arc<Config>,
    pub logger: FileLogger,
    site_semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
    pub product_cache: Mutex<HashMap<String, CachedProducts>>,
    cards_cache: Mutex<CardsCache>,
    sites_cache: Mutex<SitesCache>,
    sites_load_lock: AsyncMutex<()>,
    stats: Mutex<BTreeMap<String, u64>>,
}

impl AppState {
    pub fn new(config: Config) -> Self {
        let logger = FileLogger::new(config.log_file.clone());
        let state = Self {
            config: Arc::new(config),
            logger,
            site_semaphores: Mutex::new(HashMap::new()),
            product_cache: Mutex::new(HashMap::new()),
            cards_cache: Mutex::new(CardsCache::default()),
            sites_cache: Mutex::new(SitesCache::default()),
            sites_load_lock: AsyncMutex::new(()),
            stats: Mutex::new(BTreeMap::new()),
        };
        state.reload_cards();
        state
    }

    pub fn site_semaphore(&self, hostname: &str) -> Arc<Semaphore> {
        let mut map = self.site_semaphores.lock();
        map.entry(hostname.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.site_concurrency)))
            .clone()
    }

    // -- cards -------------------------------------------------------------

    pub fn reload_cards(&self) {
        let cards = load_cards_from_file(&self.config.cards_file);
        let mut cache = self.cards_cache.lock();
        cache.cards = cards;
        cache.loaded_at = unix_now();
    }

    /// Number of cards currently held in the cache (no reload).
    pub fn cached_cards_len(&self) -> usize {
        self.cards_cache.lock().cards.len()
    }

    /// Reload when empty or older than 120 seconds (matches `_get_cards`).
    pub fn get_cards(&self) -> Vec<Card> {
        let now = unix_now();
        {
            let cache = self.cards_cache.lock();
            if !cache.cards.is_empty() && (now - cache.loaded_at) <= 120.0 {
                return cache.cards.clone();
            }
        }
        self.reload_cards();
        self.cards_cache.lock().cards.clone()
    }

    // -- sites -------------------------------------------------------------

    pub async fn get_sites(&self, force: bool) -> Vec<String> {
        let _guard = self.sites_load_lock.lock().await;
        let now = unix_now();
        {
            let cache = self.sites_cache.lock();
            let fresh = (now - cache.loaded_at) < self.config.sites_cache_ttl;
            if !cache.sites.is_empty() && fresh && !force {
                return cache.sites.clone();
            }
        }
        let loaded = load_sites_from_file(&self.config.sites_file);
        let mut cache = self.sites_cache.lock();
        if !loaded.is_empty() {
            let count = loaded.len();
            cache.sites = loaded;
            cache.loaded_at = unix_now();
            eprintln!(
                "[WARN] shopify: [SITES] loaded {} sites from {}",
                count, self.config.sites_file
            );
        } else if cache.sites.is_empty() {
            eprintln!(
                "[WARN] shopify: [SITES] no sites available — {} empty or missing",
                self.config.sites_file
            );
        }
        cache.sites.clone()
    }

    pub fn sites_loaded_at(&self) -> f64 {
        self.sites_cache.lock().loaded_at
    }

    // -- stats -------------------------------------------------------------

    pub fn inc_stat(&self, key: &str) {
        let mut stats = self.stats.lock();
        *stats.entry(key.to_string()).or_insert(0) += 1;
    }

    pub fn stats_snapshot(&self) -> BTreeMap<String, u64> {
        self.stats.lock().clone()
    }
}
