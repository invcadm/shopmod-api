//! Environment configuration, mirroring the top of `ap.py`.
//!
//! `dotenvy::dotenv()` is equivalent to Python's `load_dotenv()`: it loads a
//! `.env` file from the current directory (or ancestors) without overriding
//! variables that are already set in the environment.

use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub workers: usize,
    pub cards_file: String,
    pub max_price: f64,
    pub site_concurrency: usize,
    pub pool_size: usize,
    pub pool_per_host: usize,
    /// Parsed for parity with ap.py; not applied to the HTTP client.
    #[allow(dead_code)]
    pub connect_timeout: f64,
    pub request_timeout: f64,
    pub cache_ttl: f64,
    pub log_level: String,
    pub log_file: String,
    pub sites_file: String,
    pub sites_cache_ttl: f64,
    pub captcha_api_key: String,
    pub captcha_api_base: String,
}

pub const DEFAULT_CAPTCHA_API_KEY: &str = "bDOZkp8UuJGeSaskIHj3_yo0yzR2iQqH";
pub const DEFAULT_CAPTCHA_API_BASE: &str = "https://api.realapi.dev";

fn env_string(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Parse a numeric env value; `None` (missing env) uses `default`, while an
/// invalid value returns an error like Python's `int(...)`/`float(...)`.
pub fn parse_numeric<T>(key: &str, raw: Option<&str>, default: T) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match raw {
        None => Ok(default),
        Some(v) => v.trim().parse::<T>().map_err(|e| {
            format!(
                "invalid literal for {} from {}={:?}: {}",
                std::any::type_name::<T>(),
                key,
                v,
                e
            )
        }),
    }
}

fn env_parse<T>(key: &str, default: T) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let raw = env::var(key).ok();
    parse_numeric(key, raw.as_deref(), default)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Ok(Self {
            port: env_parse("PORT", 25990u16)?,
            workers: env_parse("WORKERS", 1usize)?,
            cards_file: env_string("CARDS_FILE", "cards.txt"),
            max_price: env_parse("MAX_PRICE", 95.0f64)?,
            site_concurrency: env_parse("SITE_CONCURRENCY", 15usize)?,
            pool_size: env_parse("POOL_SIZE", 500usize)?,
            pool_per_host: env_parse("POOL_PER_HOST", 25usize)?,
            connect_timeout: env_parse("CONNECT_TIMEOUT", 8.0f64)?,
            request_timeout: env_parse("REQUEST_TIMEOUT", 35.0f64)?,
            cache_ttl: env_parse("CACHE_TTL", 300.0f64)?,
            log_level: env_string("LOG_LEVEL", "warning").to_uppercase(),
            log_file: env_string("LOG_FILE", "requests.txt"),
            sites_file: env_string("SITES_FILE", "sites.txt"),
            sites_cache_ttl: env_parse("SITES_CACHE_TTL", 300.0f64)?,
            captcha_api_key: env_string("CAPTCHA_API_KEY", DEFAULT_CAPTCHA_API_KEY),
            captcha_api_base: env_string("CAPTCHA_API_BASE", DEFAULT_CAPTCHA_API_BASE),
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 25990,
            workers: 1,
            cards_file: "cards.txt".to_string(),
            max_price: 95.0,
            site_concurrency: 15,
            pool_size: 500,
            pool_per_host: 25,
            connect_timeout: 8.0,
            request_timeout: 35.0,
            cache_ttl: 300.0,
            log_level: "WARNING".to_string(),
            log_file: "requests.txt".to_string(),
            sites_file: "sites.txt".to_string(),
            sites_cache_ttl: 300.0,
            captcha_api_key: DEFAULT_CAPTCHA_API_KEY.to_string(),
            captcha_api_base: DEFAULT_CAPTCHA_API_BASE.to_string(),
        }
    }
}
