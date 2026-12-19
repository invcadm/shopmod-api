//! Shopify Checkout Validator API — native Rust port of `ap.py`.
//!
//! Run with: `cargo run --release`
//! Configuration is read from the environment after loading `.env` via dotenvy.

mod captcha;
mod checkout;
mod config;
mod gql;
mod http;
mod logging;
mod models;
mod products;
mod routes;
mod state;
mod util;

use config::Config;
use state::AppState;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Equivalent to Python's load_dotenv() at import time.
    let _ = dotenvy::dotenv();

    let cfg = Config::from_env().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Configuration error: {}", e),
        )
    })?;
    let port = cfg.port;
    let sites_file = cfg.sites_file.clone();
    let pool_size = cfg.pool_size;
    let site_concurrency = cfg.site_concurrency;
    let workers = cfg.workers;
    let log_level = cfg.log_level.clone();

    let state = Arc::new(AppState::new(cfg));
    // Warm the site cache on boot, like the lifespan hook in ap.py.
    let sites = state.get_sites(false).await;

    println!("[API] Shopify Validator running -> http://0.0.0.0:{}", port);
    println!(
        "[API] Swagger docs             -> http://0.0.0.0:{}/docs",
        port
    );
    println!("[API] Auth                     -> NONE (open endpoints)");
    println!("[API] Sites source             -> {}", sites_file);
    println!("[API] Captcha solver           -> ENABLED (realapi.dev)");
    println!("[API] autoshopify route        -> GET /?CARD|MM|YY|CVV&proxy=HOST:PORT:USER:PASS");
    println!(
        "[WARN] shopify: Shopify Validator API started  pool={}/host  concurrency={}/site  sites={}  workers={}  log_level={}",
        pool_size,
        site_concurrency,
        sites.len(),
        workers,
        log_level
    );

    let app = routes::build_router(state);
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
