//! Static data and shared value types ported from `ap.py`.

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Known card responses (site is live / verdict came from the gateway).
pub const KNOWN_CARD_RESPONSES: &[&str] = &[
    "ORDER_PLACED",
    "INSUFFICIENT_FUNDS",
    "INVALID_CVC",
    "3DS_REQUIRED",
    "OTP_REQUIRED",
    "INCORRECT_ZIP",
    "CARD_DECLINED",
    "EXPIRED_CARD",
    "INVALID_CARD",
    "FRAUD_SUSPECTED",
    "DECISION_RULE_BLOCK",
    "DO_NOT_HONOR",
    "PROCESSING_ERROR",
    "GENERIC_DECLINE",
    "AMOUNT_TOO_SMALL",
    "INCORRECT_NUMBER",
    "PICK_UP_CARD",
    "TEST_MODE_LIVE_CARD",
    "INVALID_PURCHASE_TYPE",
    "INVALID_PAYMENT_METHOD",
    "STOLEN_CARD",
    "LOST_CARD",
    "RESTRICTED_CARD",
];

/// Valid gateway response codes (site is live) for the `/check` `valid` field.
pub const LIVE_RESPONSES: &[&str] = &[
    "ORDER_PLACED",
    "3DS_REQUIRED",
    "INSUFFICIENT_FUNDS",
    "INVALID_CVC",
    "INCORRECT_ZIP",
    "CARD_DECLINED",
    "EXPIRED_CARD",
    "INVALID_CARD",
];

pub const AUTOSHOPIFY_CHARGED: &[&str] = &["ORDER_PLACED"];
pub const AUTOSHOPIFY_APPROVED: &[&str] = &[
    "INSUFFICIENT_FUNDS",
    "INVALID_CVC",
    "3DS_REQUIRED",
    "INCORRECT_ZIP",
    "OTP_REQUIRED",
];
pub const AUTOSHOPIFY_DEAD: &[&str] = &["CARD_DECLINED", "EXPIRED_CARD", "INVALID_CARD"];

/// Non-card verdicts mapped to retry-friendly phrases the bot recognizes.
pub fn retry_phrase(code: &str) -> Option<&'static str> {
    Some(match code {
        "NO_PRODUCT" => "merchant out of stock — site skip",
        "NO_SITES" => "site error — no sites",
        "SITE_ERROR" => "site error — change proxy",
        "PROXY_ERROR" => "proxy error — change proxy",
        "TIMEOUT" => "timeout — retry",
        "THROTTLED" => "throttled — retry",
        "SESSION_EXPIRED" => "session expired — retry",
        "CART_FAILED" => "cart failed — retry",
        "NO_SESSION_TOKEN" => "no session token — retry",
        "NO_ATTEMPT_TOKEN" => "no attempt token — retry",
        "TOKENIZATION_FAILED" => "vault error — retry",
        "GRAPHQL_ERROR" => "site error — retry",
        "CHECKPOINTDENIED" => "checkpoint denied — change proxy or site",
        "NEGOTIATE_FAILED" => "negotiate failed — retry",
        "NO_SELLER_PROPOSAL" => "site error — retry",
        "NO_SHOPIFY_PAYMENTS_GATEWAY" => "site error — no valid payment method",
        "SKIPPED_PRICE_TOO_HIGH" => "site error — retry",
        "NO_PAYMENT_REQUIRED" => "site error — retry",
        "SUBMIT_FAILED" => "submit failed — retry",
        "ORDER_CREATION_FAILED" => "site error — retry",
        "CAPTCHA_REQUIRED" => "captcha — change proxy",
        "SITE_REQUIRES_LOGIN" => "site requires login",
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub cc: String,
    pub month: String,
    pub year: String,
    pub cvv: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub address1: &'static str,
    pub city: &'static str,
    pub postal_code: &'static str,
    pub zone_code: &'static str,
    pub country_code: &'static str,
    pub phone: &'static str,
}

pub static C2C: Lazy<HashMap<&'static str, &'static str>> = Lazy::new(|| {
    HashMap::from([
        ("USD", "US"),
        ("CAD", "CA"),
        ("INR", "IN"),
        ("AED", "AE"),
        ("HKD", "HK"),
        ("GBP", "GB"),
        ("CHF", "CH"),
        ("AUD", "AU"),
        ("EUR", "DE"),
        ("NZD", "NZ"),
        ("SGD", "SG"),
        ("MYR", "MY"),
        ("PHP", "PH"),
        ("THB", "TH"),
        ("ZAR", "ZA"),
        ("BRL", "BR"),
        ("MXN", "MX"),
        ("SEK", "SE"),
        ("NOK", "NO"),
        ("DKK", "DK"),
        ("JPY", "JP"),
        ("KRW", "KR"),
    ])
});

const US_ADDRESSES: &[Address] = &[
    Address {
        address1: "350 Fifth Ave",
        city: "New York",
        postal_code: "10118",
        zone_code: "NY",
        country_code: "US",
        phone: "2125550100",
    },
    Address {
        address1: "233 S Wacker Dr",
        city: "Chicago",
        postal_code: "60606",
        zone_code: "IL",
        country_code: "US",
        phone: "3125550147",
    },
    Address {
        address1: "1 Apple Park Way",
        city: "Cupertino",
        postal_code: "95014",
        zone_code: "CA",
        country_code: "US",
        phone: "4085550100",
    },
    Address {
        address1: "888 Brickell Ave",
        city: "Miami",
        postal_code: "33131",
        zone_code: "FL",
        country_code: "US",
        phone: "3055550189",
    },
    Address {
        address1: "100 Main St",
        city: "Houston",
        postal_code: "77002",
        zone_code: "TX",
        country_code: "US",
        phone: "7135550142",
    },
    Address {
        address1: "3180 W Sahara Ave",
        city: "Las Vegas",
        postal_code: "89102",
        zone_code: "NV",
        country_code: "US",
        phone: "7025550198",
    },
    Address {
        address1: "700 N Brand Blvd",
        city: "Glendale",
        postal_code: "91203",
        zone_code: "CA",
        country_code: "US",
        phone: "8185550173",
    },
    Address {
        address1: "1600 Pennsylvania Ave",
        city: "Washington",
        postal_code: "20500",
        zone_code: "DC",
        country_code: "US",
        phone: "2025550100",
    },
];

const DEFAULT_ADDRESSES: &[Address] = &[
    Address {
        address1: "350 Fifth Ave",
        city: "New York",
        postal_code: "10118",
        zone_code: "NY",
        country_code: "US",
        phone: "2125550100",
    },
    Address {
        address1: "233 S Wacker Dr",
        city: "Chicago",
        postal_code: "60606",
        zone_code: "IL",
        country_code: "US",
        phone: "3125550147",
    },
    Address {
        address1: "1 Apple Park Way",
        city: "Cupertino",
        postal_code: "95014",
        zone_code: "CA",
        country_code: "US",
        phone: "4085550100",
    },
];

pub fn address_book(country: &str) -> Option<&'static [Address]> {
    match country {
        "US" => Some(US_ADDRESSES),
        "DEFAULT" => Some(DEFAULT_ADDRESSES),
        _ => None,
    }
}

pub const FIRST_NAMES: &[&str] = &[
    "James",
    "John",
    "Robert",
    "Michael",
    "William",
    "David",
    "Richard",
    "Joseph",
    "Thomas",
    "Mary",
    "Patricia",
    "Jennifer",
    "Linda",
    "Barbara",
    "Susan",
    "Jessica",
    "Sarah",
    "Karen",
    "Emily",
    "Ashley",
    "Daniel",
    "Matthew",
    "Andrew",
    "Joshua",
    "Christopher",
    "Ryan",
    "Tyler",
];

pub const LAST_NAMES: &[&str] = &[
    "Smith",
    "Johnson",
    "Williams",
    "Brown",
    "Jones",
    "Garcia",
    "Miller",
    "Davis",
    "Rodriguez",
    "Martinez",
    "Hernandez",
    "Wilson",
    "Anderson",
    "Thomas",
    "Taylor",
    "Moore",
    "Jackson",
    "Lee",
    "White",
    "Harris",
    "Martin",
    "Thompson",
    "Turner",
    "Mitchell",
    "Campbell",
    "Roberts",
    "Evans",
];

pub const EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "protonmail.com",
    "icloud.com",
    "hotmail.com",
    "live.com",
    "mail.com",
    "aol.com",
];

pub const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.93 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.85 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.93 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.85 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.93 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0",
];
