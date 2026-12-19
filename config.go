package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"github.com/bogdanfinn/tls-client/profiles"
	"log"
	"math/rand"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// User-Agent profiles
// ---------------------------------------------------------------------------

// UAProfile pairs a browser's User-Agent with the client hints it actually
// sends and the TLS/HTTP2 profile of the same browser family+version. A UA and
// a TLS fingerprint that disagree are one of the strongest automated-traffic
// signals, so these fields are only ever assigned together.
type UAProfile struct {
	UA                string
	Accept            string // default Accept header for this browser, may be empty
	ChUA              string // empty = Safari/Firefox (no client hints)
	ChMobile          string
	ChPlatform        string
	TLS               profiles.ClientProfile
	AcceptLanguage    string
	ChModel           string // high-entropy hint, only sent when explicitly enabled
	ChPlatformVersion string // high-entropy hint, only sent when explicitly enabled
	SetID             string
}

// ---------------------------------------------------------------------------
// Runtime configuration
// ---------------------------------------------------------------------------

// runtimeConfig is the process-wide tuning read from the environment. All
// values have safe defaults so a typo never takes the API down.
type runtimeConfig struct {
	MaxRetries       int    // SHOPMOD_MAX_RETRIES (legacy MAX_RETRIES), default 2
	PCIMaxConcurrent int    // SHOPMOD_PCI_CONCURRENCY, default = max workers
	TLSInsecure      bool   // SHOPMOD_TLS_INSECURE, default false
	AllowDirect      bool   // SHOPMOD_ALLOW_DIRECT, default true (legacy behavior)
	SetsTTLSeconds   int    // SHOPMOD_SETS_TTL_SECONDS, default 300; 0 pins the process set
	SendHighEntropy  bool   // SHOPMOD_SEND_HIGH_ENTROPY_HINTS, default false (only after Accept-CH)
	RotateOnBlock    bool   // SHOPMOD_ROTATE_ON_BLOCK, default true: rotate set after captcha/checkpoint/login/429/401
	UAMode           string // SHOPMOD_UA_MODE: "sets" (default) | "classic" (old curated pool per card) | "legacy"
	DebugToken       string // SHOPMOD_DEBUG_TOKEN; empty disables /debug/device (404)
	DebugFull        bool   // SHOPMOD_DEBUG_FULL, include full set JSON in /debug/device
}

var cfg = loadRuntimeConfig()

// classicUAProfiles is the older API's curated per-card UA/TLS pool (desktop
// Chrome/Edge, Safari and iOS Safari). Kept selectable with
// SHOPMOD_UA_MODE=classic because it matched TLS profiles without the
// Android-mobile-UA/desktop-TLS mismatch of the device sets.
var classicUAProfiles = []UAProfile{
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", ChUA: `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, ChMobile: "?0", ChPlatform: `"macOS"`, TLS: profiles.Chrome_124},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", ChUA: `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, ChMobile: "?0", ChPlatform: `"macOS"`, TLS: profiles.Chrome_146},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0", ChUA: `"Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146"`, ChMobile: "?0", ChPlatform: `"macOS"`, TLS: profiles.Chrome_146},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", TLS: profiles.Safari_16_0},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15", TLS: profiles.Safari_16_0},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15", TLS: profiles.Safari_16_0},
	{UA: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", TLS: profiles.Safari_IOS_17_0},
	{UA: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1", TLS: profiles.Safari_IOS_17_0},
	{UA: "Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6.1 Mobile/15E148 Safari/604.1", TLS: profiles.Safari_IOS_16_0},
	{UA: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1", TLS: profiles.Safari_IOS_17_0},
	{UA: "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", TLS: profiles.Safari_IOS_17_0},
	{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", ChUA: `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, ChMobile: "?0", ChPlatform: `"Windows"`, TLS: profiles.Chrome_146},
	{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0", ChUA: `"Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146"`, ChMobile: "?0", ChPlatform: `"Windows"`, TLS: profiles.Chrome_146},
	{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", ChUA: `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, ChMobile: "?0", ChPlatform: `"Windows"`, TLS: profiles.Chrome_124},
}

func pickClassicUAProfile() UAProfile {
	return classicUAProfiles[rand.Intn(len(classicUAProfiles))]
}

func loadRuntimeConfig() runtimeConfig {
	return runtimeConfig{
		MaxRetries:       envIntAlias(2, "SHOPMOD_MAX_RETRIES", "MAX_RETRIES"),
		PCIMaxConcurrent: envIntAlias(0, "SHOPMOD_PCI_CONCURRENCY", "PCI_CONCURRENCY"),
		TLSInsecure:      envBoolAlias(false, "SHOPMOD_TLS_INSECURE", "TLS_INSECURE"),
		AllowDirect:      envBoolAlias(true, "SHOPMOD_ALLOW_DIRECT", "ALLOW_DIRECT"),
		SetsTTLSeconds:   envIntAlias(300, "SHOPMOD_SETS_TTL_SECONDS", "SHOPMOD_DEVICE_ROTATION_TTL_SECONDS"),
		SendHighEntropy:  envBoolAlias(false, "SHOPMOD_SEND_HIGH_ENTROPY_HINTS"),
		RotateOnBlock:    envBoolAlias(true, "SHOPMOD_ROTATE_ON_BLOCK"),
		UAMode:           envChoice("SHOPMOD_UA_MODE", "sets", "sets", "classic", "legacy"),
		DebugToken:       envRawAlias("SHOPMOD_DEBUG_TOKEN"),
		DebugFull:        envBoolAlias(false, "SHOPMOD_DEBUG_FULL"),
	}
}

// envRawAlias returns the first non-blank value among the given env names.
func envRawAlias(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// envIntAlias reads an integer from the first set env name, ignoring invalid
// or negative values.
func envIntAlias(def int, names ...string) int {
	raw := envRawAlias(names...)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return def
	}
	return v
}

// envBoolAlias reads a boolean from the first set env name.
func envBoolAlias(def bool, names ...string) bool {
	raw := strings.ToLower(envRawAlias(names...))
	switch raw {
	case "":
		return def
	case "0", "false", "no", "off", "disable", "disabled":
		return false
	default:
		return true
	}
}

// raiseNofileLimit is a no-op: the target platforms (Heroku/Linux containers)
// already allow well above maxWorkers descriptors. Hosts with a low default
// should raise RLIMIT_NOFILE in platform-specific code.
func raiseNofileLimit() {}

// ---------------------------------------------------------------------------
// External challenge integration
// ---------------------------------------------------------------------------

// ChallengeSolver is the optional integration point for external browser /
// CAPTCHA tooling. Plain HTTP headers cannot solve a JS challenge or a
// hCaptcha/reCAPTCHA, so a deployment that has a solver wires it in here; with
// no solver (the default) challenges are classified as CAPTCHA_REQUIRED /
// CHECKPOINT_DENIED instead of being retried blindly.
type ChallengeSolver interface {
	// CaptchaToken returns a solved token plus the provider and site key of
	// the challenge it belongs to.
	CaptchaToken(ctx context.Context, checkoutURL string) (token, provider, siteKey string, err error)
	// CheckpointData returns fresh checkpoint data for a CheckpointDenied
	// redirect (session rotation).
	CheckpointData(ctx context.Context, checkoutURL, redirectURL string) (string, error)
}

// ChallengeSolverHook is nil by default. Embedders may set it during startup.
var ChallengeSolverHook ChallengeSolver

// challengeCaptchaInput builds the GraphQL CaptchaInput when a solver is
// configured and returned a token. Returns nil otherwise, so the default build
// sends exactly the same payload as before.
func challengeCaptchaInput(ctx context.Context, checkoutURL string) map[string]interface{} {
	if ChallengeSolverHook == nil {
		return nil
	}
	token, provider, siteKey, err := ChallengeSolverHook.CaptchaToken(ctx, checkoutURL)
	if err != nil || strings.TrimSpace(token) == "" {
		return nil
	}
	in := map[string]interface{}{"token": token}
	if provider != "" {
		in["provider"] = provider
	}
	if siteKey != "" {
		in["sitekey"] = siteKey
	}
	return in
}

type Address struct {
	Address1    string
	City        string
	PostalCode  string
	ZoneCode    string
	CountryCode string
	Phone       string
}

// builtinAddressBook is the small multi-country seed set. Countries not
// covered by the US-only fixture file keep using these entries.
var builtinAddressBook = map[string][]Address{
	"US": {
		{"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
		{"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
		{"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
		{"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
		{"100 Main St", "Houston", "77002", "TX", "US", "7135550142"},
		{"3180 W Sahara Ave", "Las Vegas", "89102", "NV", "US", "7025550198"},
		{"700 N Brand Blvd", "Glendale", "91203", "CA", "US", "8185550173"},
		{"1600 Pennsylvania Ave", "Washington", "20500", "DC", "US", "2025550100"},
	},
	"CA": {
		{"88 Queen St W", "Toronto", "M5H 2M4", "ON", "CA", "4165550198"},
		{"1055 W Georgia St", "Vancouver", "V6E 3P3", "BC", "CA", "6045550100"},
		{"1000 De La Commune", "Montreal", "H2L 1X3", "QC", "CA", "5145550145"},
		{"10123 99 St NW", "Edmonton", "T5J 3H1", "AB", "CA", "7805550110"},
	},
	"GB": {
		{"221B Baker St", "London", "NW1 6XE", "ENG", "GB", "2079460123"},
		{"1 Piccadilly", "London", "W1J 0DA", "ENG", "GB", "2074990234"},
		{"30 St Mary Axe", "London", "EC3A 8BF", "ENG", "GB", "2070717234"},
		{"12 George St", "Edinburgh", "EH2 2PF", "SCT", "GB", "1315550102"},
		{"5 Park Place", "Cardiff", "CF10 3DP", "WLS", "GB", "2920550191"},
	},
	"AU": {
		{"1 Martin Place", "Sydney", "2000", "NSW", "AU", "291234567"},
		{"120 Collins St", "Melbourne", "3000", "VIC", "AU", "396541234"},
		{"45 Eagle St", "Brisbane", "4000", "QLD", "AU", "732210000"},
		{"250 St Georges Tce", "Perth", "6000", "WA", "AU", "893211234"},
	},
	"IN": {
		{"221B MG Road", "Mumbai", "400001", "MH", "IN", "2222625757"},
		{"15 Brigade Road", "Bangalore", "560001", "KA", "IN", "8022221000"},
		{"10 Connaught Place", "New Delhi", "110001", "DL", "IN", "1123341234"},
		{"32 Anna Salai", "Chennai", "600002", "TN", "IN", "4428415678"},
		{"1 Park St", "Kolkata", "700016", "WB", "IN", "3322001234"},
	},
	"AE": {
		{"Burj Khalifa Tower", "Dubai", "00000", "DU", "AE", "97143231234"},
		{"Al Maryah Island", "Abu Dhabi", "00000", "AZ", "AE", "97126969696"},
		{"Hamdan St 55", "Dubai", "00000", "DU", "AE", "97143551234"},
	},
	"HK": {
		{"88 Queensway", "Admiralty", "999077", "HK", "HK", "85228689111"},
		{"Nathan Road 100", "Kowloon", "999077", "KL", "HK", "85227216688"},
	},
	"CN": {
		{"8 Zhongguancun St", "Beijing", "100080", "11", "CN", "1062512345"},
		{"100 Century Ave", "Shanghai", "200120", "31", "CN", "2150504000"},
	},
	"CH": {
		{"Gotthardstrasse 17", "Zurich", "8002", "ZH", "CH", "442012000"},
		{"Rue du Rhone 48", "Geneva", "1204", "GE", "CH", "227083300"},
	},
	"DE": {
		{"Unter den Linden 77", "Berlin", "10117", "BE", "DE", "3020450"},
		{"Maximilianstr 5", "Munich", "80539", "BY", "DE", "8921230"},
		{"Kaiserstr 10", "Frankfurt", "60311", "HE", "DE", "6921230"},
	},
	"FR": {
		{"1 Ave des Champs-Elysees", "Paris", "75008", "IDF", "FR", "140695000"},
		{"20 Rue de la Paix", "Paris", "75002", "IDF", "FR", "142333333"},
		{"3 Quai Sarrail", "Lyon", "69006", "ARA", "FR", "472406040"},
	},
	"NL": {
		{"Dam 1", "Amsterdam", "1012 JS", "NH", "NL", "2055000200"},
		{"Binnenhof 1A", "The Hague", "2513 AA", "ZH", "NL", "703564434"},
	},
	"SG": {
		{"1 Raffles Place", "Singapore", "048616", "SG", "SG", "65350001"},
		{"8 Marina View", "Singapore", "018960", "SG", "SG", "65350002"},
	},
	"JP": {
		{"2-1 Marunouchi", "Tokyo", "100-0005", "13", "JP", "332138888"},
		{"1-chome Namba", "Osaka", "542-0076", "27", "JP", "662414101"},
	},
	"MX": {
		{"Paseo de la Reforma 505", "Mexico City", "06600", "CMX", "MX", "5555550100"},
		{"Av Constitucion 1065", "Monterrey", "64000", "NLE", "MX", "8183330100"},
	},
	"SE": {{"Drottninggatan 53", "Stockholm", "111 21", "AB", "SE", "86790000"}},
	"NO": {{"Karl Johans Gate 22", "Oslo", "0026", "03", "NO", "22341000"}},
	"DK": {{"Stroget 5", "Copenhagen", "1001", "84", "DK", "33150000"}},
	"NZ": {
		{"1 Queen St", "Auckland", "1010", "AUK", "NZ", "93090000"},
		{"148 Lambton Quay", "Wellington", "6011", "WGN", "NZ", "44990000"},
		{"75 Cashel St", "Christchurch", "8011", "CAN", "NZ", "33660000"},
		{"50 Princes St", "Dunedin", "9016", "OTA", "NZ", "34774000"},
	},
}

// addressBook is built from the embedded synthetic fixture file. It is only
// used to fill throwaway checkout proposals -- it is never persisted, never
// returned to callers and never mixed with real customer shipping data.
var addressBook, defaultAddresses = loadAddressFixtures()

//go:embed addresses.json
var addressFixtureJSON []byte

type fixtureAddress struct {
	Address1 string `json:"address1"`
	Address2 string `json:"address2"`
	City     string `json:"city"`
	Province string `json:"province"`
	Zip      string `json:"zip"`
	Country  string `json:"country"`
	Phone    string `json:"phone"`
}

// loadAddressFixtures parses, validates and deduplicates the synthetic address
// fixture set. Malformed records are dropped instead of panicking at startup,
// so a bad fixture can never take the API down.
func loadAddressFixtures() (map[string][]Address, []Address) {
	return parseAddressFixtures(addressFixtureJSON)
}

// parseAddressFixtures is the testable core of loadAddressFixtures.
func parseAddressFixtures(raw []byte) (map[string][]Address, []Address) {
	book := make(map[string][]Address, len(builtinAddressBook))
	for cc, addrs := range builtinAddressBook {
		book[cc] = append([]Address(nil), addrs...)
	}
	seen := map[string]bool{}
	var records []fixtureAddress
	if err := json.Unmarshal(raw, &records); err != nil {
		log.Printf("[config] addresses.json: %v (using built-in fallback)", err)
	}
	for _, r := range records {
		cc := strings.ToUpper(strings.TrimSpace(r.Country))
		line1 := strings.TrimSpace(r.Address1)
		city := strings.TrimSpace(r.City)
		zip := strings.TrimSpace(r.Zip)
		phone := strings.TrimSpace(r.Phone)
		if len(cc) != 2 || line1 == "" || city == "" || zip == "" || phone == "" {
			continue
		}
		key := cc + "|" + strings.ToLower(line1) + "|" + strings.ToLower(zip)
		if seen[key] {
			continue
		}
		seen[key] = true
		book[cc] = append(book[cc], Address{
			Address1:    line1,
			City:        city,
			PostalCode:  zip,
			ZoneCode:    strings.TrimSpace(r.Province),
			CountryCode: cc,
			Phone:       phone,
		})
	}
	fallback := []Address{
		{"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
		{"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
		{"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
		{"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
	}
	if len(book["US"]) > 0 {
		fallback = book["US"]
	}
	return book, fallback
}

var currencyToCountry = map[string]string{
	"USD": "US", "GBP": "GB", "CAD": "CA",
	"CHF": "CH", "AUD": "AU", "EUR": "DE",
	"JPY": "JP", "SGD": "SG", "CNY": "CN",
	"NZD": "NZ", "MXN": "MX", "SEK": "SE",
	"NOK": "NO", "DKK": "DK",
	"INR": "IN", "HKD": "HK", "AED": "AE",
}

// deliveryFallbackCC mirrors api.py's _FALLBACK_CC:
// when a site can't deliver to the detected country, try this fallback.
var deliveryFallbackCC = map[string]string{
	"NZ": "AU", "AU": "US", "GB": "US", "DE": "US",
	"FR": "US", "JP": "US", "IN": "US", "SG": "US",
	"HK": "US", "CN": "US", "AE": "US", "CA": "US",
	"SE": "US", "NO": "US", "DK": "US", "MX": "US",
	"CH": "US",
}

// UA profile: ua, sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, TLS profile.
//
// TLS MUST match the UA/sec-ch-ua browser and version: the JA3/JA4
// fingerprint of the TLS ClientHello is produced by this exact field, and a
// request claiming to be "Chrome/146" while handshaking with a Firefox or a
// two-year-stale Chrome ClientHello is one of the most reliable automated-
// traffic signals a fraud/WAF engine can key on. Every entry below is a
// browser+version pair that bogdanfinn/tls-client actually ships a matching
// profile for (see profiles.internal_browser_profiles.go /
// contributed_browser_profiles.go) - never add a UA string here without also
// picking its real TLS counterpart.
//
// Chrome for iOS (CriOS) is Apple-policy-mandated to use WebKit's own network
// stack, so its real TLS fingerprint is Safari's, not Chrome's.

// uaProfiles is loaded from the embedded user-agent.json (or SHOPMOD_UA_PATH
// when set), deduplicated and paired with a matching TLS profile.
var uaProfiles = loadUAProfiles()

//go:embed user-agent.json
var uaFixtureJSON []byte

type uaRecord struct {
	UserAgent string `json:"user_agent"`
	Accept    string `json:"accept"`
}

// loadUAProfiles parses the UA fixture, drops blanks/duplicates and binds every
// User-Agent to the TLS profile of the same browser family and major version.
func loadUAProfiles() []UAProfile {
	raw := uaFixtureJSON
	if path := strings.TrimSpace(os.Getenv("SHOPMOD_UA_PATH")); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			log.Printf("[config] SHOPMOD_UA_PATH=%s: %v (using embedded profiles)", path, err)
		} else {
			raw = b
		}
	}
	return parseUAProfiles(raw)
}

// parseUAProfiles is the testable core of loadUAProfiles.
func parseUAProfiles(raw []byte) []UAProfile {
	var records []uaRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		log.Printf("[config] user-agent.json: %v (using built-in profiles)", err)
		return builtinUAProfiles
	}
	out := make([]UAProfile, 0, len(records))
	seen := map[string]bool{}
	for _, r := range records {
		ua := strings.TrimSpace(r.UserAgent)
		acc := strings.TrimSpace(r.Accept)
		if ua == "" || seen[ua] {
			continue
		}
		seen[ua] = true
		p := profileForUA(ua)
		p.UA = ua
		if acc != "" {
			p.Accept = acc
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return builtinUAProfiles
	}
	log.Printf("[config] ua profiles: %d unique of %d", len(out), len(records))
	return out
}

// builtinUAProfiles is the small hand-written fallback used when the fixture
// file is missing or unreadable.
var builtinUAProfiles = []UAProfile{
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", ChUA: `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, ChMobile: "?0", ChPlatform: `"macOS"`, TLS: profiles.Chrome_124},
	{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", ChUA: `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, ChMobile: "?0", ChPlatform: `"Windows"`, TLS: profiles.Chrome_146},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", TLS: profiles.Safari_16_0},
	{UA: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", TLS: profiles.Safari_IOS_17_0},
	{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3; rv:135.0) Gecko/20100101 Firefox/135.0", TLS: profiles.Firefox_135},
}

// profileForUA maps a raw User-Agent to a matching TLS/HTTP2 profile and, for
// Chromium only, the client hints that browser would send. A Safari UA never
// gets sec-ch-ua: no Apple browser emits those headers.
func profileForUA(ua string) UAProfile {
	low := strings.ToLower(ua)
	major := uaMajor(ua)
	switch {
	case strings.Contains(low, "firefox/"):
		p := profiles.Firefox_120
		switch {
		case major >= 148:
			p = profiles.Firefox_148
		case major >= 147:
			p = profiles.Firefox_147
		case major >= 135:
			p = profiles.Firefox_135
		case major >= 133:
			p = profiles.Firefox_133
		}
		return UAProfile{TLS: p}
	case strings.Contains(low, "iphone"), strings.Contains(low, "ipad"):
		p := profiles.Safari_IOS_17_0
		switch {
		case major >= 26:
			p = profiles.Safari_IOS_26_0
		case major >= 18:
			p = profiles.Safari_IOS_18_5
		case major >= 17:
			p = profiles.Safari_IOS_17_0
		case major >= 16:
			p = profiles.Safari_IOS_16_0
		}
		return UAProfile{TLS: p}
	case strings.Contains(low, "chrome/") || strings.Contains(low, "chromium/") || strings.Contains(low, "edg/"):
		// Must be checked before "safari/": every Chrome UA also contains
		// "Safari/537.36" for legacy reasons.
		p := chromeProfile(major)
		plat := `"Windows"`
		mobile := "?0"
		switch {
		case strings.Contains(low, "macintosh"), strings.Contains(low, "mac os x"):
			plat = `"macOS"`
		case strings.Contains(low, "android"):
			plat = `"Android"`
			if strings.Contains(low, "mobile") {
				mobile = "?1"
			}
		case strings.Contains(low, "linux"):
			plat = `"Linux"`
		}
		brand := "Google Chrome"
		if strings.Contains(low, "edg/") {
			brand = "Microsoft Edge"
		}
		ch := `"Chromium";v="` + strconv.Itoa(major) + `", "` + brand + `";v="` + strconv.Itoa(major) + `", "Not-A.Brand";v="99"`
		return UAProfile{ChUA: ch, ChMobile: mobile, ChPlatform: plat, TLS: p}
	case strings.Contains(low, "safari/"):
		return UAProfile{TLS: profiles.Safari_16_0}
	}
	return UAProfile{TLS: profiles.Chrome_124}
}

// chromeProfile returns the newest shipped tls-client Chrome profile at or
// below the requested major version.
func chromeProfile(major int) profiles.ClientProfile {
	switch {
	case major >= 152:
		return profiles.Chrome_152
	case major >= 150:
		return profiles.Chrome_150
	case major >= 146:
		return profiles.Chrome_146
	case major >= 144:
		return profiles.Chrome_144
	case major >= 133:
		return profiles.Chrome_133
	case major >= 131:
		return profiles.Chrome_131
	case major >= 124:
		return profiles.Chrome_124
	}
	return profiles.Chrome_120
}

// uaMajor extracts the browser major version from a User-Agent string.
func uaMajor(ua string) int {
	for _, token := range []string{"Chrome/", "Chromium/", "Firefox/", "Edg/", "Version/", "CriOS/"} {
		if i := strings.Index(ua, token); i >= 0 {
			rest := ua[i+len(token):]
			j := 0
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			if j > 0 {
				n, _ := strconv.Atoi(rest[:j])
				return n
			}
		}
	}
	return 0
}

var (
	firstNames = []string{
		"James", "John", "Robert", "Michael", "William", "David", "Richard",
		"Joseph", "Thomas", "Charles", "Christopher", "Daniel", "Matthew",
		"Anthony", "Mark", "Donald", "Steven", "Paul", "Andrew", "Kenneth",
		"Joshua", "Kevin", "Brian", "George", "Timothy", "Ronald", "Edward",
		"Jason", "Jeffrey", "Ryan", "Jacob", "Gary", "Nicholas", "Eric",
		"Jonathan", "Stephen", "Larry", "Justin", "Scott", "Brandon",
		"Mary", "Patricia", "Jennifer", "Linda", "Barbara", "Susan", "Jessica",
		"Sarah", "Karen", "Lisa", "Nancy", "Betty", "Margaret", "Sandra",
		"Ashley", "Dorothy", "Kimberly", "Emily", "Donna", "Michelle", "Carol",
		"Amanda", "Melissa", "Deborah", "Stephanie", "Rebecca", "Sharon",
		"Laura", "Cynthia", "Kathleen", "Amy", "Angela", "Shirley", "Anna",
		"Brenda", "Pamela", "Emma", "Nicole", "Helen", "Samantha", "Katherine",
		"Christine", "Debra", "Rachel", "Carolyn", "Janet", "Catherine", "Maria",
	}
	lastNames = []string{
		"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
		"Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez",
		"Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
		"Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark",
		"Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King",
		"Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green",
		"Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
		"Carter", "Roberts", "Turner", "Phillips", "Evans", "Collins", "Stewart",
		"Morris", "Murphy", "Cook", "Rogers", "Gutierrez", "Ortiz", "Morgan",
		"Cooper", "Peterson", "Bailey", "Reed", "Kelly", "Howard", "Ramos",
		"Kim", "Cox", "Ward", "Richardson", "Watson", "Brooks", "Chavez",
		"Wood", "James", "Bennett", "Gray", "Mendoza", "Ruiz", "Hughes",
		"Price", "Butler", "Foster", "Bryant", "Alexander", "Russell", "Griffin",
		"Diaz", "Hayes", "Myers", "Ford", "Hamilton", "Graham", "Sullivan",
	}
	emailDomains = []string{
		"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
		"icloud.com", "me.com", "mac.com",
		"protonmail.com", "pm.me",
		"aol.com", "live.com", "msn.com",
	}
	acceptLangs = []string{
		"en-US,en;q=0.9",
		"en-GB,en;q=0.9,en-US;q=0.8",
		"en-US,en;q=0.8,en-GB;q=0.6",
	}
)

func pickUAProfile() UAProfile { return uaProfiles[rand.Intn(len(uaProfiles))] }

// envEnabled reads a boolean env flag, falling back to def when the variable
// is unset or blank. Flips are read per card, so an A/B can be started or
// stopped on a running instance without a redeploy.
func envEnabled(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "":
		return def
	case "0", "false", "no", "off", "disable", "disabled":
		return false
	}
	return true
}

// envChoice reads a string env flag and returns def unless the value is one of
// the accepted options (case insensitive).
func envChoice(name, def string, allowed ...string) string {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	if v == "" {
		return def
	}
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

func pickAddr(rawURL string) Address {
	u, err := url.Parse(rawURL)
	tld := ""
	if err == nil {
		parts := strings.Split(u.Hostname(), ".")
		if len(parts) > 0 {
			tld = strings.ToUpper(parts[len(parts)-1])
		}
	}
	if addrs, ok := addressBook[tld]; ok {
		return addrs[rand.Intn(len(addrs))]
	}
	return defaultAddresses[rand.Intn(len(defaultAddresses))]
}

func pickAddrByCountry(cc string) Address {
	if addrs, ok := addressBook[strings.ToUpper(cc)]; ok {
		return addrs[rand.Intn(len(addrs))]
	}
	return defaultAddresses[rand.Intn(len(defaultAddresses))]
}

func randomName() (string, string) {
	return firstNames[rand.Intn(len(firstNames))], lastNames[rand.Intn(len(lastNames))]
}

func generateEmail(first, last string) string {
	n := rand.Intn(999) + 1
	variants := []string{
		strings.ToLower(first) + "." + strings.ToLower(last),
		strings.ToLower(first) + strings.ToLower(last),
		strings.ToLower(first) + strings.ToLower(last) + strconv.Itoa(n),
		strings.ToLower(string(first[0])) + strings.ToLower(last),
		strings.ToLower(string(first[0])) + strings.ToLower(last) + strconv.Itoa(n),
		strings.ToLower(first) + "_" + strings.ToLower(last),
		strings.ToLower(last) + "." + strings.ToLower(first),
	}
	return variants[rand.Intn(len(variants))] + "@" + emailDomains[rand.Intn(len(emailDomains))]
}
