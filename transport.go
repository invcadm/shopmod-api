package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func buildProxyURL(proxyStr string) string {
	if proxyStr == "" {
		return ""
	}
	s := strings.TrimSpace(proxyStr)
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "socks") {
		return s
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return "http://" + s
	case 4:
		// host:port:user:pass. Credentials are URL-encoded, otherwise a
		// password containing '@', ':' or '/' corrupts the proxy URL and the
		// TLS client silently talks to the wrong host (or none).
		return "http://" + url.UserPassword(parts[2], parts[3]).String() + "@" + parts[0] + ":" + parts[1]
	case 3:
		return "http://" + s
	}
	return "http://" + s
}

// extractCheckoutSST extracts the Shopify checkout session token from the
// response headers or the checkout HTML. Used for the proxy -> direct retry
// when a proxy returns a challenge page without a token.
func extractCheckoutSST(resp *fhttp.Response, text, finalURL string) string {
	sst := resp.Header.Get("X-Checkout-One-Session-Token")
	if sst == "" {
		sst = resp.Header.Get("x-checkout-one-session-token")
	}
	for _, pair := range [][2]string{
		{`name="serialized-sessionToken" content="&quot;`, `&quot;`},
		{`name="serialized-sessionToken" content="`, `"`},
		{`"serializedSessionToken":"`, `"`},
		{`data-session-token="`, `"`},
		{`"sessionToken":"`, `"`},
		{"sessionToken&quot;:&quot;", "&quot;"},
		{`"token":"`, `"`},
		{`"checkoutToken":"`, `"`},
	} {
		if sst != "" {
			break
		}
		sst = extractBetween(text, pair[0], pair[1])
	}
	if sst == "" {
		if u, err := url.Parse(finalURL); err == nil {
			sst = u.Query().Get("token")
		}
	}
	return sst
}

func extractBetween(text, start, end string) string {
	idx := strings.Index(text, start)
	if idx == -1 {
		return ""
	}
	rest := text[idx+len(start):]
	idx2 := strings.Index(rest, end)
	if idx2 == -1 {
		return ""
	}
	return rest[:idx2]
}

func parseHostname(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Hostname()
}

// browserClient is the small HTTP surface the checkout flow needs. The
// stdlib build (default) implements it with fhttp's net/http fork, while the
// `bogdanfinn` build swaps in github.com/bogdanfinn/tls-client so the TLS and
// HTTP/2 fingerprint matches the selected browser profile.
type browserClient interface {
	Do(req *fhttp.Request) (*fhttp.Response, error)
	GetCookies(u *url.URL) []*fhttp.Cookie
	SetCookies(u *url.URL, cookies []*fhttp.Cookie)
}

// cookieJar is the per-attempt cookie store. Each checkout attempt gets its own
// jar: sharing one across attempts leaks Shopify cart/session state.
type cookieJar interface {
	Cookies(u *url.URL) []*fhttp.Cookie
	SetCookies(u *url.URL, cookies []*fhttp.Cookie)
}

// newTLSClientJar builds a client around an explicit cookie jar so callers can
// keep one session across several clients (proxy -> direct fallback). Losing
// the jar mid-flow drops the Shopify cart/session cookies and makes the
// checkout continue as an empty browser session.
func newTLSClientJar(proxyURL string, profile profiles.ClientProfile, jar cookieJar) (browserClient, error) {
	return newTLSClientJarTimeout(proxyURL, profile, jar, 20)
}

// newTLSClientJarTimeout is newTLSClientJar with an explicit total timeout, so
// the vault path can keep the longer budget its fallback always had.
//
// The client itself is built in transport_stdlib.go (default) or
// transport_bogdanfinn.go (`-tags bogdanfinn`); both honor cfg.TLSInsecure.
func newTLSClientJarTimeout(proxyURL string, profile profiles.ClientProfile, jar cookieJar, timeoutSeconds int) (browserClient, error) {
	return newBrowserClient(proxyURL, profile, jar, timeoutSeconds)
}

// errDirectDisabled is returned when a flow would silently fall back to the
// host's own IP but the operator disabled direct egress.
var errDirectDisabled = errors.New("direct egress disabled: set SHOPMOD_ALLOW_DIRECT=true to allow no-proxy requests")

// newFallbackClient builds a no-proxy client. Silent proxy -> direct fallback
// can burn the host IP's reputation, so it only happens when the operator
// explicitly opted in with SHOPMOD_ALLOW_DIRECT (legacy ALLOW_DIRECT).
func newFallbackClient(profile profiles.ClientProfile, jar cookieJar, timeoutSeconds int) (browserClient, error) {
	if !cfg.AllowDirect {
		return nil, errDirectDisabled
	}
	return newTLSClientJarTimeout("", profile, jar, timeoutSeconds)
}

// chromeLike reports whether the TLS profile belongs to the Chromium family.
func chromeLike(p profiles.ClientProfile) bool {
	return strings.HasPrefix(p.GetClientHelloId().Client, "Chrome")
}

// Wire header orders of a current Chromium build. fhttp writes the keys listed
// here first, in this order, and appends anything else alphabetically, so the
// lists only need the headers that identify a browser. Chrome puts the client
// hints before the User-Agent, which is the opposite of what a naive header
// map (user-agent first) looks like on the wire. accept-encoding and
// accept-language are deliberately not listed: fhttp appends them
// alphabetically after these, which is where Chrome sends them too.
var (
	orderXHR = []string{
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
		"sec-ch-ua-model", "sec-ch-ua-platform-version",
		"user-agent", "accept", "x-requested-with",
		"content-type", "origin",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
		"referer",
	}
	orderNav = []string{
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
		"sec-ch-ua-model", "sec-ch-ua-platform-version",
		"upgrade-insecure-requests", "user-agent", "accept",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
		"content-type", "origin", "referer",
	}
)

// highEntropyHintKeys are removed unless SHOPMOD_SEND_HIGH_ENTROPY_HINTS=true;
// real Chrome does not send them until an origin advertises Accept-CH.
var highEntropyHintKeys = []string{
	"sec-ch-ua-model", "sec-ch-ua-platform-version", "sec-ch-ua-full-version-list",
	"sec-ch-ua-arch", "sec-ch-ua-bitness", "sec-ch-ua-form-factors",
	"sec-ch-device-memory", "sec-ch-dpr", "sec-ch-viewport-width", "sec-ch-viewport-height",
	"device-memory", "dpr", "viewport-width",
}

func clearHighEntropyHints(h fhttp.Header) {
	for _, k := range highEntropyHintKeys {
		delete(h, k)
	}
}

// applyUA stamps the User-Agent and, only for Chromium profiles, the matching
// client hints. Safari/Firefox never send sec-ch-ua, so a Safari UA carrying
// Chrome hints (or a Chrome UA with no hints at all) is a contradiction that
// bot checks score as automated.
//
// Low-entropy hints are always sent for Chromium. High-entropy hints (model /
// platform-version) are only stamped when SHOPMOD_SEND_HIGH_ENTROPY_HINTS=true
// and the profile carries them; otherwise stale high-entropy keys are cleared.
func applyUA(h fhttp.Header, uap UAProfile) {
	h["user-agent"] = []string{uap.UA}
	// The profile's Accept/Accept-Language are only defaults: an explicit
	// caller value is never overridden.
	if uap.Accept != "" {
		if v, ok := h["accept"]; !ok || len(v) == 0 || v[0] == "" {
			h["accept"] = []string{uap.Accept}
		}
	}
	if uap.AcceptLanguage != "" {
		if v, ok := h["accept-language"]; !ok || len(v) == 0 || v[0] == "" {
			h["accept-language"] = []string{uap.AcceptLanguage}
		}
	}
	if uap.ChUA == "" {
		for _, k := range []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"} {
			delete(h, k)
		}
		clearHighEntropyHints(h)
		return
	}
	h["sec-ch-ua"] = []string{uap.ChUA}
	h["sec-ch-ua-mobile"] = []string{uap.ChMobile}
	h["sec-ch-ua-platform"] = []string{uap.ChPlatform}
	clearHighEntropyHints(h)
	if cfg.SendHighEntropy && uap.ChModel != "" && uap.ChPlatformVersion != "" {
		h["sec-ch-ua-model"] = []string{uap.ChModel}
		h["sec-ch-ua-platform-version"] = []string{uap.ChPlatformVersion}
	}
}

// applyUAHeadersMap is applyUA for the map[string]string header builders used
// by the GraphQL and PCI vault stages, so every stage shares one identity.
func applyUAHeadersMap(m map[string]string, uap UAProfile) {
	if m == nil {
		return
	}
	if uap.UA != "" {
		m["user-agent"] = uap.UA
	}
	if uap.AcceptLanguage != "" && strings.TrimSpace(m["accept-language"]) == "" {
		m["accept-language"] = uap.AcceptLanguage
	}
	if uap.ChUA == "" {
		for _, k := range []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"} {
			delete(m, k)
		}
		for _, k := range highEntropyHintKeys {
			delete(m, k)
		}
		return
	}
	m["sec-ch-ua"] = uap.ChUA
	m["sec-ch-ua-mobile"] = uap.ChMobile
	m["sec-ch-ua-platform"] = uap.ChPlatform
	for _, k := range highEntropyHintKeys {
		delete(m, k)
	}
	if cfg.SendHighEntropy && uap.ChModel != "" && uap.ChPlatformVersion != "" {
		m["sec-ch-ua-model"] = uap.ChModel
		m["sec-ch-ua-platform-version"] = uap.ChPlatformVersion
	}
}

// doGQLRequest sends a POST GraphQL request via the spoofed TLS client.
// Retries once on 429 / 503 with a short sleep. ctx is the card budget: when
// it is done the request is aborted and the retry is not started.
func doGQLRequest(ctx context.Context, client browserClient, gqlURL string, params map[string]string, headers map[string]string, body map[string]interface{}) (int, string, error) {
	bodyBytes, _ := json.Marshal(body)

	buildReq := func() (*fhttp.Request, error) {
		req, err := fhttp.NewRequest("POST", gqlURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		req = req.WithContext(ctx)
		req.Header = fhttp.Header{
			"content-type":       []string{"application/json"},
			"accept":             []string{"application/json, text/plain, */*"},
			fhttp.HeaderOrderKey: orderXHR,
		}
		// Assign lowercase keys directly (instead of Header.Set) so the wire
		// names stay lowercase like Chrome's, and so header-order lookups match
		// the lowercase order list above.
		for k, v := range headers {
			req.Header[strings.ToLower(k)] = []string{v}
		}
		if len(params) > 0 {
			q := req.URL.Query()
			for k, v := range params {
				q.Set(k, v)
			}
			req.URL.RawQuery = q.Encode()
		}
		return req, nil
	}

	doOnce := func() (int, string, string, error) {
		req, err := buildReq()
		if err != nil {
			return 0, "", "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", "", err
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(rb), resp.Header.Get("Retry-After"), nil
	}

	sc, txt, retryAfter, err := doOnce()
	if err == nil && (sc == 429 || sc == 503) {
		wait := 500 * time.Millisecond
		if secs, perr := strconv.Atoi(strings.TrimSpace(retryAfter)); perr == nil && secs > 0 {
			// Respect the server's Retry-After, but never blow the card budget.
			wait = time.Duration(secs) * time.Second
			if wait > 5*time.Second {
				wait = 5 * time.Second
			}
		}
		if !opsSleepCtx(ctx, wait) {
			return sc, txt, ctx.Err()
		}
		sc, txt, _, err = doOnce()
	}
	return sc, txt, err
}
