//go:build !bogdanfinn && !heroku

package main

// transport_stdlib.go -- default build.
//
// The default build uses bogdanfinn/fhttp's net/http fork (same API surface as
// net/http, no TLS spoofing). This keeps `go build`/`go test ./...` dependency
// light and is enough to drive a checkout against cooperative stores.
//
// Build with `-tags bogdanfinn` to swap in transport_bogdanfinn.go and get a
// real Chrome/Firefox/Safari TLS + HTTP/2 fingerprint from tls-client.
//
// Honest boundary: header/UA rotation alone does not defeat JS challenges,
// CAPTCHA or hard IP reputation. This layer only fixes the network fingerprint.

import (
	utls "github.com/bogdanfinn/utls"
	"net/url"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
)

// transportBuild identifies the compiled transport for startup diagnostics.
const transportBuild = "stdlib-fhttp"

// newBrowserClient builds the default HTTP client. The TLS profile is accepted
// for signature parity with the bogdanfinn build but is not applied here.
//
// The supplied cookie jar is honoured so a proxy -> direct fallback keeps the
// same Shopify cart/session cookies. A missing jar gets a fresh stdJar.
func newBrowserClient(proxyURL string, _ profiles.ClientProfile, jar cookieJar, timeoutSeconds int) (browserClient, error) {
	if timeoutSeconds <= 0 {
		timeoutSeconds = 20
	}
	tr := &fhttp.Transport{
		Proxy:               proxyFunc(proxyURL),
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if cfg.TLSInsecure {
		tr.TLSClientConfig = &utls.Config{InsecureSkipVerify: true} // #nosec G402 -- opt-in via SHOPMOD_TLS_INSECURE
	}
	if jar == nil {
		jar = newStdJar()
	}
	c := &fhttp.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   time.Duration(timeoutSeconds) * time.Second,
	}
	return &stdBrowserClient{client: c, jar: jar}, nil
}

func proxyFunc(raw string) func(*fhttp.Request) (*url.URL, error) {
	if raw == "" {
		return nil
	}
	return func(*fhttp.Request) (*url.URL, error) { return url.Parse(raw) }
}

// stdBrowserClient adapts fhttp.Client + a cookie jar to browserClient.
type stdBrowserClient struct {
	client *fhttp.Client
	jar    cookieJar
}

func (c *stdBrowserClient) Do(req *fhttp.Request) (*fhttp.Response, error) {
	// fhttp.Client attaches the jar cookies and stores Set-Cookie responses;
	// the jar is per attempt, so no session state leaks between cards.
	return c.client.Do(req)
}

func (c *stdBrowserClient) GetCookies(u *url.URL) []*fhttp.Cookie { return c.jar.Cookies(u) }

func (c *stdBrowserClient) SetCookies(u *url.URL, cookies []*fhttp.Cookie) {
	c.jar.SetCookies(u, cookies)
}

func (c *stdBrowserClient) CloseIdleConnections() {
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
}

// stdJar is a minimal, race-safe, in-memory cookie jar keyed by host.
type stdJar struct {
	mu      sync.Mutex
	cookies map[string][]*fhttp.Cookie
}

func newStdJar() *stdJar { return &stdJar{cookies: map[string][]*fhttp.Cookie{}} }

func jarKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Hostname()
}

func (j *stdJar) Cookies(u *url.URL) []*fhttp.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	stored := j.cookies[jarKey(u)]
	out := make([]*fhttp.Cookie, 0, len(stored))
	now := time.Now()
	for _, c := range stored {
		if c.Expires.IsZero() || c.Expires.After(now) {
			out = append(out, c)
		}
	}
	return out
}

func (j *stdJar) SetCookies(u *url.URL, cookies []*fhttp.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	key := jarKey(u)
	cur := j.cookies[key]
	for _, nc := range cookies {
		replaced := false
		for i, old := range cur {
			if old.Name == nc.Name {
				cur[i] = nc
				replaced = true
				break
			}
		}
		if !replaced {
			cur = append(cur, nc)
		}
	}
	j.cookies[key] = cur
}

func newCookieJar() cookieJar { return newStdJar() }
