//go:build bogdanfinn || heroku

package main

// transport_bogdanfinn.go -- opt-in real TLS/HTTP2 fingerprinting.
//
// Build with:  go build -tags bogdanfinn
//
// Every attempt gets a client whose ClientHello / HTTP2 settings match the
// browser profile paired with the User-Agent in profiles.go, so UA, client
// hints and the TLS fingerprint agree.

import (
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// transportBuild identifies the compiled transport for startup diagnostics.
const transportBuild = "bogdanfinn-tls-client"

func newBrowserClient(proxyURL string, profile profiles.ClientProfile, jar cookieJar, timeoutSeconds int) (browserClient, error) {
	if timeoutSeconds <= 0 {
		timeoutSeconds = 20
	}
	opts := []tlsclient.HttpClientOption{
		tlsclient.WithTimeoutSeconds(timeoutSeconds),
		tlsclient.WithClientProfile(profile),
		tlsclient.WithCookieJar(jar),
	}
	if cfg.TLSInsecure {
		opts = append(opts, tlsclient.WithInsecureSkipVerify())
	}
	// Chromium permutes its TLS extension order on every connection; Safari and
	// Apple's network stack emit a fixed order. Shuffling a Safari ClientHello
	// produces an extension order no real Apple client ever sends, so the
	// randomization stays limited to Chromium profiles.
	if chromeLike(profile) {
		opts = append(opts, tlsclient.WithRandomTLSExtensionOrder())
	}
	if proxyURL != "" {
		opts = append(opts, tlsclient.WithProxyUrl(proxyURL))
	}
	return tlsclient.NewHttpClient(tlsclient.NewNoopLogger(), opts...)
}

func newCookieJar() cookieJar { return tlsclient.NewCookieJar() }
