package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestProxyCooldownIsolatesRotatingCredentials(t *testing.T) {
	a := "http://user:session-a@proxy.example.test:8080"
	b := "http://user:session-b@proxy.example.test:8080"
	if proxyKey(a) == proxyKey(b) {
		t.Fatal("rotating proxy passwords share a cooldown key")
	}
	markProxyBadFor(a, time.Minute)
	if !proxyBad(a) {
		t.Fatal("failed proxy URL must be in cooldown")
	}
	if proxyBad(b) {
		t.Fatal("cooldown leaked to another rotation of the same proxy account")
	}
}

func TestStoreTimeoutDoesNotPoisonProxy(t *testing.T) {
	proxy := "http://user:session-timeout@proxy.example.test:8080"
	markProxyBadIfFault(proxy, errors.New("net/http: timeout awaiting response headers"))
	if proxyBad(proxy) {
		t.Fatal("generic store response timeout must not poison the proxy")
	}
}

func TestProxyConnectTimeoutMarksCooldown(t *testing.T) {
	proxy := "http://user:session-connect@proxy.example.test:8080"
	markProxyBadIfFault(proxy, errors.New("proxyconnect tcp: dial tcp 203.0.113.1:8080: i/o timeout"))
	if !proxyBad(proxy) {
		t.Fatal("proxy connect timeout must cool down the proxy")
	}
	if d := proxyFaultTTL(errors.New("HTTP 407 Proxy Authentication Required")); d <= 0 || d > 2*time.Minute {
		t.Fatalf("407 cooldown = %s, want >0 and <=2m", d)
	}
	if d := proxyFaultTTL(errors.New("dial tcp 203.0.113.1:8080: i/o timeout")); d <= 0 || d > 30*time.Second {
		t.Fatalf("transient timeout cooldown = %s, want >0 and <=30s", d)
	}
}

func TestProxyErrTextRedactsCredentials(t *testing.T) {
	proxy := "http://secretuser:secretpass@proxy.example.test:8080"
	got := proxyErrText(proxy, errors.New("dial "+proxy+": i/o timeout"))
	if got == "" || containsAny(got, "secretuser", "secretpass") {
		t.Fatalf("proxy error text leaked credentials: %q", got)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
