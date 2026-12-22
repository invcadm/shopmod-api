package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
)

func TestCartAddBodyConfirmed(t *testing.T) {
	cases := []struct {
		name string
		body string
		vid  string
		want bool
	}{
		{"single item", `{"id":123,"quantity":1}`, "123", true},
		{"items array", `{"items":[{"id":123,"quantity":1}]}`, "123", true},
		{"string id", `{"items":[{"variant_id":"123"}]}`, "123", true},
		{"wrong variant", `{"items":[{"id":999,"quantity":1}]}`, "123", false},
		{"html 200", `<html><body>challenge</body></html>`, "123", false},
		{"empty", ``, "123", false},
	}
	for _, tc := range cases {
		if got := cartAddBodyConfirmed([]byte(tc.body), tc.vid); got != tc.want {
			t.Errorf("%s: cartAddBodyConfirmed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRankProductCandidatesPhysicalFirstAndGiftFilter(t *testing.T) {
	products := []map[string]interface{}{
		{
			"title": "Gift Card", "handle": "gift-card", "product_type": "Gift Card",
			"tags": []interface{}{"gift"},
			"variants": []interface{}{map[string]interface{}{
				"id": float64(1), "price": "1.00", "available": true, "requires_shipping": true,
			}},
		},
		{
			"title": "Digital Guide", "handle": "guide", "product_type": "Book",
			"tags": []interface{}{},
			"variants": []interface{}{map[string]interface{}{
				"id": float64(2), "price": "1.00", "available": true, "requires_shipping": false,
			}},
		},
		{
			"title": "Mug", "handle": "mug", "product_type": "Mug",
			"tags": []interface{}{},
			"variants": []interface{}{map[string]interface{}{
				"id": float64(3), "price": "9.99", "available": true, "requires_shipping": true,
			}},
		},
		{
			"title": "T-Shirt", "handle": "shirt", "product_type": "Apparel",
			"tags": []interface{}{},
			"variants": []interface{}{map[string]interface{}{
				"id": float64(4), "price": "12.00", "available": true, "requires_shipping": true,
			}},
		},
		{
			"title": "Sticker", "handle": "sticker", "product_type": "Sticker",
			"tags":             []interface{}{},
			"_from_product_js": true,
			"variants": []interface{}{map[string]interface{}{
				"id": float64(5), "price": float64(500), "available": true, "requires_shipping": true,
			}},
		},
	}
	got := rankProductCandidates(products, "https://example.com", 4)
	if len(got) != 4 {
		t.Fatalf("candidates = %d, want 4 (gift excluded)", len(got))
	}
	// 500 cents = 5.00 physical sticker is cheapest physical; then mug, shirt, digital.
	want := []string{"5", "3", "4", "2"}
	for i, id := range want {
		if got[i].VariantID != id {
			t.Fatalf("candidate[%d] = %s, want %s (all=%v)", i, got[i].VariantID, id, got)
		}
	}
	if got[0].Price != "5.00" {
		t.Fatalf("sticker price = %q, want 5.00", got[0].Price)
	}
}

func TestOriginHelpersRejectUnsafeRedirects(t *testing.T) {
	if got := storeOriginFromURL("https://Shop.example.com/collections/all"); got != "https://Shop.example.com" {
		t.Fatalf("store origin = %q", got)
	}
	if got := storeOriginFromURL("https://shop.app/checkouts/cn/x"); got != "" {
		t.Fatalf("shop.app must be rejected, got %q", got)
	}
	if got := storeOriginFromURL("https://store.example.com/password"); got != "" {
		t.Fatalf("password page must be rejected, got %q", got)
	}
	if got := checkoutOriginFromURL("https://store.example.com/checkouts/cn/tok/en"); got != "https://store.example.com" {
		t.Fatalf("checkout origin = %q", got)
	}
	if got := checkoutOriginFromURL("https://store.example.com/cart"); got != "" {
		t.Fatalf("non-checkout path must be rejected, got %q", got)
	}
	if got := checkoutOriginFromURL("https://shop.app/checkouts/cn/tok"); got != "" {
		t.Fatalf("shop.app checkout hop must be rejected, got %q", got)
	}
}

func TestVerifyCartVariant(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cart.js" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"items":[{"id":123,"variant_id":123,"quantity":1}]}`)
	}))
	defer srv.Close()
	client, err := newBrowserClient("", profiles.Chrome_124, newCookieJar(), 5)
	if err != nil {
		t.Fatal(err)
	}
	uap := profileForUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
	present, conclusive := verifyCartVariant(context.Background(), client, srv.URL, "123", uap, "en-US,en;q=0.9", srv.URL+"/cart")
	if !present || !conclusive {
		t.Fatalf("present=%v conclusive=%v, want true/true", present, conclusive)
	}
	present, conclusive = verifyCartVariant(context.Background(), client, srv.URL, "999", uap, "en-US,en;q=0.9", srv.URL+"/cart")
	if present || !conclusive {
		t.Fatalf("missing variant present=%v conclusive=%v, want false/true", present, conclusive)
	}
}

func TestFetchProductCandidatesCollectionsFallback(t *testing.T) {
	var primaryHits, fallbackHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/products.json":
			primaryHits.Add(1)
			http.NotFound(w, r)
		case "/collections/all/products.json":
			fallbackHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"products":[{"title":"Mug","handle":"mug","product_type":"Mug","tags":[],"variants":[{"id":7,"price":"8.50","available":true,"requires_shipping":true}]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	uap := profileForUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
	cands, finalURL, err := fetchProductCandidatesWith(context.Background(), srv.URL, "", uap, "en-US,en;q=0.9", newCookieJar())
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].VariantID != "7" || cands[0].Price != "8.50" {
		t.Fatalf("candidates = %+v", cands)
	}
	if finalURL == "" || !strings.HasPrefix(finalURL, srv.URL) {
		t.Fatalf("finalURL = %q", finalURL)
	}
	if primaryHits.Load() == 0 || fallbackHits.Load() == 0 {
		t.Fatalf("primaryHits=%d fallbackHits=%d", primaryHits.Load(), fallbackHits.Load())
	}
}

func TestFetchProductCandidatesJSFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/products.json", "/collections/all/products.json":
			http.NotFound(w, r)
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><a href="/products/sticker">Sticker</a></html>`)
		case "/products/sticker.js":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":10,"title":"Sticker","handle":"sticker","type":"Sticker","tags":[],"variants":[{"id":55,"title":"One","price":500,"available":true,"requires_shipping":true}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	uap := profileForUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
	cands, _, err := fetchProductCandidatesWith(context.Background(), srv.URL, "", uap, "en-US,en;q=0.9", newCookieJar())
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].VariantID != "55" || cands[0].Price != "5.00" {
		t.Fatalf("candidates = %+v", cands)
	}
}

func TestPollReceiptStagePendingIsNoRetryAndBudgetAware(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"receipt":{"__typename":"WaitingReceipt","id":"gid://shopify/ProcessingReceipt/1"}}}`)
	}))
	defer srv.Close()
	client, err := newBrowserClient("", profiles.Chrome_124, newCookieJar(), 5)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2300*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := pollReceiptStage(ctx, client, srv.URL, map[string]string{}, "rid", "sst", "Shopify Payments", "1.00", "USD", &opsTrace{})
	elapsed := time.Since(start)
	if !res.NoRetry {
		t.Fatal("pending receipt result must be terminal (NoRetry)")
	}
	if isRetryableCheck(res) {
		t.Fatal("pending receipt must not retry on another site")
	}
	if elapsed >= 2200*time.Millisecond {
		t.Fatalf("poll consumed %s, expected it to stop before the 2s tail reserve", elapsed)
	}
	if calls.Load() == 0 {
		t.Fatal("expected at least one poll request before budget exhausted")
	}
}

func TestEvalRetrySubmitAcceptedNoReceiptIsTerminal(t *testing.T) {
	res := evalRetrySubmit(context.Background(), map[string]interface{}{"__typename": "SubmitSuccess"}, nil, "", nil, "sst", "Shopify Payments", "1.00", "USD", &opsTrace{})
	if !res.NoRetry || isRetryableCheck(res) {
		t.Fatalf("SubmitSuccess without receipt must be non-retryable: %+v", res)
	}
}

func TestNewBrowserClientUsesPassedJarAcrossClients(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/set":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
			_, _ = io.WriteString(w, "set")
		case "/check":
			c, err := r.Cookie("session")
			if err != nil || c.Value != "abc" {
				http.Error(w, "missing cookie", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()
	jar := newCookieJar()
	c1, err := newBrowserClient("", profiles.Chrome_124, jar, 5)
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := fhttp.NewRequest("GET", srv.URL+"/set", nil)
	if _, err := c1.Do(req1); err != nil {
		t.Fatal(err)
	}
	// A second client sharing the passed jar must see the cookie set by the first.
	c2, err := newBrowserClient("", profiles.Chrome_124, jar, 5)
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := fhttp.NewRequest("GET", srv.URL+"/check", nil)
	resp, err := c2.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second client status = %d, want 200 (passed jar not used)", resp.StatusCode)
	}
}
