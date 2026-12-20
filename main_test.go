package main

import (
	"context"
	fhttp "github.com/bogdanfinn/fhttp"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bogdanfinn/tls-client/profiles"
)

func TestParseUAProfilesDeduplicatesAndFilters(t *testing.T) {
	raw := []byte(`[
		{"user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36","accept":"text/html"},
		{"user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36","accept":"duplicate"},
		{"user_agent":"   ","accept":"text/html"},
		{"user_agent":"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1","accept":"text/html"},
		{"user_agent":"Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0"}
	]`)
	got := parseUAProfiles(raw)
	if len(got) != 3 {
		t.Fatalf("profiles = %d, want 3 (blank/duplicate dropped)", len(got))
	}
	if got[0].Accept != "text/html" {
		t.Fatalf("accept = %q, want text/html", got[0].Accept)
	}
	if !strings.Contains(got[0].ChUA, "Chromium") {
		t.Fatalf("chrome profile missing client hints: %+v", got[0])
	}
	if got[1].ChUA != "" || got[1].ChMobile != "" || got[1].ChPlatform != "" {
		t.Fatalf("safari profile must not carry sec-ch-ua: %+v", got[1])
	}
	if got[1].TLS.GetClientHelloId().Client == "" {
		t.Fatalf("safari profile has no TLS profile")
	}
}

func TestParseUAProfilesFallsBackOnBrokenJSON(t *testing.T) {
	got := parseUAProfiles([]byte(`{not json`))
	if len(got) == 0 {
		t.Fatal("broken fixture must fall back to built-in profiles")
	}
}

func TestProfileForUAKeepsFingerprintConsistent(t *testing.T) {
	safari := profileForUA("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15")
	if safari.ChUA != "" {
		t.Fatal("safari must not send client hints")
	}
	ff := profileForUA("Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0")
	if ff.ChUA != "" {
		t.Fatal("firefox must not send client hints")
	}
	if !strings.Contains(ff.TLS.GetClientHelloId().Client, "Firefox") {
		t.Fatalf("firefox UA mapped to %q", ff.TLS.GetClientHelloId().Client)
	}
	chrome := profileForUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
	if !strings.Contains(chrome.ChUA, `v="146"`) {
		t.Fatalf("chrome hints = %q", chrome.ChUA)
	}
	if chrome.ChPlatform != `"Windows"` {
		t.Fatalf("platform = %q", chrome.ChPlatform)
	}
	if chrome.TLS.GetClientHelloId().Version != profiles.Chrome_146.GetClientHelloId().Version {
		t.Fatal("chrome 146 UA must use the Chrome_146 TLS profile")
	}
	ios := profileForUA("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1")
	if ios.ChUA != "" || strings.Contains(ios.TLS.GetClientHelloId().Client, "Chrome") || ios.TLS.GetClientHelloId().Client == "" {
		t.Fatal("CriOS uses WebKit TLS and no client hints")
	}
}

func TestParseAddressFixturesFiltersAndDedupes(t *testing.T) {
	raw := []byte(`[
		{"address1":"1 Test St","address2":"","city":"Denver","province":"CO","zip":"80202","country":"US","phone":"3035550100"},
		{"address1":"1 Test St","address2":"","city":"Denver","province":"CO","zip":"80202","country":"US","phone":"3035550100"},
		{"address1":"","city":"Denver","province":"CO","zip":"80202","country":"US","phone":"3035550100"},
		{"address1":"2 Test St","city":"Toronto","province":"ON","zip":"M5H2M4","country":"ca","phone":"4165550100"}
	]`)
	book, def := parseAddressFixtures(raw)
	us := len(book["US"]) - len(builtinAddressBook["US"])
	if us != 1 {
		t.Fatalf("US fixture records = %d, want 1 after dedupe/filter", us)
	}
	if len(book["CA"]) != len(builtinAddressBook["CA"])+1 {
		t.Fatalf("CA fixture merge failed: %d", len(book["CA"]))
	}
	for _, a := range book["US"] {
		if a.Address1 == "" || a.City == "" || a.PostalCode == "" || a.Phone == "" {
			t.Fatalf("blank address survived validation: %+v", a)
		}
	}
	if len(def) == 0 {
		t.Fatal("default address pool must never be empty")
	}
}

func TestAddressFixtureFileLoads(t *testing.T) {
	raw, err := os.ReadFile("testdata/addresses.json")
	if err != nil {
		t.Fatalf("testdata/addresses.json: %v", err)
	}
	book, _ := parseAddressFixtures(raw)
	if len(book["US"]) <= len(builtinAddressBook["US"]) {
		t.Fatal("fixture file contributed no US addresses")
	}
}

func TestUAFixtureFileLoads(t *testing.T) {
	raw, err := os.ReadFile("testdata/user-agent.json")
	if err != nil {
		t.Fatalf("testdata/user-agent.json: %v", err)
	}
	got := parseUAProfiles(raw)
	if len(got) < 10 {
		t.Fatalf("only %d profiles loaded", len(got))
	}
	seen := map[string]bool{}
	for _, p := range got {
		if p.UA == "" || seen[p.UA] {
			t.Fatalf("blank or duplicate UA in fixture: %q", p.UA)
		}
		seen[p.UA] = true
	}
}

func TestDoGQLRequestRetriesOnceOn429(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer srv.Close()

	client, err := newBrowserClient("", profiles.Chrome_124, newCookieJar(), 5)
	if err != nil {
		t.Fatal(err)
	}
	sc, body, err := doGQLRequest(context.Background(), client, srv.URL, nil, nil, map[string]interface{}{"query": "{}"})
	if err != nil {
		t.Fatal(err)
	}
	if sc != 200 || !strings.Contains(body, "data") {
		t.Fatalf("status=%d body=%q", sc, body)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestDoGQLRequestHonorsCancelledContext(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	client, err := newBrowserClient("", profiles.Chrome_124, newCookieJar(), 5)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := doGQLRequest(ctx, client, srv.URL, nil, nil, map[string]interface{}{"query": "{}"}); err == nil {
		t.Fatal("cancelled context must abort the request")
	}
	if calls.Load() != 0 {
		t.Fatalf("cancelled context still sent %d requests", calls.Load())
	}
}

func TestBuildResultKeepsContractKeys(t *testing.T) {
	res := CheckResult{Success: true, Response: "ORDER_PLACED", Gateway: "Shopify Payments", Price: "12.00", Currency: "USD"}
	got := buildResult("4111111111111111|12|30|123", res, "1.2s", "https://example.myshopify.com", "")
	for _, k := range []string{"Response", "Message", "Code", "Site", "Proxy", "CC", "Price", "Gate", "Charged", "Approved", "Time"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("missing response key %q", k)
		}
	}
	if got["Charged"] != "True" {
		t.Fatalf("Charged = %q", got["Charged"])
	}
	if got["Response"] != "ORDER_PLACED" || got["Price"] != "12.00 USD" {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestDisplayResponseKeepsStatesDistinct(t *testing.T) {
	if got := displayResponseFor(CheckResult{Response: "CAPTCHA_REQUIRED"}); got != "CAPTCHA_REQUIRED" {
		t.Fatalf("captcha = %q", got)
	}
	if got := displayResponseFor(CheckResult{Response: "CHECKPOINT_REQUIRED", Code: "CHECKPOINT_REQUIRED"}); got != "CHECKPOINT_DENIED" {
		t.Fatalf("checkpoint = %q", got)
	}
	if got := displayResponseFor(CheckResult{Response: "CARD_DECLINED", Code: "CARD_DECLINED"}); got != "CARD_DECLINED" {
		t.Fatalf("decline = %q", got)
	}
	if got := displayResponseFor(CheckResult{Response: "ERR_TRANSPORT_WEIRD"}); got != "CARD_DECLINED" {
		t.Fatalf("internal error leaked: %q", got)
	}
}

func TestHandleCheckRejectsDirectWhenDisabled(t *testing.T) {
	old := cfg.AllowDirect
	cfg.AllowDirect = false
	defer func() { cfg.AllowDirect = old }()

	req := httptest.NewRequest(http.MethodGet, "/?4111111111111111|12|30|123", nil)
	rec := httptest.NewRecorder()
	handleCheck(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "direct egress disabled") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestBuildProxyURLNormalizes(t *testing.T) {
	cases := map[string]string{
		"":                      "",
		"1.2.3.4:8080":          "http://1.2.3.4:8080",
		"1.2.3.4:8080:u:p":      "http://u:p@1.2.3.4:8080",
		"http://1.2.3.4:8080":   "http://1.2.3.4:8080",
		"socks5://1.2.3.4:1080": "socks5://1.2.3.4:1080",
	}
	for in, want := range cases {
		if got := buildProxyURL(in); got != want {
			t.Fatalf("buildProxyURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStdJarIsolatesSessions(t *testing.T) {
	u, err := url.Parse("https://example.myshopify.com")
	if err != nil {
		t.Fatal(err)
	}
	j1, j2 := newCookieJar(), newCookieJar()
	j1.SetCookies(u, []*fhttp.Cookie{{Name: "cart", Value: "1"}})
	if len(j1.Cookies(u)) != 1 {
		t.Fatal("cookie not stored")
	}
	if len(j2.Cookies(u)) != 0 {
		t.Fatal("cookie leaked across attempts")
	}
	// Exercise concurrent access for -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 50; k++ {
				j1.SetCookies(u, []*fhttp.Cookie{{Name: "n", Value: "v"}})
				_ = j1.Cookies(u)
			}
		}()
	}
	wg.Wait()
}

func TestPollFailedReceiptGenericCodeNotApproved(t *testing.T) {
	body := `{"data":{"pollForReceipt":{"receipt":{"__typename":"FailedReceipt","processingError":{"code":"GENERIC_ERROR","message":"failed"}}}}}`
	out := pollReceipt(body)
	if out.Approved || !out.Retry {
		t.Fatalf("generic FailedReceipt must be retryable, not approved: %+v", out)
	}
	v := pollFailedVerdict(out, "Shopify Payments", "1.00", "USD")
	if !v.Final || v.Result.Success || v.Result.Response != "Change Proxy or Site" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	if isCodeDeclined(v.Result.Code) {
		t.Fatalf("generic failure must not be a decline: %+v", v.Result)
	}
}

func TestPollFailedReceiptNamedCodeStillApproves(t *testing.T) {
	body := `{"data":{"pollForReceipt":{"receipt":{"__typename":"FailedReceipt","processingError":{"code":"INSUFFICIENT_FUNDS","message":"nsf"}}}}}`
	out := pollReceipt(body)
	if !out.Approved || out.Retry {
		t.Fatalf("named bank code must approve: %+v", out)
	}
}

func TestPollClassifyBodyKeepsReceiptWithTopLevelError(t *testing.T) {
	body := `{"errors":[{"message":"partial"}],"data":{"receipt":{"__typename":"ProcessedReceipt"}}}`
	v := pollClassifyBody(context.Background(), nil, "", nil, nil, body, "Shopify Payments", "1.00", "USD")
	if !v.Final || !v.Result.Success || v.Result.Response != "ORDER_PLACED" {
		t.Fatalf("receipt must win over top-level error: %+v", v)
	}
}

func TestPollFrictionless3DSKeepsPolling(t *testing.T) {
	// Simulate a poll body that is still processing after frictionless 3DS.
	body := `{"data":{"pollForReceipt":{"receipt":{"__typename":"ProcessingReceipt","pollDelay":250}}}}`
	out := pollReceipt(body)
	if !out.Retry || out.Charge || out.OTP {
		t.Fatalf("processing receipt must stay retryable: %+v", out)
	}
}

func TestDoGQLRequestReturnsErrorAfterSecond429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	client, err := newBrowserClient("", profiles.Chrome_124, newCookieJar(), 5)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = doGQLRequest(context.Background(), client, srv.URL, nil, nil, map[string]interface{}{"query": "{}"})
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("exhausted throttle must return an error, got %v", err)
	}
}

func TestBotBlockIsRetryable(t *testing.T) {
	if !isRetryableCheck(CheckResult{Response: "CAPTCHA_REQUIRED", Code: "CAPTCHA_REQUIRED"}) {
		t.Fatal("bot block should allow another site attempt")
	}
}

func TestRetryBudgetLeft(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got := retryBudgetLeft(ctx); got <= 0 || got > time.Second {
		t.Fatalf("unexpected budget: %v", got)
	}
	if got := retryBudgetLeft(context.Background()); got != 10*time.Second {
		t.Fatalf("default budget = %v", got)
	}
}

func TestParseCCString(t *testing.T) {
	cc, err := parseCCString("4111111111111111|12|2030|123")
	if err != nil {
		t.Fatal(err)
	}
	if cc.CC != "4111111111111111" || cc.Mes != "12" || cc.Ano != "2030" || cc.CVV != "123" {
		t.Fatalf("parsed = %+v", cc)
	}
	if _, err := parseCCString("4111|12|30"); err == nil {
		t.Fatal("short CC must fail")
	}
}
