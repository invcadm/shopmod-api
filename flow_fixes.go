package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

// ---------------------------------------------------------------------------
// Product discovery / candidate ranking
// ---------------------------------------------------------------------------

// productLooksGift reports whether a product looks like a gift card, voucher
// or donation. The original Go filter only looked at product_type and the
// handle; Shopify themes also put these markers in the title or tags.
func productLooksGift(ptype, title, handle string, tags interface{}) bool {
	pt := strings.ToLower(strings.TrimSpace(ptype))
	if skipProductTypes[pt] {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(handle))
	for _, kw := range skipHandleKeywords {
		if strings.Contains(h, kw) {
			return true
		}
	}
	text := strings.ToLower(title + " " + fmt.Sprintf("%v", tags))
	for _, kw := range []string{
		"gift card", "gift_card", "gift-card", "giftcard", "gift cards",
		"gift voucher", "e-gift", "egift", "e gift", "donation",
	} {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

// variantPrice parses a variant price. /products/<handle>.js reports integer
// cents (flagged by _from_product_js); products.json reports a decimal string.
func variantPrice(vm map[string]interface{}, fromProductJS bool) (float64, bool) {
	raw, ok := vm["price"]
	if !ok || raw == nil {
		return 0, false
	}
	var price float64
	var err error
	switch v := raw.(type) {
	case string:
		s := strings.ReplaceAll(strings.TrimSpace(v), ",", "")
		price, err = strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		// The .js endpoint sometimes returns a string of cents as well.
		if fromProductJS {
			if _, intErr := strconv.ParseInt(s, 10, 64); intErr == nil {
				price = price / 100.0
			}
		}
	case float64:
		price = v
		if fromProductJS {
			price = price / 100.0
		}
	case json.Number:
		f, ferr := v.Float64()
		if ferr != nil {
			return 0, false
		}
		price = f
		if fromProductJS {
			price = price / 100.0
		}
	default:
		s := strings.ReplaceAll(fmt.Sprintf("%v", raw), ",", "")
		price, err = strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
	}
	if price <= 0 {
		return 0, false
	}
	return price, true
}

// variantIDString renders a JSON variant id without scientific notation.
func variantIDString(raw interface{}) string {
	switch v := raw.(type) {
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case json.Number:
		return v.String()
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", raw))
	}
}

type rankedProductCandidate struct {
	res      *ProductResult
	price    float64
	physical bool
	handle   string
	order    int
}

// rankProductCandidates picks up to maxCandidates eligible variants:
// gift/free/sold-out/selling-plan variants are skipped, physical variants are
// preferred over digital ones, then cheapest price wins. Unknown shipping is
// still eligible (it just isn't preferred).
func rankProductCandidates(products []map[string]interface{}, domain string, maxCandidates int) []*ProductResult {
	if maxCandidates <= 0 {
		maxCandidates = 3
	}
	var cands []rankedProductCandidate
	order := 0
	for _, prod := range products {
		ptype := fmt.Sprintf("%v", prod["product_type"])
		title := fmt.Sprintf("%v", prod["title"])
		handle := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", prod["handle"])))
		if productLooksGift(ptype, title, handle, prod["tags"]) {
			continue
		}
		fromJS, _ := prod["_from_product_js"].(bool)
		variants, _ := prod["variants"].([]interface{})
		for _, v := range variants {
			vm, ok := v.(map[string]interface{})
			if !ok {
				continue
			}
			if avail, ok := vm["available"].(bool); ok && !avail {
				continue
			}
			if rsp, ok := vm["requires_selling_plan"].(bool); ok && rsp {
				continue
			}
			price, ok := variantPrice(vm, fromJS)
			if !ok {
				continue
			}
			vid := variantIDString(vm["id"])
			if vid == "" {
				continue
			}
			ships := true
			explicitPhysical := false
			if rs, ok := vm["requires_shipping"].(bool); ok {
				ships = rs
				explicitPhysical = rs
			}
			cands = append(cands, rankedProductCandidate{
				res: &ProductResult{
					Site:             domain,
					Price:            fmt.Sprintf("%.2f", price),
					VariantID:        vid,
					RequiresShipping: ships,
					Handle:           handle,
				},
				price:    price,
				physical: explicitPhysical,
				handle:   handle,
				order:    order,
			})
			order++
		}
	}
	if len(cands) == 0 {
		return nil
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].physical != cands[j].physical {
			return cands[i].physical
		}
		if cands[i].price != cands[j].price {
			return cands[i].price < cands[j].price
		}
		if cands[i].handle != cands[j].handle {
			return cands[i].handle < cands[j].handle
		}
		return cands[i].order < cands[j].order
	})
	seen := make(map[string]bool, len(cands))
	out := make([]*ProductResult, 0, maxCandidates)
	for _, c := range cands {
		if seen[c.res.VariantID] {
			continue
		}
		seen[c.res.VariantID] = true
		out = append(out, c.res)
		if len(out) >= maxCandidates {
			break
		}
	}
	return out
}

// fetchProductsPathWith fetches a products JSON endpoint with the existing
// proxy -> direct fallback and one 429/503 retry. It returns the decoded
// products, the final URL after redirects, the HTTP status and an error.
func fetchProductsPathWith(ctx context.Context, domain, path, proxyStr string, uap UAProfile, acceptLang string, jar cookieJar) ([]map[string]interface{}, string, int, error) {
	if !strings.HasPrefix(domain, "http") {
		domain = "https://" + domain
	}
	base := strings.TrimRight(domain, "/")
	proxyURL := buildProxyURL(proxyStr)

	tryFetch := func(px string) ([]map[string]interface{}, string, int, error) {
		if ctx.Err() != nil {
			return nil, "", 0, ctx.Err()
		}
		client, err := newTLSClientJar(px, uap.TLS, jar)
		if err != nil {
			return nil, "", 0, err
		}
		defer client.CloseIdleConnections()
		reqURL := base + path
		req, err := fhttp.NewRequest("GET", reqURL, nil)
		if err != nil {
			return nil, "", 0, err
		}
		req.Header = fhttp.Header{
			"accept":             []string{"application/json, text/javascript, */*; q=0.01"},
			"accept-language":    []string{acceptLang},
			"referer":            []string{base + "/"},
			"x-requested-with":   []string{"XMLHttpRequest"},
			"sec-fetch-dest":     []string{"empty"},
			"sec-fetch-mode":     []string{"cors"},
			"sec-fetch-site":     []string{"same-origin"},
			fhttp.HeaderOrderKey: orderXHR,
		}
		applyUA(req.Header, uap)

		fetchTimeout := 5 * time.Second
		if px != "" {
			fetchTimeout = 6 * time.Second
		}
		fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		defer cancel()
		req = req.WithContext(fctx)
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", 0, err
		}
		finalURL := reqURL
		if resp.Request != nil && resp.Request.URL != nil {
			finalURL = resp.Request.URL.String()
		}
		// 429 / 503 - wait and retry once
		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if !opsSleepCtx(ctx, time.Duration(400+rand.Intn(600))*time.Millisecond) {
				return nil, finalURL, resp.StatusCode, ctx.Err()
			}
			req2, _ := fhttp.NewRequest("GET", reqURL, nil)
			req2.Header = req.Header
			ctx2, cancel2 := context.WithTimeout(ctx, fetchTimeout)
			defer cancel2()
			req2 = req2.WithContext(ctx2)
			resp2, err2 := client.Do(req2)
			if err2 != nil {
				return nil, finalURL, 0, err2
			}
			resp = resp2
			if resp.Request != nil && resp.Request.URL != nil {
				finalURL = resp.Request.URL.String()
			}
		}
		defer resp.Body.Close()
		status := resp.StatusCode
		if status != 200 {
			io.Copy(io.Discard, resp.Body)
			return nil, finalURL, status, fmt.Errorf("HTTP %d", status)
		}
		var data map[string]interface{}
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			return nil, finalURL, status, err
		}
		prods, _ := data["products"].([]interface{})
		out := make([]map[string]interface{}, 0, len(prods))
		for _, p := range prods {
			if pm, ok := p.(map[string]interface{}); ok {
				out = append(out, pm)
			}
		}
		return out, finalURL, status, nil
	}

	var products []map[string]interface{}
	var finalURL string
	var status int
	var fetchErr error
	if proxyURL != "" {
		products, finalURL, status, fetchErr = tryFetch(proxyURL)
		if fetchErr != nil && ctx.Err() == nil {
			log.Printf("[proxy] product fetch failed %s: %s", apiProxyDisplay(proxyStr), proxyErrText(proxyURL, fetchErr))
			markProxyBadIfFault(proxyURL, fetchErr)
		}
	}
	if fetchErr != nil || products == nil {
		products, finalURL, status, fetchErr = tryFetch("")
	}
	return products, finalURL, status, fetchErr
}

// shouldTryCollectionsFallback limits the extra feed lookup to the cases
// where the primary feed is absent/empty/unparseable. A 429/503/401/403 or a
// transport failure is a real store answer, not a missing endpoint.
func shouldTryCollectionsFallback(products []map[string]interface{}, status int, err error) bool {
	if len(products) > 0 {
		return false
	}
	switch status {
	case 404, 410, 200:
		return true
	}
	return err == nil && status == 0
}

var productLinkRe = regexp.MustCompile(`/products/([A-Za-z0-9][A-Za-z0-9_-]{0,120})`)

// fetchTextPathWith is a small GET helper for the HTML/.js fallback. It uses
// the same proxy/direct egress and identity as the products JSON fetch.
func fetchTextPathWith(ctx context.Context, domain, path, proxyStr string, uap UAProfile, acceptLang string, jar cookieJar, document bool) ([]byte, string, error) {
	if !strings.HasPrefix(domain, "http") {
		domain = "https://" + domain
	}
	base := strings.TrimRight(domain, "/")
	proxyURL := buildProxyURL(proxyStr)
	try := func(px string) ([]byte, string, error) {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		client, err := newTLSClientJar(px, uap.TLS, jar)
		if err != nil {
			return nil, "", err
		}
		defer client.CloseIdleConnections()
		reqURL := base + path
		req, err := fhttp.NewRequest("GET", reqURL, nil)
		if err != nil {
			return nil, "", err
		}
		accept := "application/json, text/javascript, */*; q=0.01"
		hdr := fhttp.Header{
			"accept":             []string{accept},
			"accept-language":    []string{acceptLang},
			"referer":            []string{base + "/"},
			"sec-fetch-dest":     []string{"empty"},
			"sec-fetch-mode":     []string{"cors"},
			"sec-fetch-site":     []string{"same-origin"},
			fhttp.HeaderOrderKey: orderXHR,
		}
		if document {
			hdr = fhttp.Header{
				"accept":                    []string{"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
				"accept-language":           []string{acceptLang},
				"upgrade-insecure-requests": []string{"1"},
				"sec-fetch-dest":            []string{"document"},
				"sec-fetch-mode":            []string{"navigate"},
				"sec-fetch-site":            []string{"none"},
				"sec-fetch-user":            []string{"?1"},
				fhttp.HeaderOrderKey:        orderNav,
			}
		} else {
			hdr["x-requested-with"] = []string{"XMLHttpRequest"}
		}
		req.Header = hdr
		applyUA(req.Header, uap)
		fctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		req = req.WithContext(fctx)
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		finalURL := reqURL
		if resp.Request != nil && resp.Request.URL != nil {
			finalURL = resp.Request.URL.String()
		}
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if resp.StatusCode != 200 {
			return rb, finalURL, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return rb, finalURL, nil
	}
	var body []byte
	var finalURL string
	var err error
	if proxyURL != "" {
		body, finalURL, err = try(proxyURL)
		if err != nil && ctx.Err() == nil {
			markProxyBadIfFault(proxyURL, err)
		}
	}
	if err != nil || body == nil {
		body, finalURL, err = try("")
	}
	return body, finalURL, err
}

// fetchProductJSFallback scrapes product handles from the storefront and
// hydrates each with /products/<handle>.js. The .js prices are integer cents
// and are marked with _from_product_js so rankProductCandidates divides them.
func fetchProductJSFallback(ctx context.Context, domain, proxyStr string, uap UAProfile, acceptLang string, jar cookieJar) ([]map[string]interface{}, string) {
	html, finalURL, err := fetchTextPathWith(ctx, domain, "/", proxyStr, uap, acceptLang, jar, true)
	if err != nil || len(html) == 0 {
		return nil, finalURL
	}
	seen := map[string]bool{}
	var handles []string
	for _, m := range productLinkRe.FindAllStringSubmatch(string(html), -1) {
		if len(m) < 2 {
			continue
		}
		h := m[1]
		low := strings.ToLower(h)
		if low == "all" || strings.Contains(low, "gift") || seen[low] {
			continue
		}
		seen[low] = true
		handles = append(handles, h)
		if len(handles) >= 3 {
			break
		}
	}
	if len(handles) == 0 {
		return nil, finalURL
	}
	var out []map[string]interface{}
	for _, h := range handles {
		if ctx.Err() != nil {
			break
		}
		rb, _, err := fetchTextPathWith(ctx, domain, "/products/"+url.PathEscape(h)+".js", proxyStr, uap, acceptLang, jar, false)
		if err != nil || len(rb) == 0 {
			continue
		}
		var d map[string]interface{}
		if json.Unmarshal(rb, &d) != nil {
			continue
		}
		variants, ok := d["variants"].([]interface{})
		if !ok || len(variants) == 0 {
			continue
		}
		handle := strings.TrimSpace(fmt.Sprintf("%v", d["handle"]))
		if handle == "" || handle == "<nil>" {
			handle = h
		}
		ptype := d["type"]
		if ptype == nil || fmt.Sprintf("%v", ptype) == "<nil>" {
			ptype = d["product_type"]
		}
		out = append(out, map[string]interface{}{
			"title":            fmt.Sprintf("%v", d["title"]),
			"handle":           handle,
			"product_type":     ptype,
			"tags":             d["tags"],
			"variants":         variants,
			"_from_product_js": true,
		})
	}
	return out, finalURL
}

// fetchProductCandidatesWith is the modern product discovery entry point.
// It keeps the primary /products.json path unchanged and only probes the
// collections feed when the primary endpoint is missing/empty/broken. The
// returned candidates are ranked physical-first, then cheapest, and capped by
// SHOPMOD_CART_MAX_CANDIDATES (default 3).
func fetchProductCandidatesWith(ctx context.Context, domain, proxyStr string, uap UAProfile, acceptLang string, jar cookieJar) ([]*ProductResult, string, error) {
	products, finalURL, status, fetchErr := fetchProductsPathWith(ctx, domain, "/products.json?limit=250", proxyStr, uap, acceptLang, jar)
	allowDiscoveryFallback := shouldTryCollectionsFallback(products, status, fetchErr)
	if allowDiscoveryFallback && ctx.Err() == nil {
		// Bound the extra lookup so a broken store cannot starve cart/vault.
		fctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		alt, altFinal, _, altErr := fetchProductsPathWith(fctx, domain, "/collections/all/products.json?limit=250", proxyStr, uap, acceptLang, jar)
		cancel()
		if altErr == nil && len(alt) > 0 {
			products = alt
			if altFinal != "" {
				finalURL = altFinal
			}
			fetchErr = nil
		}
	}
	if len(products) == 0 && allowDiscoveryFallback && ctx.Err() == nil {
		// Last discovery fallback: hydrate product handles from the storefront.
		fctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		alt, altFinal := fetchProductJSFallback(fctx, domain, proxyStr, uap, acceptLang, jar)
		cancel()
		if len(alt) > 0 {
			products = alt
			if altFinal != "" {
				finalURL = altFinal
			}
			fetchErr = nil
		}
	}
	if len(products) == 0 {
		if fetchErr != nil {
			return nil, finalURL, fmt.Errorf("site error: %s", fetchErr.Error())
		}
		return nil, finalURL, fmt.Errorf("no products found")
	}
	maxCandidates := opsEnvInt("SHOPMOD_CART_MAX_CANDIDATES", 3)
	if maxCandidates < 1 {
		maxCandidates = 1
	}
	if maxCandidates > 10 {
		maxCandidates = 10
	}
	cands := rankProductCandidates(products, strings.TrimRight(domain, "/"), maxCandidates)
	if len(cands) == 0 {
		return nil, finalURL, fmt.Errorf("no valid products with price > 0")
	}
	return cands, finalURL, nil
}

// ---------------------------------------------------------------------------
// Origin handling
// ---------------------------------------------------------------------------

// originFromURL returns scheme://host for an absolute http(s) URL, or "".
func originFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func hostHasSuffix(host, suffix string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	suffix = strings.ToLower(suffix)
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// storeOriginFromURL validates a redirected storefront URL and returns its
// origin. Password/account/parked/shop.app hosts are rejected: adopting them
// would move cart requests to a host where the session cookies do not exist.
func storeOriginFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || hostHasSuffix(host, "shop.app") || hostHasSuffix(host, "checkout.shopify.com") ||
		hostHasSuffix(host, "accounts.shopify.com") || hostHasSuffix(host, "shopify.com") {
		return ""
	}
	path := strings.ToLower(u.Path)
	if strings.Contains(path, "/password") || strings.Contains(path, "/account/login") ||
		strings.Contains(path, "/customer_authentication") || strings.Contains(path, "/authentication") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// checkoutOriginFromURL derives the origin for checkout-web GraphQL calls.
// Only a final URL that is actually on a checkout path is trusted; shop.app
// and account/password pages fall back to the store origin.
func checkoutOriginFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || hostHasSuffix(host, "shop.app") || hostHasSuffix(host, "accounts.shopify.com") {
		return ""
	}
	path := strings.ToLower(u.Path)
	if strings.Contains(path, "/password") || strings.Contains(path, "/account/login") ||
		strings.Contains(path, "/customer_authentication") || strings.Contains(path, "/authentication") {
		return ""
	}
	if path == "/checkout" || strings.HasPrefix(path, "/checkout/") ||
		strings.HasPrefix(path, "/checkouts/") || strings.HasPrefix(path, "/checkouts") {
		return u.Scheme + "://" + u.Host
	}
	return ""
}

// ---------------------------------------------------------------------------
// Cart response validation / verification helpers
// ---------------------------------------------------------------------------

func jsonNumberOrStringEqual(v interface{}, want string) bool {
	switch t := v.(type) {
	case json.Number:
		return t.String() == want
	case float64:
		return strconv.FormatInt(int64(t), 10) == want
	case string:
		return strings.TrimSpace(t) == want
	}
	return false
}

func jsonContainsVariantID(v interface{}, want string) bool {
	switch t := v.(type) {
	case map[string]interface{}:
		for _, key := range []string{"id", "variant_id", "variantId"} {
			if val, ok := t[key]; ok && jsonNumberOrStringEqual(val, want) {
				return true
			}
		}
		for _, val := range t {
			if jsonContainsVariantID(val, want) {
				return true
			}
		}
	case []interface{}:
		for _, item := range t {
			if jsonContainsVariantID(item, want) {
				return true
			}
		}
	}
	return false
}

// cartAddBodyConfirmed validates a 2xx /cart/add.js response. A store challenge
// or soft redirect can return HTTP 200 with HTML, which the old status-only
// check treated as a successful add. Require parseable JSON that actually names
// the requested variant.
func cartAddBodyConfirmed(body []byte, variantID string) bool {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed[0] != '{' {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var payload interface{}
	if err := dec.Decode(&payload); err != nil {
		return false
	}
	return jsonContainsVariantID(payload, strings.TrimSpace(variantID))
}

// verifyCartVariant performs one soft GET /cart.js after a successful add.
// Returns (present, conclusive). A non-200, transport error or non-JSON body
// is inconclusive (unknown) and must not fail the card.
func verifyCartVariant(ctx context.Context, client browserClient, origin, variantID string, uap UAProfile, acceptLang, referer string) (bool, bool) {
	if origin == "" || variantID == "" || ctx.Err() != nil {
		return false, false
	}
	req, err := fhttp.NewRequest("GET", strings.TrimRight(origin, "/")+"/cart.js", nil)
	if err != nil {
		return false, false
	}
	req.Header = fhttp.Header{
		"accept":             []string{"application/json, text/javascript, */*; q=0.01"},
		"accept-language":    []string{acceptLang},
		"referer":            []string{referer},
		"x-requested-with":   []string{"XMLHttpRequest"},
		"sec-fetch-dest":     []string{"empty"},
		"sec-fetch-mode":     []string{"cors"},
		"sec-fetch-site":     []string{"same-origin"},
		fhttp.HeaderOrderKey: orderXHR,
	}
	applyUA(req.Header, uap)
	vctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	req = req.WithContext(vctx)
	resp, err := client.Do(req)
	if err != nil || resp == nil {
		return false, false
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != 200 {
		return false, false
	}
	dec := json.NewDecoder(strings.NewReader(string(rb)))
	dec.UseNumber()
	var data map[string]interface{}
	if err := dec.Decode(&data); err != nil {
		return false, false
	}
	items, ok := data["items"].([]interface{})
	if !ok {
		return false, false
	}
	for _, it := range items {
		im, ok := it.(map[string]interface{})
		if !ok {
			continue
		}
		if jsonNumberOrStringEqual(im["id"], variantID) || jsonNumberOrStringEqual(im["variant_id"], variantID) {
			return true, true
		}
	}
	return false, true
}
