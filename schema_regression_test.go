package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoRemovedDeliverySchemaField guards against reintroducing the removed
// DeliveryTermsInput field that Shopify's GraphQL schema now rejects.
func TestNoRemovedDeliverySchemaField(t *testing.T) {
	const forbidden = "prefetchShippingRatesStrategy"

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.Contains(string(src), forbidden) {
			t.Fatalf("%s contains removed Shopify GraphQL field %q; build and deploy blocked", name, forbidden)
		}
	}
}
