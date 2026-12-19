package device

import (
	"path/filepath"
	"testing"

	"github.com/jfriend/zncp/ezsp"
)

func TestCatalogRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	eui, _ := ezsp.ParseEUI64("00158d0001234567")
	rec := Record{IEEE: eui.Hex(), FriendlyName: "Hall", Manufacturer: "Test", Model: "X"}
	if err := c.Upsert(rec); err != nil {
		t.Fatal(err)
	}
	c2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := c2.Get(eui)
	if !ok || got.FriendlyName != "Hall" {
		t.Fatalf("%+v", got)
	}
	if filepath.Base(c2.Path()) != FileName {
		t.Fatal(c2.Path())
	}
}
