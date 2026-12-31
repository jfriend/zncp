package converter

import (
	"sync"
	"testing"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

func markerDef(mfr, model, key string) Definition {
	return Definition{
		Manufacturer: mfr, Model: model,
		FromReport: func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, _ zcl.Frame, _ []zcl.AttributeReport) []Event {
			return []Event{{Key: key, Value: key}}
		},
	}
}

func reportKey(t *testing.T, d Definition) string {
	t.Helper()
	ev := d.FromReport(ezsp.EUI64{}, 1, 1, 0xfc01, zcl.Frame{}, nil)
	if len(ev) != 1 {
		t.Fatalf("expected one marker event, got %+v", ev)
	}
	return ev[0].Key
}

func TestRegistryReplaceAndAdminPrecedence(t *testing.T) {
	r := NewRegistry(markerDef("ACME", "TS-01", "builtin"))
	d, ok := r.Match("acme", "ts-01")
	if !ok || reportKey(t, d) != "builtin" {
		t.Fatalf("initial match %+v ok=%v", d, ok)
	}

	// Admin definition ahead of built-in for same manufacturer/model.
	r.RegisterAdmin(markerDef("ACME", "TS-01", "admin"))
	d, _ = r.Match("ACME", "TS-01")
	if reportKey(t, d) != "admin" {
		t.Fatalf("admin should win, got %q", reportKey(t, d))
	}

	// Removing the admin layer brings the built-in back.
	r.ReplaceAdmin()
	d, _ = r.Match("ACME", "TS-01")
	if reportKey(t, d) != "builtin" {
		t.Fatalf("built-in should return, got %q", reportKey(t, d))
	}

	// Replace swaps the built-in set atomically (whole set, not append).
	r.Replace(markerDef("ACME", "TS-02", "v2"))
	if _, ok := r.Match("ACME", "TS-01"); ok {
		t.Fatal("replaced built-in still matches")
	}
	d, ok = r.Match("ACME", "TS-02")
	if !ok || reportKey(t, d) != "v2" {
		t.Fatalf("replacement match %+v ok=%v", d, ok)
	}

	// ReplaceAll swaps both layers in one operation.
	r.ReplaceAll([]Definition{markerDef("ACME", "TS-01", "b2")}, []Definition{markerDef("ACME", "TS-01", "a2")})
	d, _ = r.Match("ACME", "TS-01")
	if reportKey(t, d) != "a2" {
		t.Fatalf("ReplaceAll admin should win, got %q", reportKey(t, d))
	}
	r.ReplaceAdmin()
	d, _ = r.Match("ACME", "TS-01")
	if reportKey(t, d) != "b2" {
		t.Fatalf("after admin removal got %q", reportKey(t, d))
	}

	// Register still appends to built-ins (existing behaviour).
	r.Register(markerDef("ACME", "TS-03", "v3"))
	if _, ok := r.Match("ACME", "TS-03"); !ok {
		t.Fatal("Register did not add")
	}
	if got := len(r.Definitions()); got != 2 {
		t.Fatalf("Definitions len %d want 2 (b2+v3)", got)
	}
}

func TestRegistryZeroValue(t *testing.T) {
	var r Registry
	if _, ok := r.Match("x", "y"); ok {
		t.Fatal("zero registry matched")
	}
	r.Register(markerDef("X", "Y", "z"))
	d, ok := r.Match("X", "Y")
	if !ok || reportKey(t, d) != "z" {
		t.Fatalf("zero-value register %+v ok=%v", d, ok)
	}
}

func TestRegistryConcurrentReplaceRace(t *testing.T) {
	r := NewRegistry(markerDef("ACME", "TS-01", "a"))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				d, ok := r.Match("ACME", "TS-01")
				if !ok {
					t.Error("match lost during replace")
					return
				}
				ev := d.FromReport(ezsp.EUI64{}, 1, 1, 0, zcl.Frame{}, nil)
				if len(ev) != 1 || (ev[0].Key != "a" && ev[0].Key != "b") {
					t.Errorf("observed partial/foreign set: %+v", ev)
					return
				}
			}
		}()
	}
	for i := 0; i < 200; i++ {
		if i%2 == 0 {
			r.Replace(markerDef("ACME", "TS-01", "b"))
		} else {
			r.Replace(markerDef("ACME", "TS-01", "a"))
		}
	}
	close(stop)
	wg.Wait()
}
