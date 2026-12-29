package ncp_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zcl"
)

// seedIdentity writes a catalog record as a previous interview would have.
func seedIdentity(t *testing.T, h *ncp.Host, ieee ezsp.EUI64, mfr, model, name string) {
	t.Helper()
	rec := device.Record{IEEE: ieee.Hex(), Manufacturer: mfr, Model: model, FriendlyName: name}
	if err := h.Catalog.Upsert(rec); err != nil {
		t.Fatal(err)
	}
}

func requireIdentity(t *testing.T, where string, got device.Record, mfr, model string) {
	t.Helper()
	if got.Manufacturer != mfr || got.Model != model {
		t.Fatalf("%s identity %q/%q, want %q/%q", where, got.Manufacturer, got.Model, mfr, model)
	}
}

// A sleepy device that misses the Basic read on re-interview must keep the
// identity that was already known (#21).
func TestInterviewKeepsIdentityWhenBasicReadTimesOut(t *testing.T) {
	buf := &lockedBuffer{}
	h, fake := formHostWithLogger(t, newInfoLogger(buf))
	ctx := context.Background()

	plug := fakencp.DefaultPlug()
	plug.SuppressReads = []uint16{zcl.ClusterBasic}
	fake.AddDevice(plug)
	seedIdentity(t, h, plug.EUI64, "TestCo", "PLUG-1", "Hall plug")
	buf.Reset()

	rec, err := h.Interview(ctx, plug.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	requireIdentity(t, "interview result", rec, "TestCo", "PLUG-1")
	if rec.FriendlyName != "Hall plug" {
		t.Fatalf("friendly name %q, want kept %q", rec.FriendlyName, "Hall plug")
	}
	saved, ok := h.Catalog.Get(plug.EUI64)
	if !ok {
		t.Fatal("device missing from catalog after re-interview")
	}
	requireIdentity(t, "catalog", saved, "TestCo", "PLUG-1")
	if saved.FriendlyName != "Hall plug" {
		t.Fatalf("catalog friendly name %q, want %q", saved.FriendlyName, "Hall plug")
	}

	out := buf.String()
	for _, want := range []string{
		"level=WARN",
		`msg="basic identity read failed"`,
		"eui64=" + plug.EUI64.String(),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("failed-read log missing %q:\n%s", want, out)
		}
	}
}

// An answered but empty Basic read is as unusable as a missing one, and a
// non-empty value still wins. Each field is decided on its own.
func TestInterviewIdentityMerge(t *testing.T) {
	tests := []struct {
		name               string
		prevMfr, prevModel string
		known              bool
		devMfr, devModel   string
		wantMfr, wantModel string
	}{
		{
			name:    "empty read keeps known identity",
			prevMfr: "TestCo", prevModel: "PLUG-1", known: true,
			devMfr: "", devModel: "",
			wantMfr: "TestCo", wantModel: "PLUG-1",
		},
		{
			name:   "unknown identity is filled in",
			known:  false,
			devMfr: "TestCo", devModel: "PLUG-1",
			wantMfr: "TestCo", wantModel: "PLUG-1",
		},
		{
			name:    "different model replaces known identity",
			prevMfr: "OldCo", prevModel: "OLD-1", known: true,
			devMfr: "TestCo", devModel: "PLUG-1",
			wantMfr: "TestCo", wantModel: "PLUG-1",
		},
		{
			name:    "fields are kept separately",
			prevMfr: "TestCo", prevModel: "OLD-1", known: true,
			devMfr: "", devModel: "PLUG-1",
			wantMfr: "TestCo", wantModel: "PLUG-1",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, fake := formHost(t)
			ctx := context.Background()

			plug := fakencp.DefaultPlug()
			plug.Mfr, plug.Model = tc.devMfr, tc.devModel
			fake.AddDevice(plug)
			if tc.known {
				seedIdentity(t, h, plug.EUI64, tc.prevMfr, tc.prevModel, "")
			}

			rec, err := h.Interview(ctx, plug.EUI64)
			if err != nil {
				t.Fatal(err)
			}
			requireIdentity(t, "interview result", rec, tc.wantMfr, tc.wantModel)
			saved, ok := h.Catalog.Get(plug.EUI64)
			if !ok {
				t.Fatal("device missing from catalog")
			}
			requireIdentity(t, "catalog", saved, tc.wantMfr, tc.wantModel)
		})
	}
}

// The converter match and AfterInterview hook must see the kept identity, not
// the empty one the failed read returned.
func TestInterviewAfterFailedReadUsesKeptIdentity(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	var hooked bool
	var hookMfr, hookModel string
	h.Converters.Register(converter.Definition{
		Manufacturer: "TestCo",
		Model:        "PLUG-1",
		AfterInterview: func(ctx context.Context, hooks converter.Hooks, rec device.Record) error {
			hooked = true
			hookMfr, hookModel = rec.Manufacturer, rec.Model
			return nil
		},
	})

	plug := fakencp.DefaultPlug()
	plug.Mfr, plug.Model = "", ""
	fake.AddDevice(plug)
	seedIdentity(t, h, plug.EUI64, "TestCo", "PLUG-1", "")

	if _, err := h.Interview(ctx, plug.EUI64); err != nil {
		t.Fatal(err)
	}
	if !hooked {
		t.Fatal("converter for the kept model did not match after a failed Basic read")
	}
	if hookMfr != "TestCo" || hookModel != "PLUG-1" {
		t.Fatalf("AfterInterview saw %q/%q, want TestCo/PLUG-1", hookMfr, hookModel)
	}
}

// A forget that lands while the interview is still reading must not be undone
// by the identity the interview started with.
func TestInterviewDoesNotRestoreIdentityForgottenMidInterview(t *testing.T) {
	h, fake := formHost(t)

	// A sleepy IAS Zone sensor: the Basic read answers empty, then the
	// interview spends its IAS Zone read timeout on a device that does not
	// answer, which gives the test a window to forget the device after the
	// interview has read the catalog.
	sensor := fakencp.DefaultWaterSensor()
	sensor.Mfr, sensor.Model = "", ""
	sensor.SuppressReads = []uint16{zcl.ClusterIASZone}
	fake.AddDevice(sensor)
	seedIdentity(t, h, sensor.EUI64, "TestCo", "WL-1", "")

	type result struct {
		rec device.Record
		err error
	}
	done := make(chan result, 1)
	go func() {
		rec, err := h.Interview(context.Background(), sensor.EUI64)
		done <- result{rec: rec, err: err}
	}()
	// The IAS Zone read is silently dropped, so seeing it on the wire means
	// the interview is past the identity read and still going.
	waitSent(t, fake, func(s fakencp.SentZCL) bool {
		if s.NWK != sensor.NWK || s.APS.ClusterID != zcl.ClusterIASZone {
			return false
		}
		f, err := zcl.Parse(s.Contents)
		return err == nil && !f.ClusterSpecific && f.Command == zcl.CmdReadAttributes
	})
	if err := h.ForgetDevice(sensor.EUI64); err != nil {
		t.Fatal(err)
	}

	var got result
	select {
	case got = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("timeout waiting for interview")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	requireIdentity(t, "interview result", got.rec, "", "")
	saved, ok := h.Catalog.Get(sensor.EUI64)
	if !ok {
		return // not resurrected at all, which is also acceptable
	}
	requireIdentity(t, "catalog", saved, "", "")
}

// A device removed on purpose must not have its identity restored from the
// record that was dropped.
func TestInterviewDoesNotRestoreForgottenIdentity(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	plug := fakencp.DefaultPlug()
	fake.AddDevice(plug)
	if _, err := h.Interview(ctx, plug.EUI64); err != nil {
		t.Fatal(err)
	}
	if err := h.ForgetDevice(plug.EUI64); err != nil {
		t.Fatal(err)
	}

	plug.Mfr, plug.Model = "", ""
	fake.AddDevice(plug)
	rec, err := h.Interview(ctx, plug.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	requireIdentity(t, "interview result", rec, "", "")
}
