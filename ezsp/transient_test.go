package ezsp_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
)

func openFakeConn(t *testing.T, proto uint8) (*ezsp.Conn, *fakencp.NCP) {
	t.Helper()
	fake := &fakencp.NCP{ProtocolVersion: proto}
	rw := fake.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	c, err := ezsp.Open(ctx, rw, ezsp.Options{Ash: testAsh(), CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, fake
}

func TestSetPolicyWireV13AndV14(t *testing.T) {
	for _, proto := range []uint8{13, 14} {
		c, fake := openFakeConn(t, proto)
		ctx := context.Background()

		if err := c.SetPolicy(ctx, ezsp.PolicyTrustCenter, ezsp.DecisionAllowJoins|ezsp.DecisionAllowUnsecuredRejoin); err != nil {
			t.Fatalf("v%d SetPolicy TC: %v", proto, err)
		}
		if err := c.SetPolicy(ctx, ezsp.PolicyTCKeyRequest, ezsp.DecisionAllowTCKeyRequestsAndSendCurrent); err != nil {
			t.Fatalf("v%d SetPolicy TC key request: %v", proto, err)
		}
		pols := fake.Policies()
		if len(pols) != 2 {
			t.Fatalf("v%d policies %v, want 2 records", proto, pols)
		}
		if pols[0].ID != 0x00 || pols[0].Decision != 0x03 || len(pols[0].Raw) != 2 {
			t.Fatalf("v%d TC policy record %+v raw %x, want id 0x00 decision 0x03 (1-byte decision)", proto, pols[0], pols[0].Raw)
		}
		if pols[1].ID != 0x05 || pols[1].Decision != 0x51 || len(pols[1].Raw) != 2 {
			t.Fatalf("v%d TC key request record %+v raw %x, want id 0x05 decision 0x51", proto, pols[1], pols[1].Raw)
		}

		// NCP rejection must surface, not be discarded.
		fake.SetSetPolicyStatus(0x37)
		if err := c.SetPolicy(ctx, ezsp.PolicyTrustCenter, ezsp.DecisionAllowJoins); err == nil {
			t.Fatalf("v%d SetPolicy must surface NCP error status", proto)
		} else if !strings.Contains(err.Error(), "setPolicy") {
			t.Fatalf("v%d SetPolicy err = %v", proto, err)
		}
		fake.SetSetPolicyStatus(0)
	}
}

func TestAddTransientLinkKeyWireByVersion(t *testing.T) {
	for _, tc := range []struct {
		proto     uint8
		wantFlags bool
		wantLen   int
	}{
		{proto: 13, wantFlags: true, wantLen: 25},
		{proto: 14, wantFlags: false, wantLen: 24},
	} {
		c, fake := openFakeConn(t, tc.proto)
		ctx := context.Background()
		if err := c.AddTransientLinkKey(ctx, ezsp.WildcardEUI64, ezsp.ZigBeeAlliance09); err != nil {
			t.Fatalf("v%d AddTransientLinkKey: %v", tc.proto, err)
		}
		keys := fake.TransientKeys()
		if len(keys) != 1 {
			t.Fatalf("v%d transient keys %+v, want 1", tc.proto, keys)
		}
		rec := keys[0]
		if rec.FrameID != ezsp.IDImportTransientKey {
			t.Fatalf("v%d frame id %#04x, want importTransientKey %#04x", tc.proto, rec.FrameID, ezsp.IDImportTransientKey)
		}
		if !rec.EUI64.IsWildcard() || rec.Key != ezsp.ZigBeeAlliance09 {
			t.Fatalf("v%d record eui %s key %x, want wildcard + ZigBeeAlliance09", tc.proto, rec.EUI64, rec.Key)
		}
		if rec.HasFlags != tc.wantFlags || len(rec.Raw) != tc.wantLen {
			t.Fatalf("v%d flags=%v rawlen=%d, want flags=%v len=%d", tc.proto, rec.HasFlags, len(rec.Raw), tc.wantFlags, tc.wantLen)
		}

		fake.SetTransientKeyStatus(1)
		if err := c.AddTransientLinkKey(ctx, ezsp.WildcardEUI64, ezsp.ZigBeeAlliance09); err == nil {
			t.Fatalf("v%d AddTransientLinkKey must surface NCP error status", tc.proto)
		}
		fake.SetTransientKeyStatus(0)
	}
}

func TestClearTransientLinkKeysWire(t *testing.T) {
	c, fake := openFakeConn(t, 13)
	ctx := context.Background()
	if err := c.ClearTransientLinkKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if got := fake.ClearTransientCalls(); got != 1 {
		t.Fatalf("clear calls %d, want 1", got)
	}
	found := false
	for _, id := range fake.Calls() {
		if id == ezsp.IDClearTransientLinkKeys {
			found = true
		}
	}
	if !found {
		t.Fatalf("calls %v missing clearTransientLinkKeys %#04x", fake.Calls(), ezsp.IDClearTransientLinkKeys)
	}
}
