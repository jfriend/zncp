package ezsp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jfriend/zncp/ash"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
)

func testAsh() ash.Options {
	return ash.Options{
		Window:        1,
		RSTAttempts:   3,
		RSTACKTimeout: 200 * time.Millisecond,
		AckTimeout:    200 * time.Millisecond,
	}
}

func TestSessionVersionAndNop(t *testing.T) {
	ncp := &fakencp.NCP{ProtocolVersion: 13, StackVersion: 0x7401}
	rw := ncp.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := ezsp.Open(ctx, rw, ezsp.Options{Ash: testAsh(), CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	v := c.Version()
	if v.Protocol != 13 || v.StackType != ezsp.StackTypeMesh || v.StackVersion != 0x7401 {
		t.Fatalf("%+v", v)
	}
	if err := c.Nop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSessionNegotiatesHigherVersion(t *testing.T) {
	ncp := &fakencp.NCP{ProtocolVersion: 14}
	rw := ncp.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := ezsp.Open(ctx, rw, ezsp.Options{Ash: testAsh(), CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.Version().Protocol != 14 {
		t.Fatalf("got %d", c.Version().Protocol)
	}
	if err := c.Nop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSessionRejectsOldVersion(t *testing.T) {
	ncp := &fakencp.NCP{ProtocolVersion: 8}
	rw := ncp.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := ezsp.Open(ctx, rw, ezsp.Options{Ash: testAsh(), CommandTimeout: time.Second})
	if !errors.Is(err, ezsp.ErrProtocolVersion) {
		t.Fatalf("err=%v", err)
	}
}
