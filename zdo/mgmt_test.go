package zdo

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
)

func TestNeighborEntryCodec(t *testing.T) {
	eui, _ := ezsp.ParseEUI64("00124b00abcdef01")
	epid, _ := ezsp.ParseEUI64("0000000000000000")
	want := NeighborEntry{
		ExtendedPANID: epid, EUI64: eui, NWK: 0xab12,
		DeviceType: 1, RxOnWhenIdle: 1, Relationship: 0, PermitJoining: 1,
		Depth: 2, LQI: 199,
	}
	p := EncodeNeighborEntry(want)
	if len(p) != 22 {
		t.Fatalf("len %d want 22: %x", len(p), p)
	}
	// Packed byte: deviceType(2) | rxOn(2<<2) | relationship(3<<4).
	if p[18] != 0x05 {
		t.Fatalf("packed1 %#02x want 0x05", p[18])
	}
	if p[19] != 1 || p[20] != 2 || p[21] != 199 {
		t.Fatalf("tail %x", p[18:])
	}
	got, err := DecodeNeighborEntry(p)
	if err != nil || got != want {
		got2 := got
		t.Fatalf("got %+v err=%v want %+v", got2, err, want)
	}
	if _, err := DecodeNeighborEntry(p[:21]); err == nil {
		t.Fatal("short entry accepted")
	}
}

func TestRoutingEntryCodec(t *testing.T) {
	want := RoutingEntry{
		Destination: 0x2222, Status: 4, MemoryConstrained: true,
		ManyToOne: false, RouteRecordRequired: true, NextHop: 0x1111,
	}
	p := EncodeRoutingEntry(want)
	if len(p) != 5 {
		t.Fatalf("len %d want 5", len(p))
	}
	// Packed: status(4) | mem(0x08) | routeRecordRequired(0x20) = 0x2c.
	if p[2] != 0x2c {
		t.Fatalf("packed %#02x want 0x2c", p[2])
	}
	got, err := DecodeRoutingEntry(p)
	if err != nil || got != want {
		t.Fatalf("got %+v err=%v want %+v", got, err, want)
	}
	if _, err := DecodeRoutingEntry(p[:4]); err == nil {
		t.Fatal("short entry accepted")
	}
}

// pagingTransport serves canned Mgmt pages keyed by StartIndex taken
// from the request body (seq, startIndex).
type pagingTransport struct {
	lqiPages map[byte][]byte
	rtgPages map[byte][]byte
	lastReq  uint16
	lastBody []byte
	waitErr  error
	block    bool
}

func (s *pagingTransport) NextSeq() byte { return 9 }
func (s *pagingTransport) SendUnicast(_ context.Context, _ uint16, aps ezsp.APSFrame, _ byte, msg []byte) (byte, error) {
	s.lastReq = aps.ClusterID
	s.lastBody = append([]byte(nil), msg...)
	return 9, nil
}
func (s *pagingTransport) SendBroadcast(_ context.Context, _ uint16, _ ezsp.APSFrame, _, _ byte, _ []byte) (byte, error) {
	return 9, nil
}
func (s *pagingTransport) LookupNodeIdByEUI64(_ context.Context, _ ezsp.EUI64) (uint16, error) {
	return 0x1111, nil
}
func (s *pagingTransport) WaitZDO(ctx context.Context, _ uint16, _ byte, _ time.Duration) (ezsp.IncomingMessage, error) {
	if s.block {
		<-ctx.Done()
		return ezsp.IncomingMessage{}, ctx.Err()
	}
	if s.waitErr != nil {
		return ezsp.IncomingMessage{}, s.waitErr
	}
	start := s.lastBody[1]
	pages := s.lqiPages
	if s.lastReq == ClusterMgmtRtgReq {
		pages = s.rtgPages
	}
	return ezsp.IncomingMessage{Contents: pages[start]}, nil
}

func neigh(nwk uint16, lqi byte) NeighborEntry {
	euiBytes := make([]byte, 8)
	binary.LittleEndian.PutUint16(euiBytes, nwk)
	eui, _ := ezsp.DecodeEUI64LE(euiBytes)
	return NeighborEntry{EUI64: eui, NWK: nwk, DeviceType: 1, LQI: lqi}
}

func TestMgmtLqiPagination(t *testing.T) {
	all := []NeighborEntry{neigh(0x0001, 10), neigh(0x0002, 20), neigh(0x0003, 30), neigh(0x0004, 40), neigh(0x0005, 50)}
	tr := &pagingTransport{lqiPages: map[byte][]byte{
		0: EncodeMgmtLqiRsp(9, StatusSuccess, 5, 0, all[0:2]),
		2: EncodeMgmtLqiRsp(9, StatusSuccess, 5, 2, all[2:4]),
		4: EncodeMgmtLqiRsp(9, StatusSuccess, 5, 4, all[4:5]),
	}}
	c := &Client{T: tr}
	got, err := c.MgmtLqi(context.Background(), 0x1111)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d entries %+v", len(got), got)
	}
	for i := range all {
		if got[i] != all[i] {
			t.Fatalf("entry %d got %+v want %+v", i, got[i], all[i])
		}
	}
	// Single-page API returns header metadata.
	page, entries, err := c.MgmtLqiPage(context.Background(), 0x1111, 2)
	if err != nil || page.Total != 5 || page.StartIndex != 2 || len(entries) != 2 {
		t.Fatalf("page %+v entries %d err=%v", page, len(entries), err)
	}
}

func TestMgmtRtgPagination(t *testing.T) {
	all := []RoutingEntry{
		{Destination: 0x2222, Status: 0, NextHop: 0x1111},
		{Destination: 0x3333, Status: 1, NextHop: 0x1111},
		{Destination: 0x4444, Status: 3, NextHop: 0xFFFF},
	}
	tr := &pagingTransport{rtgPages: map[byte][]byte{
		0: EncodeMgmtRtgRsp(9, StatusSuccess, 3, 0, all[0:2]),
		2: EncodeMgmtRtgRsp(9, StatusSuccess, 3, 2, all[2:3]),
	}}
	c := &Client{T: tr}
	got, err := c.MgmtRtg(context.Background(), 0x1111)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d %+v", len(got), got)
	}
	for i := range all {
		if got[i] != all[i] {
			t.Fatalf("entry %d got %+v want %+v", i, got[i], all[i])
		}
	}
}

func TestMgmtErrorStatusAndContext(t *testing.T) {
	tr := &pagingTransport{lqiPages: map[byte][]byte{
		0: EncodeMgmtLqiRsp(9, 0x86, 0, 0, nil),
	}}
	c := &Client{T: tr}
	if _, err := c.MgmtLqi(context.Background(), 0x1111); err == nil {
		t.Fatal("error status accepted")
	}

	// Cancellation during a page wait surfaces promptly.
	tr2 := &pagingTransport{block: true}
	c2 := &Client{T: tr2}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c2.MgmtLqi(ctx, 0x1111)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled walk succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("walk did not honour context cancellation")
	}

	// Pre-cancelled context fails before any traffic.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := c.MgmtLqi(ctx2, 0x1111); err == nil {
		t.Fatal("pre-cancelled walk succeeded")
	}
}
