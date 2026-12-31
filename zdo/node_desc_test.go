package zdo

import (
	"context"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
)

func TestParseNodeDescriptorLogicalType(t *testing.T) {
	cases := []struct {
		name string
		lt   string
	}{
		{"coordinator", LogicalTypeCoordinator},
		{"router", LogicalTypeRouter},
		{"end_device", LogicalTypeEndDevice},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := EncodeNodeDescriptor(NodeDescriptor{LogicalType: tc.lt, ManufacturerCode: 0x119c})
			nd, err := ParseNodeDescriptor(p)
			if err != nil {
				t.Fatal(err)
			}
			if nd.LogicalType != tc.lt {
				t.Fatalf("LogicalType = %q, want %q (raw byte %#02x)", nd.LogicalType, tc.lt, p[0])
			}
			if nd.ManufacturerCode != 0x119c {
				t.Fatalf("ManufacturerCode %#04x", nd.ManufacturerCode)
			}
		})
	}
	// Reserved logical-type values decode to "" (unknown), and only
	// bits 0-2 are the logical type.
	if got := LogicalTypeName(0x03); got != "" {
		t.Fatalf("reserved = %q, want empty", got)
	}
	if got := LogicalTypeName(0xf9); got != LogicalTypeRouter {
		t.Fatalf("bits 0-2 mask: got %q, want router", got)
	}
	if _, err := ParseNodeDescriptor(nil); err == nil {
		t.Fatal("empty descriptor accepted")
	}
}

func TestParseNodeDescRsp(t *testing.T) {
	p := EncodeNodeDescRsp(7, StatusSuccess, 0xab12, NodeDescriptor{LogicalType: LogicalTypeRouter})
	if p[0] != 7 || p[1] != StatusSuccess || p[2] != 0x12 || p[3] != 0xab {
		t.Fatalf("rsp header %x", p)
	}
	nd, err := ParseNodeDescRsp(p)
	if err != nil || nd.LogicalType != LogicalTypeRouter {
		t.Fatalf("%+v err=%v", nd, err)
	}
	// Trailing TLVs after the fixed descriptor are tolerated.
	p = append(p, 0x01, 0x02, 0x03)
	nd, err = ParseNodeDescRsp(p)
	if err != nil || nd.LogicalType != LogicalTypeRouter {
		t.Fatalf("with TLVs %+v err=%v", nd, err)
	}
	if _, err := ParseNodeDescRsp(EncodeNodeDescRsp(7, 0x86, 0xab12, NodeDescriptor{})); err == nil {
		t.Fatal("error status accepted")
	}
	if _, err := ParseNodeDescRsp([]byte{1, 0}); err == nil {
		t.Fatal("short rsp accepted")
	}
}

// stubTransport answers WaitZDO with a canned incoming message.
type stubTransport struct {
	rsp ezsp.IncomingMessage
	err error
}

func (s stubTransport) NextSeq() byte { return 42 }
func (s stubTransport) SendUnicast(_ context.Context, _ uint16, _ ezsp.APSFrame, _ byte, _ []byte) (byte, error) {
	return 42, nil
}
func (s stubTransport) SendBroadcast(_ context.Context, _ uint16, _ ezsp.APSFrame, _, _ byte, _ []byte) (byte, error) {
	return 42, nil
}
func (s stubTransport) LookupNodeIdByEUI64(_ context.Context, _ ezsp.EUI64) (uint16, error) {
	return 0xab12, nil
}
func (s stubTransport) WaitZDO(_ context.Context, _ uint16, _ byte, _ time.Duration) (ezsp.IncomingMessage, error) {
	return s.rsp, s.err
}

func TestNodeDescriptorClient(t *testing.T) {
	c := &Client{T: stubTransport{rsp: ezsp.IncomingMessage{
		Contents: EncodeNodeDescRsp(42, StatusSuccess, 0xab12, NodeDescriptor{LogicalType: LogicalTypeEndDevice}),
	}}}
	nd, err := c.NodeDescriptor(context.Background(), 0xab12)
	if err != nil || nd.LogicalType != LogicalTypeEndDevice {
		t.Fatalf("%+v err=%v", nd, err)
	}
	c = &Client{T: stubTransport{rsp: ezsp.IncomingMessage{
		Contents: EncodeNodeDescRsp(42, 0x86, 0xab12, NodeDescriptor{}),
	}}}
	if _, err := c.NodeDescriptor(context.Background(), 0xab12); err == nil {
		t.Fatal("error status accepted")
	}
}
