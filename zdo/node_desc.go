package zdo

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/jfriend/zncp/ezsp"
)

// LogicalType values persisted on device.Record (#19). The empty
// string means "unknown" (no Node_Desc_rsp received).
const (
	LogicalTypeCoordinator = "coordinator"
	LogicalTypeRouter      = "router"
	LogicalTypeEndDevice   = "end_device"
)

// NodeDescriptor is the ZDO Node Descriptor (spec §2.3.2.3). Zncp
// only needs the LogicalType, but the full fixed-size descriptor is
// parsed so frame layout stays explicit.
type NodeDescriptor struct {
	// LogicalType is "coordinator", "router", "end_device", or ""
	// for a reserved/unknown value.
	LogicalType          string
	ManufacturerCode     uint16
	ServerMask           uint16
	DescriptorCapability byte
}

// nodeDescriptorSize is the fixed Node Descriptor size before any
// trailing TLVs in Node_Desc_rsp.
const nodeDescriptorSize = 13

// LogicalTypeName maps the 3-bit logical-type field (bits 0-2 of
// descriptor byte 0) to its name, or "" for reserved values.
func LogicalTypeName(v byte) string {
	switch v & 0x07 {
	case 0:
		return LogicalTypeCoordinator
	case 1:
		return LogicalTypeRouter
	case 2:
		return LogicalTypeEndDevice
	default:
		return ""
	}
}

// LogicalTypeValue maps a LogicalType name to its 3-bit field value.
func LogicalTypeValue(name string) (byte, bool) {
	switch name {
	case LogicalTypeCoordinator:
		return 0, true
	case LogicalTypeRouter:
		return 1, true
	case LogicalTypeEndDevice:
		return 2, true
	default:
		return 0, false
	}
}

// ParseNodeDescriptor parses a Node Descriptor starting at the
// logical-type byte. Trailing bytes beyond the fixed descriptor
// (Node_Desc_rsp TLVs) are ignored.
func ParseNodeDescriptor(p []byte) (NodeDescriptor, error) {
	if len(p) < 1 {
		return NodeDescriptor{}, fmt.Errorf("zdo: short node descriptor")
	}
	nd := NodeDescriptor{LogicalType: LogicalTypeName(p[0])}
	if len(p) >= 5 {
		nd.ManufacturerCode = binary.LittleEndian.Uint16(p[3:5])
	}
	if len(p) >= 10 {
		nd.ServerMask = binary.LittleEndian.Uint16(p[8:10])
	}
	if len(p) >= 13 {
		nd.DescriptorCapability = p[12]
	}
	return nd, nil
}

// EncodeNodeDescriptor marshals a Node Descriptor (fake NCP / tests).
// Only the fields zncp reads are populated from nd; the rest are zero.
func EncodeNodeDescriptor(nd NodeDescriptor) []byte {
	out := make([]byte, nodeDescriptorSize)
	if v, ok := LogicalTypeValue(nd.LogicalType); ok {
		out[0] = v
	}
	binary.LittleEndian.PutUint16(out[3:5], nd.ManufacturerCode)
	binary.LittleEndian.PutUint16(out[8:10], nd.ServerMask)
	out[12] = nd.DescriptorCapability
	return out
}

// EncodeNodeDescRsp builds a Node_Desc_rsp payload (seq, status,
// NWKAddrOfInterest, descriptor) for the fake NCP and tests.
func EncodeNodeDescRsp(seq, status byte, nwk uint16, nd NodeDescriptor) []byte {
	out := []byte{seq, status}
	out = binary.LittleEndian.AppendUint16(out, nwk)
	if status == StatusSuccess {
		out = append(out, EncodeNodeDescriptor(nd)...)
	}
	return out
}

// ParseNodeDescRsp parses a Node_Desc_rsp payload after the seq byte
// handling in Contents[0]: status, NWKAddrOfInterest, descriptor.
func ParseNodeDescRsp(contents []byte) (NodeDescriptor, error) {
	// seq(1) + status(1) + nwk(2) + descriptor
	if len(contents) < 4 {
		return NodeDescriptor{}, fmt.Errorf("zdo: short node_desc_rsp")
	}
	if contents[1] != StatusSuccess {
		return NodeDescriptor{}, fmt.Errorf("zdo: node_desc status 0x%02x", contents[1])
	}
	return ParseNodeDescriptor(contents[4:])
}

// NodeDescriptor sends ZDO Node_Desc_req (0x0002) to nwk and returns
// the parsed descriptor from Node_Desc_rsp (0x8002) (#19).
func (c *Client) NodeDescriptor(ctx context.Context, nwk uint16) (NodeDescriptor, error) {
	var req [2]byte
	binary.LittleEndian.PutUint16(req[:], nwk)
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{
		ProfileID: ezsp.ProfileZDO, ClusterID: ClusterNodeDescReq,
		Options: ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery, Sequence: seq,
	}
	body := append([]byte{seq}, req[:]...)
	if _, err := c.T.SendUnicast(ctx, nwk, aps, seq, body); err != nil {
		return NodeDescriptor{}, err
	}
	msg, err := c.T.WaitZDO(ctx, ClusterNodeDescRsp, seq, defaultZDOTimeout)
	if err != nil {
		return NodeDescriptor{}, err
	}
	return ParseNodeDescRsp(msg.Contents)
}
