package zdo

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/jfriend/zncp/ezsp"
)

// Management cluster IDs (Zigbee spec §2.4.3).
const (
	ClusterMgmtLqiReq uint16 = 0x0031
	ClusterMgmtLqiRsp uint16 = 0x8031
	ClusterMgmtRtgReq uint16 = 0x0032
	ClusterMgmtRtgRsp uint16 = 0x8032
)

// NeighborEntry is one Mgmt_Lqi_rsp NeighborTableList record
// (spec Table 2-102, 22 bytes on the wire). Mgmt_Lqi returns LQI
// only — there is no RSSI in this response (#18).
type NeighborEntry struct {
	ExtendedPANID ezsp.EUI64
	// EUI64 is the neighbor's extended address, or all-0xFF when
	// unknown to the responding device.
	EUI64         ezsp.EUI64
	NWK           uint16
	DeviceType    byte // 0=coordinator 1=router 2=end device 3=unknown
	RxOnWhenIdle  byte // 0=off 1=on 2=unknown
	Relationship  byte // 0=parent 1=child 2=sibling 3=none of the above
	PermitJoining byte // 0=no 1=yes 2=unknown
	Depth         byte // tree depth; 0 = coordinator
	LQI           byte // estimated link quality, 0-255
}

// neighborEntrySize is the wire size of one NeighborTableList record.
const neighborEntrySize = 22

func DecodeNeighborEntry(p []byte) (NeighborEntry, error) {
	if len(p) < neighborEntrySize {
		return NeighborEntry{}, fmt.Errorf("zdo: short neighbor entry (%d bytes)", len(p))
	}
	extPAN, err := ezsp.DecodeEUI64LE(p[0:8])
	if err != nil {
		return NeighborEntry{}, err
	}
	extAddr, err := ezsp.DecodeEUI64LE(p[8:16])
	if err != nil {
		return NeighborEntry{}, err
	}
	return NeighborEntry{
		ExtendedPANID: extPAN,
		EUI64:         extAddr,
		NWK:           binary.LittleEndian.Uint16(p[16:18]),
		DeviceType:    p[18] & 0x03,
		RxOnWhenIdle:  (p[18] >> 2) & 0x03,
		Relationship:  (p[18] >> 4) & 0x07,
		PermitJoining: p[19] & 0x03,
		Depth:         p[20],
		LQI:           p[21],
	}, nil
}

// EncodeNeighborEntry marshals one record (fake NCP / tests).
func EncodeNeighborEntry(e NeighborEntry) []byte {
	out := make([]byte, 0, neighborEntrySize)
	out = append(out, ezsp.EncodeEUI64LE(e.ExtendedPANID)...)
	out = append(out, ezsp.EncodeEUI64LE(e.EUI64)...)
	out = binary.LittleEndian.AppendUint16(out, e.NWK)
	out = append(out,
		(e.DeviceType&0x03)|((e.RxOnWhenIdle&0x03)<<2)|((e.Relationship&0x07)<<4),
		e.PermitJoining&0x03,
		e.Depth,
		e.LQI,
	)
	return out
}

// RoutingEntry is one Mgmt_Rtg_rsp RoutingTableList record
// (spec Table 2-104, 5 bytes on the wire).
type RoutingEntry struct {
	Destination         uint16
	Status              byte // 0=active 1=discovery underway 2=discovery failed 3=inactive 4=validation underway
	MemoryConstrained   bool
	ManyToOne           bool
	RouteRecordRequired bool
	Reserved            byte // 2 bits
	NextHop             uint16
}

// routingEntrySize is the wire size of one RoutingTableList record.
const routingEntrySize = 5

func DecodeRoutingEntry(p []byte) (RoutingEntry, error) {
	if len(p) < routingEntrySize {
		return RoutingEntry{}, fmt.Errorf("zdo: short routing entry (%d bytes)", len(p))
	}
	return RoutingEntry{
		Destination:         binary.LittleEndian.Uint16(p[0:2]),
		Status:              p[2] & 0x07,
		MemoryConstrained:   p[2]&0x08 != 0,
		ManyToOne:           p[2]&0x10 != 0,
		RouteRecordRequired: p[2]&0x20 != 0,
		Reserved:            (p[2] >> 6) & 0x03,
		NextHop:             binary.LittleEndian.Uint16(p[3:5]),
	}, nil
}

// EncodeRoutingEntry marshals one record (fake NCP / tests).
func EncodeRoutingEntry(e RoutingEntry) []byte {
	out := make([]byte, 0, routingEntrySize)
	out = binary.LittleEndian.AppendUint16(out, e.Destination)
	packed := (e.Status & 0x07) | ((e.Reserved & 0x03) << 6)
	if e.MemoryConstrained {
		packed |= 0x08
	}
	if e.ManyToOne {
		packed |= 0x10
	}
	if e.RouteRecordRequired {
		packed |= 0x20
	}
	out = append(out, packed)
	out = binary.LittleEndian.AppendUint16(out, e.NextHop)
	return out
}

// MgmtPage is one paginated Mgmt_Lqi_rsp/Mgmt_Rtg_rsp page header.
type MgmtPage struct {
	// Total is the device's total entry count (unique addresses for LQI).
	Total byte
	// StartIndex is the index of the first entry in Entries.
	StartIndex byte
	Entries    int // number of entries in this page (len of the entry slice)
}

// parseMgmtHeader validates seq/status and returns total/start/count.
func parseMgmtHeader(op string, contents []byte) (total, start, count byte, err error) {
	if len(contents) < 5 {
		return 0, 0, 0, fmt.Errorf("zdo: short %s_rsp", op)
	}
	if contents[1] != StatusSuccess {
		return 0, 0, 0, fmt.Errorf("zdo: %s status 0x%02x", op, contents[1])
	}
	return contents[2], contents[3], contents[4], nil
}

// EncodeMgmtLqiRsp builds an Mgmt_Lqi_rsp payload (fake NCP / tests).
func EncodeMgmtLqiRsp(seq, status, total, startIndex byte, entries []NeighborEntry) []byte {
	out := []byte{seq, status}
	if status != StatusSuccess {
		return out
	}
	out = append(out, total, startIndex, byte(len(entries)))
	for _, e := range entries {
		out = append(out, EncodeNeighborEntry(e)...)
	}
	return out
}

// EncodeMgmtRtgRsp builds an Mgmt_Rtg_rsp payload (fake NCP / tests).
func EncodeMgmtRtgRsp(seq, status, total, startIndex byte, entries []RoutingEntry) []byte {
	out := []byte{seq, status}
	if status != StatusSuccess {
		return out
	}
	out = append(out, total, startIndex, byte(len(entries)))
	for _, e := range entries {
		out = append(out, EncodeRoutingEntry(e)...)
	}
	return out
}

func (c *Client) mgmtPage(ctx context.Context, nwk uint16, reqCluster, rspCluster uint16, startIndex byte) (ezsp.IncomingMessage, error) {
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{
		ProfileID: ezsp.ProfileZDO, ClusterID: reqCluster,
		Options: ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery, Sequence: seq,
	}
	body := []byte{seq, startIndex}
	if _, err := c.T.SendUnicast(ctx, nwk, aps, seq, body); err != nil {
		return ezsp.IncomingMessage{}, err
	}
	return c.T.WaitZDO(ctx, rspCluster, seq, defaultZDOTimeout)
}

// MgmtLqiPage fetches one Mgmt_Lqi page starting at startIndex (#18).
func (c *Client) MgmtLqiPage(ctx context.Context, nwk uint16, startIndex byte) (page MgmtPage, entries []NeighborEntry, err error) {
	msg, err := c.mgmtPage(ctx, nwk, ClusterMgmtLqiReq, ClusterMgmtLqiRsp, startIndex)
	if err != nil {
		return MgmtPage{}, nil, err
	}
	total, start, count, err := parseMgmtHeader("mgmt_lqi", msg.Contents)
	if err != nil {
		return MgmtPage{}, nil, err
	}
	body := msg.Contents[5:]
	if len(body) < int(count)*neighborEntrySize {
		return MgmtPage{}, nil, fmt.Errorf("zdo: short mgmt_lqi entry list")
	}
	for i := 0; i < int(count); i++ {
		e, err := DecodeNeighborEntry(body[i*neighborEntrySize:])
		if err != nil {
			return MgmtPage{}, nil, err
		}
		entries = append(entries, e)
	}
	return MgmtPage{Total: total, StartIndex: start, Entries: len(entries)}, entries, nil
}

// MgmtLqi walks all Mgmt_Lqi pages for nwk and returns the full
// neighbor table. Pagination honours ctx between pages so callers
// can stagger router walks (#18).
func (c *Client) MgmtLqi(ctx context.Context, nwk uint16) ([]NeighborEntry, error) {
	var out []NeighborEntry
	for start := byte(0); ; {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		page, entries, err := c.MgmtLqiPage(ctx, nwk, start)
		if err != nil {
			return out, err
		}
		out = append(out, entries...)
		next := int(page.StartIndex) + len(entries)
		if len(entries) == 0 || next >= int(page.Total) {
			return out, nil
		}
		if next <= int(start) {
			return out, fmt.Errorf("zdo: mgmt_lqi pagination did not advance (start %d)", start)
		}
		start = byte(next)
	}
}

// MgmtRtgPage fetches one Mgmt_Rtg page starting at startIndex (#18).
func (c *Client) MgmtRtgPage(ctx context.Context, nwk uint16, startIndex byte) (page MgmtPage, entries []RoutingEntry, err error) {
	msg, err := c.mgmtPage(ctx, nwk, ClusterMgmtRtgReq, ClusterMgmtRtgRsp, startIndex)
	if err != nil {
		return MgmtPage{}, nil, err
	}
	total, start, count, err := parseMgmtHeader("mgmt_rtg", msg.Contents)
	if err != nil {
		return MgmtPage{}, nil, err
	}
	body := msg.Contents[5:]
	if len(body) < int(count)*routingEntrySize {
		return MgmtPage{}, nil, fmt.Errorf("zdo: short mgmt_rtg entry list")
	}
	for i := 0; i < int(count); i++ {
		e, err := DecodeRoutingEntry(body[i*routingEntrySize:])
		if err != nil {
			return MgmtPage{}, nil, err
		}
		entries = append(entries, e)
	}
	return MgmtPage{Total: total, StartIndex: start, Entries: len(entries)}, entries, nil
}

// MgmtRtg walks all Mgmt_Rtg pages for nwk and returns the full
// routing table (#18).
func (c *Client) MgmtRtg(ctx context.Context, nwk uint16) ([]RoutingEntry, error) {
	var out []RoutingEntry
	for start := byte(0); ; {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		page, entries, err := c.MgmtRtgPage(ctx, nwk, start)
		if err != nil {
			return out, err
		}
		out = append(out, entries...)
		next := int(page.StartIndex) + len(entries)
		if len(entries) == 0 || next >= int(page.Total) {
			return out, nil
		}
		if next <= int(start) {
			return out, fmt.Errorf("zdo: mgmt_rtg pagination did not advance (start %d)", start)
		}
		start = byte(next)
	}
}
