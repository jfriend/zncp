package ezsp

import (
	"context"
	"encoding/binary"
)

// Frame IDs for coordinator neighbor/route table reads (UG100).
const (
	IDGetNeighbor        uint16 = 0x0079
	IDNeighborCount      uint16 = 0x007A
	IDGetRouteTableEntry uint16 = 0x007B
)

// EmberNodeType / route status values used in table entries.
const (
	RouteStatusActive            byte = 0
	RouteStatusDiscoveryUnderway byte = 1
	RouteStatusDiscoveryFailed   byte = 2
	RouteStatusUnused            byte = 3
	RouteStatusValidating        byte = 4
)

// Neighbor is EmberNeighborTableEntry (UG100): shortId,
// averageLqi, inCost, outCost, age, longId.
type Neighbor struct {
	NWK        uint16
	EUI64      EUI64
	AverageLQI byte
	InCost     byte
	OutCost    byte
	Age        byte
}

const neighborEntrySize = 2 + 1 + 1 + 1 + 1 + 8

// DecodeNeighbor parses one EmberNeighborTableEntry (no status byte).
func DecodeNeighbor(p []byte) (Neighbor, error) {
	if len(p) < neighborEntrySize {
		return Neighbor{}, ErrShort
	}
	eui, err := DecodeEUI64LE(p[6:14])
	if err != nil {
		return Neighbor{}, err
	}
	return Neighbor{
		NWK:        binary.LittleEndian.Uint16(p[0:2]),
		AverageLQI: p[2],
		InCost:     p[3],
		OutCost:    p[4],
		Age:        p[5],
		EUI64:      eui,
	}, nil
}

// EncodeNeighbor marshals one EmberNeighborTableEntry (fake / tests).
func EncodeNeighbor(n Neighbor) []byte {
	out := make([]byte, 0, neighborEntrySize)
	out = binary.LittleEndian.AppendUint16(out, n.NWK)
	out = append(out, n.AverageLQI, n.InCost, n.OutCost, n.Age)
	out = append(out, EncodeEUI64LE(n.EUI64)...)
	return out
}

// RouteTableEntry is EmberRouteTableEntry (UG100): destination,
// nextHop, status, age, concentratorType, routeRecordState.
type RouteTableEntry struct {
	Destination      uint16
	NextHop          uint16
	Status           byte
	Age              byte
	ConcentratorType byte
	RouteRecordState byte
}

const routeTableEntrySize = 2 + 2 + 1 + 1 + 1 + 1

// DecodeRouteTableEntry parses one EmberRouteTableEntry (no status).
func DecodeRouteTableEntry(p []byte) (RouteTableEntry, error) {
	if len(p) < routeTableEntrySize {
		return RouteTableEntry{}, ErrShort
	}
	return RouteTableEntry{
		Destination:      binary.LittleEndian.Uint16(p[0:2]),
		NextHop:          binary.LittleEndian.Uint16(p[2:4]),
		Status:           p[4],
		Age:              p[5],
		ConcentratorType: p[6],
		RouteRecordState: p[7],
	}, nil
}

// EncodeRouteTableEntry marshals one entry (fake NCP / tests).
func EncodeRouteTableEntry(e RouteTableEntry) []byte {
	out := make([]byte, 0, routeTableEntrySize)
	out = binary.LittleEndian.AppendUint16(out, e.Destination)
	out = binary.LittleEndian.AppendUint16(out, e.NextHop)
	out = append(out, e.Status, e.Age, e.ConcentratorType, e.RouteRecordState)
	return out
}

// tableStatus validates the status prefix of a getNeighbor /
// getRouteTableEntry response and returns the entry offset. Below
// EZSP v14 the status is an EmberStatus byte; from v14 it is an
// sl_status_t (uint32) (#18).
func (c *Conn) tableStatus(op string, p []byte) (int, error) {
	if c.Version().Protocol >= 14 {
		if len(p) < 4 {
			return 0, ErrShort
		}
		if st := binary.LittleEndian.Uint32(p[:4]); st != SLStatusOK {
			return 0, slErr(op, st)
		}
		return 4, nil
	}
	if len(p) < 1 {
		return 0, ErrShort
	}
	if p[0] != EmberSuccess {
		return 0, emberErr(op, p[0])
	}
	return 1, nil
}

// GetNeighbor returns the neighbor table entry at index (#18).
func (c *Conn) GetNeighbor(ctx context.Context, index byte) (Neighbor, error) {
	f, err := c.Call(ctx, IDGetNeighbor, []byte{index})
	if err != nil {
		return Neighbor{}, err
	}
	off, err := c.tableStatus("getNeighbor", f.Params)
	if err != nil {
		return Neighbor{}, err
	}
	return DecodeNeighbor(f.Params[off:])
}

// NeighborCount returns the number of active neighbor entries (#18).
func (c *Conn) NeighborCount(ctx context.Context) (byte, error) {
	f, err := c.Call(ctx, IDNeighborCount, nil)
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 1 {
		return 0, ErrShort
	}
	return f.Params[0], nil
}

// GetRouteTableEntry returns the route table entry at index (#18).
func (c *Conn) GetRouteTableEntry(ctx context.Context, index byte) (RouteTableEntry, error) {
	f, err := c.Call(ctx, IDGetRouteTableEntry, []byte{index})
	if err != nil {
		return RouteTableEntry{}, err
	}
	off, err := c.tableStatus("getRouteTableEntry", f.Params)
	if err != nil {
		return RouteTableEntry{}, err
	}
	return DecodeRouteTableEntry(f.Params[off:])
}
