package ncp

import (
	"context"
	"fmt"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zdo"
)

// MgmtLqi returns the full neighbor table of the device at nwk via
// paginated ZDO Mgmt_Lqi_req, honouring ctx deadlines/cancellation
// between pages so callers can stagger router walks without waking
// sleepy end devices (#18). Mgmt_Lqi carries LQI only; the final
// hop's RSSI comes from passive LastHop metrics (#17).
func (h *Host) MgmtLqi(ctx context.Context, nwk uint16) ([]zdo.NeighborEntry, error) {
	return h.ZDO.MgmtLqi(ctx, nwk)
}

// MgmtRtg returns the full routing table of the device at nwk via
// paginated ZDO Mgmt_Rtg_req (#18).
func (h *Host) MgmtRtg(ctx context.Context, nwk uint16) ([]zdo.RoutingEntry, error) {
	return h.ZDO.MgmtRtg(ctx, nwk)
}

// NeighborTable walks the coordinator's own neighbor table using
// neighborCount + getNeighbor (#18).
func (h *Host) NeighborTable(ctx context.Context) ([]ezsp.Neighbor, error) {
	ez := h.S.EZSP()
	count, err := ez.NeighborCount(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ezsp.Neighbor, 0, count)
	for i := byte(0); i < count; i++ {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n, err := ez.GetNeighbor(ctx, i)
		if err != nil {
			return out, fmt.Errorf("ncp: neighbor table index %d: %w", i, err)
		}
		out = append(out, n)
	}
	return out, nil
}

// RouteTable walks the coordinator's own route table using
// getConfigurationValue(ROUTE_TABLE_SIZE) + getRouteTableEntry,
// skipping unused entries (destination 0xFFFF) (#18).
func (h *Host) RouteTable(ctx context.Context) ([]ezsp.RouteTableEntry, error) {
	ez := h.S.EZSP()
	size, err := ez.GetConfigurationValue(ctx, ezsp.ConfigRouteTableSize)
	if err != nil {
		return nil, err
	}
	out := []ezsp.RouteTableEntry{}
	for i := uint16(0); i < size; i++ {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		e, err := ez.GetRouteTableEntry(ctx, byte(i))
		if err != nil {
			return out, fmt.Errorf("ncp: route table index %d: %w", i, err)
		}
		if e.Destination == 0xFFFF {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}
