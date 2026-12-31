package ncp

import (
	"context"
	"fmt"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

// ClusterReadHandler serves profile-wide Read Attributes requests sent to a
// local cluster server on the coordinator endpoint. It returns the attribute
// reports it can serve; requested attributes without a report are answered
// with StatusUnsupportedAttribute.
type ClusterReadHandler func(ctx context.Context, msg ezsp.IncomingMessage, f zcl.Frame, ids []uint16) ([]zcl.AttributeReport, error)

// RegisterClusterReadHandler registers (or replaces) the local Read Attributes
// server handler for a cluster. Passing a nil handler removes it.
func (h *Host) RegisterClusterReadHandler(cluster uint16, handler ClusterReadHandler) {
	h.handlersMu.Lock()
	defer h.handlersMu.Unlock()
	if handler == nil {
		delete(h.readHandlers, cluster)
		return
	}
	if h.readHandlers == nil {
		h.readHandlers = make(map[uint16]ClusterReadHandler)
	}
	h.readHandlers[cluster] = handler
}

func (h *Host) handleReadAttributes(ctx context.Context, msg ezsp.IncomingMessage, zf zcl.Frame) {
	ids, err := zcl.ParseReadAttributes(zf.Payload)
	if err != nil {
		return
	}
	ieee, _ := h.S.EZSP().LookupEUI64ByNodeId(ctx, msg.Sender)
	h.handlersMu.RLock()
	handler := h.readHandlers[msg.APS.ClusterID]
	h.handlersMu.RUnlock()
	if handler == nil {
		h.emit(Event{
			Kind: EventReadRequest, IEEE: ieee, NWK: msg.Sender,
			Endpoint: msg.APS.SourceEndpoint, Cluster: msg.APS.ClusterID,
			Command: zf.Command, Payload: append([]byte(nil), zf.Payload...),
			ManufCode: zf.ManufacturerCode, DirectionToClient: zf.DirectionToClient,
			Message: fmt.Sprintf("zcl read %d attrs (no handler)", len(ids)),
		})
		return
	}
	reports, err := handler(ctx, msg, zf, ids)
	if err != nil {
		return
	}
	resp := zcl.Frame{
		Seq:                  zf.Seq,
		Command:              zcl.CmdReadAttributesResponse,
		Payload:              zcl.EncodeReadAttributesResponse(ids, reports),
		DirectionToClient:    true,
		DisableDefaultResp:   true,
		ManufacturerSpecific: zf.ManufacturerSpecific,
		ManufacturerCode:     zf.ManufacturerCode,
	}
	srcEP := msg.APS.DestinationEndpoint
	if srcEP == 0 {
		srcEP = zcl.LocalHAEndpoint
	}
	aps := ezsp.APSFrame{
		ProfileID:           ezsp.ProfileHA,
		ClusterID:           msg.APS.ClusterID,
		SourceEndpoint:      srcEP,
		DestinationEndpoint: msg.APS.SourceEndpoint,
		Options:             ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery | ezsp.APSOptionEncryption,
		Sequence:            zf.Seq,
	}
	_, _ = h.SendUnicast(ctx, msg.Sender, aps, zf.Seq, zcl.Encode(resp))
	h.emit(Event{
		Kind: EventReadRequest, IEEE: ieee, NWK: msg.Sender,
		Endpoint: msg.APS.SourceEndpoint, Cluster: msg.APS.ClusterID,
		Command: zf.Command, Payload: append([]byte(nil), zf.Payload...),
		ManufCode: zf.ManufacturerCode, DirectionToClient: zf.DirectionToClient,
		Message: fmt.Sprintf("zcl read %d attrs", len(ids)),
	})
}

func (h *Host) handleClusterCommand(ctx context.Context, msg ezsp.IncomingMessage, zf zcl.Frame) {
	ieee, _ := h.S.EZSP().LookupEUI64ByNodeId(ctx, msg.Sender)
	ep := msg.APS.SourceEndpoint
	cluster := msg.APS.ClusterID
	attrs := converter.DecodeStandardCommand(ieee, msg.Sender, ep, cluster, zf)
	if rec, ok := h.Catalog.Get(ieee); ok {
		if def, ok := h.Converters.MatchIASZone(rec.Manufacturer, rec.Model, h.iasZoneType(ieee)); ok {
			var extra []converter.Event
			if def.FromCommand != nil {
				extra = append(extra, def.FromCommand(ieee, msg.Sender, ep, cluster, zf)...)
			}
			if def.OnCommand != nil {
				extra = append(extra, def.OnCommand(ieee, msg.Sender, ep, cluster, zf)...)
			}
			if cluster == zcl.ClusterIASZone && def.FromIASZone != nil {
				extra = append(extra, def.FromIASZone(ieee, msg.Sender, ep, cluster, zf)...)
			}
			if cluster >= 0xfc00 && len(extra) > 0 {
				attrs = extra
			} else {
				attrs = mergeCommandAttrs(attrs, extra)
			}
		}
	}
	if cluster == zcl.ClusterIASZone && zf.Command == zcl.CmdZoneEnrollRequest {
		_ = h.ZCL.IASZoneEnrollResponse(ctx, msg.Sender, ep,
			zcl.ZoneEnrollSuccess, zcl.DefaultZoneID)
	}
	h.emit(Event{
		Kind: EventCommand, IEEE: ieee, NWK: msg.Sender,
		Endpoint: ep, Cluster: cluster, Command: zf.Command,
		Payload: append([]byte(nil), zf.Payload...), ManufCode: zf.ManufacturerCode,
		DirectionToClient: zf.DirectionToClient,
		Attrs:             stampLinkMetrics(attrs, msg),
		LastHopLQI:        msg.LastHopLQI, LastHopRSSI: msg.LastHopRSSI,
		Message: fmt.Sprintf("zcl cmd 0x%02x", zf.Command),
	})
}

// mergeCommandAttrs appends converter events, replacing standard events with
// the same key so converters can override zone-type-specific semantics while
// still enriching the standard decode with extra events.
func mergeCommandAttrs(base, extra []converter.Event) []converter.Event {
	if len(extra) == 0 {
		return base
	}
	out := append([]converter.Event(nil), base...)
	for _, ev := range extra {
		replaced := false
		for i := range out {
			if out[i].Key == ev.Key {
				out[i] = ev
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, ev)
		}
	}
	return out
}
