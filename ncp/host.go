package ncp

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
	"github.com/jfriend/zncp/zdo"
)

// Event kinds emitted by Host.
const (
	EventStack       = "stack"
	EventJoin        = "join"
	EventLeave       = "leave"
	EventAnnounce    = "announce"
	EventReport      = "report"
	EventCommand     = "command"
	EventReadRequest = "read_request"
	EventInfo        = "info"
	EventRawIncoming = "incoming"
	EventRouteRecord = "route_record"
)

// Event is a host-level notification for CLI / plugins.
type Event struct {
	Time              time.Time
	Kind              string
	Message           string
	IEEE              ezsp.EUI64
	NWK               uint16
	Endpoint          byte
	Cluster           uint16
	Command           byte
	Payload           []byte
	ManufCode         uint16
	DirectionToClient bool
	Attrs             []converter.Event
	// LastHopLQI (0-255) and LastHopRSSI (dBm) are the passive metrics
	// of the incoming frame this event came from, decoded from EZSP
	// incomingMessageHandler / incomingRouteRecordHandler (#17). Zero
	// on events not derived from a received frame.
	LastHopLQI  uint8
	LastHopRSSI int8
	// Relays is set only on EventRouteRecord events: the wire-order
	// relay list from incomingRouteRecordHandler.
	Relays []uint16
}

type pendingKey struct {
	cluster uint16
	seq     byte
	zcl     bool
	nwk     uint16
}

// Host is the long-running coordinator application on top of Session.
type Host struct {
	S          *Session
	Catalog    *device.Catalog
	Converters *converter.Registry
	ZDO        *zdo.Client
	ZCL        *zcl.Client

	mu       sync.Mutex
	pending  map[pendingKey]chan ezsp.IncomingMessage
	recent   map[pendingKey]ezsp.IncomingMessage // responses that raced ahead of Wait*
	events   chan Event
	coordEUI ezsp.EUI64
	hasCoord bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	handlersMu   sync.RWMutex
	readHandlers map[uint16]ClusterReadHandler

	iasMu        sync.RWMutex
	iasZoneTypes map[ezsp.EUI64]uint16

	clockMu sync.RWMutex
	now     func() time.Time
	loc     *time.Location

	loggerMu sync.RWMutex
	logger   *slog.Logger

	joinMu    sync.Mutex
	joinOpen  bool
	joinUntil time.Time // zero while joinOpen means indefinite (duration 255)

	routesMu sync.RWMutex
	routes   map[uint16]RouteRecord // passive relay chains by source NWK (#17)
	lastHop  map[uint16]LinkMetrics // latest passive LQI/RSSI by sender NWK (#17)
}

// RouteRecord is a passive per-source relay chain captured from EZSP
// incomingRouteRecordHandler (0x0059) (#17). Relays is the wire-order
// list (first hop from the source first, coordinator excluded); use
// Path for the full device -> ... -> coordinator chain.
type RouteRecord struct {
	SourceNWK   uint16
	SourceEUI64 ezsp.EUI64
	Relays      []uint16
	LastHopLQI  uint8
	LastHopRSSI int8
	MeasuredAt  time.Time
}

// Path returns the ordered NWK chain source -> relay(s) -> coordinator
// (0x0000). A direct 1-hop source has no relays, so its path is
// [source, 0x0000].
func (r RouteRecord) Path() []uint16 {
	path := make([]uint16, 0, len(r.Relays)+2)
	path = append(path, r.SourceNWK)
	path = append(path, r.Relays...)
	path = append(path, 0x0000)
	return path
}

// LinkMetrics is the latest passive last-hop reading for a sender.
type LinkMetrics struct {
	NWK        uint16
	LQI        uint8
	RSSI       int8
	MeasuredAt time.Time
}

// HostOptions configures StartHostWithOptions. The zero value is valid.
type HostOptions struct {
	// Logger receives the host's INFO diagnostics: the startup summary,
	// PermitJoin steps, and EZSP callback frames during pairing (#10).
	// Pass the caller's logger (for example the circrm service logger in
	// plugins/zncp) so these lines reach journalctl. When Logger is nil
	// the host uses slog.Default(): Go's default handler writes INFO to
	// stderr, so INFO is not discarded unless the embedding process
	// replaced slog.Default with a handler whose level is above INFO —
	// in that case pass an explicit Logger.
	Logger *slog.Logger
}

// SetLogger sets the host logger used for info-level diagnostics such as
// trustCenterJoinHandler decisions. A nil logger (or never calling
// SetLogger) falls back to slog.Default(), whose output reaches
// journalctl when the process runs under systemd. Prefer
// HostOptions.Logger via StartHostWithOptions when the logger must also
// receive the startup summary, which is emitted before StartHost
// returns; SetLogger remains for changing the logger after startup.
// It is safe for concurrent use.
func (h *Host) SetLogger(l *slog.Logger) {
	h.loggerMu.Lock()
	h.logger = l
	h.loggerMu.Unlock()
}

// Logger returns the effective host logger: the one set via
// HostOptions.Logger or SetLogger, or slog.Default() when none was set.
func (h *Host) Logger() *slog.Logger {
	return h.log()
}

func (h *Host) log() *slog.Logger {
	h.loggerMu.RLock()
	l := h.logger
	h.loggerMu.RUnlock()
	if l != nil {
		return l
	}
	return slog.Default()
}

// SetClock overrides the clock and location used by the local Time cluster
// server. A nil now function defaults to time.Now; a nil location defaults to
// time.Local. It is safe to call after StartHost.
func (h *Host) SetClock(now func() time.Time, loc *time.Location) {
	h.clockMu.Lock()
	h.now = now
	h.loc = loc
	h.clockMu.Unlock()
}

func (h *Host) clock() (time.Time, *time.Location) {
	h.clockMu.RLock()
	nowFn := h.now
	loc := h.loc
	h.clockMu.RUnlock()
	if nowFn == nil {
		nowFn = time.Now
	}
	if loc == nil {
		loc = time.Local
	}
	return nowFn(), loc
}

// StartHost builds a Host, registers the local HA endpoint, and starts the callback pump.
// If the session already registered the endpoint before bringing the network
// up (ResumeNetwork/FormNetwork/Restore), that registration is reused: a
// second addEndpoint would be rejected with EzspStatus 0x38 once NETWORK_UP,
// and 0x38 is never ignored for an endpoint this session did not register (#6).
func StartHost(ctx context.Context, s *Session, cat *device.Catalog, reg *converter.Registry) (*Host, error) {
	return StartHostWithOptions(ctx, s, cat, reg, HostOptions{})
}

// StartHostWithOptions is StartHost with options. opts.Logger, when set,
// receives the startup summary logged before this function returns, so
// embedders should pass their logger here rather than calling
// Host.SetLogger afterwards (#10).
func StartHostWithOptions(ctx context.Context, s *Session, cat *device.Catalog, reg *converter.Registry, opts HostOptions) (*Host, error) {
	if reg == nil {
		reg = converter.DefaultRegistry()
	}
	h := &Host{
		S:            s,
		Catalog:      cat,
		Converters:   reg,
		pending:      make(map[pendingKey]chan ezsp.IncomingMessage),
		recent:       make(map[pendingKey]ezsp.IncomingMessage),
		events:       make(chan Event, 128),
		readHandlers: make(map[uint16]ClusterReadHandler),
		iasZoneTypes: make(map[ezsp.EUI64]uint16),
		routes:       make(map[uint16]RouteRecord),
		lastHop:      make(map[uint16]LinkMetrics),
		logger:       opts.Logger,
	}
	h.ZDO = &zdo.Client{T: h}
	h.ZCL = &zcl.Client{T: h}
	h.RegisterClusterReadHandler(zcl.ClusterTime, func(_ context.Context, _ ezsp.IncomingMessage, _ zcl.Frame, ids []uint16) ([]zcl.AttributeReport, error) {
		now, loc := h.clock()
		return zcl.TimeAttributesAt(ids, now, loc), nil
	})

	if err := h.configureStack(ctx); err != nil {
		return nil, err
	}
	eui, err := s.EZSP().GetEui64(ctx)
	if err != nil {
		return nil, err
	}
	h.coordEUI = eui
	h.hasCoord = true
	h.logStartupSummary(ctx)

	pctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.wg.Add(1)
	go h.pump(pctx)
	return h, nil
}

func (h *Host) configureStack(ctx context.Context) error {
	// Ensure the pre-network stack config ran before the endpoint
	// below. On the usual Open -> Resume/Form -> StartHost path it
	// already ran inside Open, so this is a no-op once NETWORK_UP (#12).
	if err := h.S.ensureStackConfigured(ctx); err != nil {
		return err
	}
	ez := h.S.EZSP()
	// Trust Center policies are essential for Zigbee 3.0 joining, so a
	// failure here is fatal instead of silently leaving joins denied
	// (the previous PolicyTrustCenterDecision=0x07 bug, #8). The
	// message-contents policy only affects messageSentHandler
	// callbacks, which this host does not consume, so it is best-effort:
	// failures are logged rather than discarding them silently.
	if err := ez.SetPolicy(ctx, ezsp.PolicyTrustCenter, ezsp.DecisionAllowJoins|ezsp.DecisionAllowUnsecuredRejoin); err != nil {
		return fmt.Errorf("ncp: set trust center policy: %w", err)
	}
	// Allow Z3 devices to complete the TCLK update after associating
	// instead of leaving immediately when the TC ignores their
	// Trust Center link key request.
	if err := ez.SetPolicy(ctx, ezsp.PolicyTCKeyRequest, ezsp.DecisionAllowTCKeyRequestsAndSendCurrent); err != nil {
		return fmt.Errorf("ncp: set TC key request policy: %w", err)
	}
	if err := ez.SetPolicy(ctx, ezsp.PolicyMessageContents, ezsp.DecisionMessageTagAndContentsInCallback); err != nil {
		h.log().Warn("setPolicy message contents in callback failed", "error", err)
	}
	// Registers the endpoint only if this ASH session has not already.
	// When the caller used ResumeNetwork/FormNetwork/Restore first, the
	// endpoint is already on the (now NETWORK_UP) NCP and must not be
	// added again; when the network was brought up bypassing the session,
	// the resulting 0x38 propagates instead of being blanket-ignored.
	return h.S.ensureLocalEndpoint(ctx)
}

// logStartupSummary emits the one-line INFO startup diagnostic (#10):
// negotiated EZSP version, coordinator EUI64, and — once the NCP reports
// a network — channel, PAN ID, extended PAN ID, radio TX power, and the
// stack config values readable via getConfigurationValue. It doubles as
// a liveness check that the host logger reaches journalctl. Reads are
// best-effort: a failed Info/config read is noted or skipped rather
// than failing StartHost, which has already succeeded at this point.
func (h *Host) logStartupSummary(ctx context.Context) {
	ez := h.S.EZSP()
	ver := ez.Version()
	attrs := []slog.Attr{
		slog.Uint64("ezsp_protocol_version", uint64(ver.Protocol)),
		slog.Uint64("ezsp_stack_type", uint64(ver.StackType)),
		slog.String("ezsp_stack_version", fmt.Sprintf("0x%04x", ver.StackVersion)),
		slog.String("coordinator_eui64", h.coordEUI.String()),
	}
	inf, err := h.S.Info(ctx)
	if err != nil {
		attrs = append(attrs, slog.String("info_error", err.Error()))
		h.log().LogAttrs(ctx, slog.LevelInfo, "zncp coordinator startup", attrs...)
		return
	}
	attrs = append(attrs,
		slog.Uint64("node_id", uint64(inf.NodeID)),
		slog.String("network_status", ezsp.NetworkStatusName(inf.NetworkStatus)),
		slog.Bool("has_network", inf.HasNetwork),
	)
	if inf.HasNetwork {
		attrs = append(attrs,
			slog.String("node_type", ezsp.NodeTypeName(inf.NodeType)),
			slog.Uint64("channel", uint64(inf.Parameters.RadioChannel)),
			slog.String("pan_id", fmt.Sprintf("0x%04x", inf.Parameters.PANID)),
			slog.String("extended_pan_id", inf.Parameters.ExtendedPANID.Hex()),
			// EmberNetworkParameters.radioTxPower is a signed dBm value
			// encoded in one byte (negative dBm reads back above 0x7f).
			slog.Int64("radio_tx_power_dbm", int64(int8(inf.Parameters.RadioTxPower))),
			slog.Uint64("nwk_update_id", uint64(inf.Parameters.NWKUpdateID)),
			slog.String("channel_mask", fmt.Sprintf("0x%08x", inf.Parameters.Channels)),
		)
	}
	for _, cfg := range []struct {
		id   byte
		attr string
	}{
		{ezsp.ConfigPacketBufferCount, "config_packet_buffer_count"},
		{ezsp.ConfigAPSUnicastMessageCount, "config_aps_unicast_message_count"},
		{ezsp.ConfigBindingTableSize, "config_binding_table_size"},
		{ezsp.ConfigAddressTableSize, "config_address_table_size"},
		{ezsp.ConfigTCAddressCacheSize, "config_tc_address_cache_size"},
		{ezsp.ConfigSourceRouteTableSize, "config_source_route_table_size"},
		{ezsp.ConfigIndirectTransmissionTimeout, "config_indirect_transmission_timeout_ms"},
		{ezsp.ConfigFragmentWindowSize, "config_fragment_window_size"},
		{ezsp.ConfigEndDeviceBindTimeout, "config_end_device_bind_timeout"},
		{ezsp.ConfigKeyTableSize, "config_key_table_size"},
		{ezsp.ConfigStackProfile, "config_stack_profile"},
		{ezsp.ConfigSecurityLevel, "config_security_level"},
		{ezsp.ConfigMaxEndDeviceChildren, "config_max_end_device_children"},
		{ezsp.ConfigEndDevicePollTimeout, "config_end_device_poll_timeout"},
	} {
		if v, err := ez.GetConfigurationValue(ctx, cfg.id); err == nil {
			attrs = append(attrs, slog.Uint64(cfg.attr, uint64(v)))
		}
	}
	h.log().LogAttrs(ctx, slog.LevelInfo, "zncp coordinator startup", attrs...)
}

// localHAEndpointClusters returns the in/out cluster lists for the local
// HA application endpoint registered on the NCP.
func localHAEndpointClusters() (in, out []uint16) {
	in = []uint16{
		zcl.ClusterBasic, zcl.ClusterIdentify, zcl.ClusterScenes,
		zcl.ClusterOnOff, zcl.ClusterLevelControl, zcl.ClusterTime,
	}
	out = []uint16{
		zcl.ClusterBasic, zcl.ClusterOnOff, zcl.ClusterLevelControl,
		zcl.ClusterTemperature, zcl.ClusterHumidity, zcl.ClusterPowerConfig,
		zcl.ClusterIASZone,
		converter.ClusterShellyLightLevel,
	}
	return in, out
}

// ensureLocalEndpoint registers the local HA endpoint with EZSP addEndpoint
// exactly once per ASH session, while the stack is still down. Callers must
// invoke it before anything brings the stack to NETWORK_UP. A second call
// in the same session is a no-op and sends nothing on the wire.
//
// The one tolerated re-registration error is a duplicate (EzspStatus 0x36)
// after a factory reset in this same session: firmware differs on whether
// tokenFactoryReset drops the RAM endpoint table, so if this session
// registered the endpoint before the reset, a duplicate means it survived
// and is still registered. EzspStatus 0x38 (invalid call, e.g. NETWORK_UP
// with no prior registration) is never swallowed.
func (s *Session) ensureLocalEndpoint(ctx context.Context) error {
	s.epMu.Lock()
	defer s.epMu.Unlock()
	if s.endpointRegistered {
		return nil
	}
	in, out := localHAEndpointClusters()
	err := s.ez.AddEndpoint(ctx, zcl.LocalHAEndpoint, ezsp.ProfileHA, 0x0005, 0, in, out)
	if err != nil {
		if code, ok := ezsp.StatusCode(err); ok && code == ezsp.EzspErrorInvalidValue && s.endpointEver {
			s.endpointRegistered = true
			return nil
		}
		return err
	}
	s.endpointRegistered = true
	s.endpointEver = true
	return nil
}

// invalidateLocalEndpoint forgets the current registration (used after a
// factory reset) while remembering that this session registered the
// endpoint at some point, for the duplicate handling above.
func (s *Session) invalidateLocalEndpoint() {
	s.epMu.Lock()
	s.endpointRegistered = false
	s.epMu.Unlock()
}

func (h *Host) Close() error {
	if h.cancel != nil {
		h.cancel()
	}
	h.wg.Wait()
	return h.S.Close()
}

func (h *Host) Events() <-chan Event { return h.events }

func (h *Host) emit(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	select {
	case h.events <- ev:
	default:
	}
}

func (h *Host) pump(ctx context.Context) {
	defer h.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case f, ok := <-h.S.EZSP().Callbacks():
			if !ok {
				return
			}
			h.handleFrame(ctx, f)
		}
	}
}

// setPairingWindow records the permit-join window used to gate verbose
// EZSP callback logging (#10). seconds == 0 closes the window; 255 is
// the EZSP "indefinite" duration and stays open until closed.
func (h *Host) setPairingWindow(seconds byte) {
	h.joinMu.Lock()
	defer h.joinMu.Unlock()
	if seconds == 0 {
		h.joinOpen = false
		h.joinUntil = time.Time{}
		return
	}
	h.joinOpen = true
	if seconds == 255 {
		h.joinUntil = time.Time{}
		return
	}
	h.joinUntil = time.Now().Add(time.Duration(seconds) * time.Second)
}

// pairingActive reports whether a permit-join window opened by this host
// is currently in effect.
func (h *Host) pairingActive() bool {
	h.joinMu.Lock()
	defer h.joinMu.Unlock()
	if !h.joinOpen {
		return false
	}
	return h.joinUntil.IsZero() || time.Now().Before(h.joinUntil)
}

// joinRelatedCallback reports whether a callback is worth an INFO line
// even outside a permit-join window: child/trust-center joins, stack
// status transitions (rare), and incomingMessageHandler frames carrying
// a ZDO Device_annce (cluster 0x0013). Everything else is logged only
// while pairing is open, keeping normal operation free of per-packet
// spam (#10).
func joinRelatedCallback(f ezsp.Frame) bool {
	switch f.ID {
	case ezsp.IDChildJoinHandler, ezsp.IDTrustCenterJoinHandler, ezsp.IDStackStatusHandler:
		return true
	case ezsp.IDIncomingMessageHandler:
		msg, err := ezsp.DecodeIncomingMessage(f.Params)
		return err == nil && msg.APS.ProfileID == ezsp.ProfileZDO &&
			msg.APS.ClusterID == zdo.ClusterDeviceAnnce
	}
	return false
}

// logCallbackFrame emits the INFO "ezsp callback" diagnostic for frames
// arriving during a permit-join window, plus join-related callbacks at
// any time (#10). The frame ID is always logged in hex with its name
// where FrameName knows it, so undecoded callbacks (route-record, key
// establishment, …) still show whether a joining device reached the
// coordinator at all.
func (h *Host) logCallbackFrame(f ezsp.Frame) {
	pairing := h.pairingActive()
	if !pairing && !joinRelatedCallback(f) {
		return
	}
	attrs := []slog.Attr{
		slog.String("frame_id", fmt.Sprintf("0x%04x", f.ID)),
		slog.String("frame_name", ezsp.FrameName(f.ID)),
		slog.Int("params_len", len(f.Params)),
		slog.Bool("pairing_active", pairing),
	}
	switch f.ID {
	case ezsp.IDIncomingMessageHandler:
		if msg, err := ezsp.DecodeIncomingMessage(f.Params); err == nil {
			attrs = append(attrs,
				slog.String("aps_profile_id", fmt.Sprintf("0x%04x", msg.APS.ProfileID)),
				slog.String("aps_cluster_id", fmt.Sprintf("0x%04x", msg.APS.ClusterID)),
				slog.String("sender_nwk", fmt.Sprintf("0x%04x", msg.Sender)),
				slog.Int("contents_len", len(msg.Contents)),
			)
		}
	case ezsp.IDChildJoinHandler:
		if cj, err := ezsp.DecodeChildJoin(f.Params); err == nil {
			attrs = append(attrs,
				slog.String("eui64", cj.EUI64.String()),
				slog.String("child_id", fmt.Sprintf("0x%04x", cj.ChildID)),
				slog.Bool("joining", cj.Joining),
			)
		}
	case ezsp.IDStackStatusHandler:
		if len(f.Params) > 0 {
			attrs = append(attrs, slog.String("status", fmt.Sprintf("0x%02x", f.Params[0])))
		}
	}
	h.log().LogAttrs(context.Background(), slog.LevelInfo, "ezsp callback", attrs...)
}

func (h *Host) handleFrame(ctx context.Context, f ezsp.Frame) {
	h.logCallbackFrame(f)
	switch f.ID {
	case ezsp.IDStackStatusHandler:
		st := byte(0)
		if len(f.Params) > 0 {
			st = f.Params[0]
		}
		h.emit(Event{Kind: EventStack, Message: fmt.Sprintf("stack status 0x%02x", st)})
	case ezsp.IDChildJoinHandler:
		cj, err := ezsp.DecodeChildJoin(f.Params)
		if err != nil {
			return
		}
		kind := EventLeave
		msg := "left"
		if cj.Joining {
			kind = EventJoin
			msg = "joined"
		}
		h.emit(Event{Kind: kind, IEEE: cj.EUI64, NWK: cj.ChildID, Message: msg})
	case ezsp.IDTrustCenterJoinHandler:
		tc, err := ezsp.DecodeTrustCenterJoin(f.Params)
		if err != nil {
			h.log().Warn("malformed trustCenterJoinHandler", "error", err, "params_len", len(f.Params))
			return
		}
		h.log().Info("trustCenterJoinHandler",
			slog.String("eui64", tc.EUI64.String()),
			slog.Uint64("node_id", uint64(tc.NodeID)),
			slog.String("device_update", ezsp.DeviceUpdateName(tc.Status)),
			slog.Uint64("status", uint64(tc.Status)),
			slog.String("policy_decision", ezsp.JoinDecisionName(tc.PolicyDecision)),
			slog.Uint64("decision", uint64(tc.PolicyDecision)),
			slog.Uint64("parent_node_id", uint64(tc.ParentID)),
		)
		kind := EventJoin
		if tc.Status == ezsp.DeviceUpdateDeviceLeft {
			kind = EventLeave
		}
		h.emit(Event{
			Kind: kind, IEEE: tc.EUI64, NWK: tc.NodeID,
			Message: fmt.Sprintf("trust center join: status=%s decision=%s parent=0x%04x",
				ezsp.DeviceUpdateName(tc.Status), ezsp.JoinDecisionName(tc.PolicyDecision), tc.ParentID),
		})
	case ezsp.IDIncomingMessageHandler:
		msg, err := ezsp.DecodeIncomingMessage(f.Params)
		if err != nil {
			return
		}
		h.noteLastHop(msg)
		if h.deliverPending(msg) {
			return
		}
		h.handleIncoming(ctx, msg)
	case ezsp.IDIncomingRouteRecordHandler:
		rr, err := ezsp.DecodeIncomingRouteRecord(f.Params)
		if err != nil {
			h.log().Warn("malformed incomingRouteRecordHandler", "error", err, "params_len", len(f.Params))
			return
		}
		rec := h.noteRouteRecord(rr)
		h.emit(Event{
			Kind: EventRouteRecord, IEEE: rec.SourceEUI64, NWK: rec.SourceNWK,
			LastHopLQI: rec.LastHopLQI, LastHopRSSI: rec.LastHopRSSI,
			Relays:  append([]uint16(nil), rec.Relays...),
			Message: fmt.Sprintf("route record via %d relay(s)", len(rec.Relays)),
		})
	}
}

// noteLastHop records the passive final-hop metrics of a received
// frame for LastHopMetrics queries (#17). No radio traffic is sent.
func (h *Host) noteLastHop(msg ezsp.IncomingMessage) {
	h.routesMu.Lock()
	if h.lastHop == nil {
		h.lastHop = make(map[uint16]LinkMetrics)
	}
	h.lastHop[msg.Sender] = LinkMetrics{
		NWK: msg.Sender, LQI: msg.LastHopLQI, RSSI: msg.LastHopRSSI, MeasuredAt: time.Now(),
	}
	h.routesMu.Unlock()
}

// noteRouteRecord stores a passive route record and returns the stored
// copy (#17).
func (h *Host) noteRouteRecord(rr ezsp.IncomingRouteRecord) RouteRecord {
	rec := RouteRecord{
		SourceNWK:   rr.Source,
		SourceEUI64: rr.SourceEUI64,
		Relays:      append([]uint16(nil), rr.Relays...),
		LastHopLQI:  rr.LastHopLQI,
		LastHopRSSI: rr.LastHopRSSI,
		MeasuredAt:  time.Now(),
	}
	h.routesMu.Lock()
	if h.routes == nil {
		h.routes = make(map[uint16]RouteRecord)
	}
	h.routes[rec.SourceNWK] = rec
	h.routesMu.Unlock()
	return rec
}

// RouteRecordFor returns the latest passive route record for a source
// NWK address, if one has been captured (#17).
func (h *Host) RouteRecordFor(nwk uint16) (RouteRecord, bool) {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	rec, ok := h.routes[nwk]
	if !ok {
		return RouteRecord{}, false
	}
	rec.Relays = append([]uint16(nil), rec.Relays...)
	return rec, true
}

// RouteRecords returns all captured passive route records sorted by
// source NWK address (#17).
func (h *Host) RouteRecords() []RouteRecord {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	out := make([]RouteRecord, 0, len(h.routes))
	for _, rec := range h.routes {
		rec.Relays = append([]uint16(nil), rec.Relays...)
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourceNWK < out[j].SourceNWK })
	return out
}

// RouteRecordByEUI64 returns the latest passive route record whose
// source IEEE matches, if one has been captured (#17).
func (h *Host) RouteRecordByEUI64(ieee ezsp.EUI64) (RouteRecord, bool) {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	rec, ok := h.routesByEUI64Locked(ieee)
	if !ok {
		return RouteRecord{}, false
	}
	rec.Relays = append([]uint16(nil), rec.Relays...)
	return rec, true
}

func (h *Host) routesByEUI64Locked(ieee ezsp.EUI64) (RouteRecord, bool) {
	for _, rec := range h.routes {
		if rec.SourceEUI64 == ieee {
			return rec, true
		}
	}
	return RouteRecord{}, false
}

// LastHopMetrics returns the latest passive LQI/RSSI reading seen from
// a sender NWK address (#17).
func (h *Host) LastHopMetrics(nwk uint16) (LinkMetrics, bool) {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	m, ok := h.lastHop[nwk]
	return m, ok
}

// stampLinkMetrics copies a frame's passive link metrics onto decoded
// converter events (#17).
func stampLinkMetrics(attrs []converter.Event, msg ezsp.IncomingMessage) []converter.Event {
	for i := range attrs {
		attrs[i].LastHopLQI = msg.LastHopLQI
		attrs[i].LastHopRSSI = msg.LastHopRSSI
	}
	return attrs
}

func (h *Host) deliverPending(msg ezsp.IncomingMessage) bool {
	if len(msg.Contents) < 1 {
		return false
	}
	seq := msg.Contents[0]
	h.mu.Lock()
	defer h.mu.Unlock()
	// ZDO uses seq as first payload byte; ZCL seq is inside the ZCL header.
	if msg.APS.ProfileID == ezsp.ProfileZDO {
		key := pendingKey{cluster: msg.APS.ClusterID, seq: seq, zcl: false}
		if ch, ok := h.pending[key]; ok {
			select {
			case ch <- msg:
			default:
			}
			delete(h.pending, key)
			return true
		}
		// Buffer ZDO *responses* that raced ahead of WaitZDO (cluster bit 0x8000).
		if msg.APS.ClusterID&0x8000 != 0 {
			h.recent[key] = msg
			return true
		}
		return false
	}
	zf, err := zcl.Parse(msg.Contents)
	if err != nil {
		return false
	}
	key := pendingKey{cluster: msg.APS.ClusterID, seq: zf.Seq, zcl: true, nwk: msg.Sender}
	if ch, ok := h.pending[key]; ok {
		select {
		case ch <- msg:
		default:
		}
		delete(h.pending, key)
		return true
	}
	// Only buffer likely request/response commands, not unsolicited reports.
	if !zf.ClusterSpecific && (zf.Command == zcl.CmdReadAttributesResponse ||
		zf.Command == zcl.CmdConfigureReportingResponse ||
		zf.Command == zcl.CmdWriteAttributesResponse ||
		zf.Command == zcl.CmdDefaultResponse) {
		h.recent[key] = msg
		return true
	}
	return false
}

func (h *Host) handleIncoming(ctx context.Context, msg ezsp.IncomingMessage) {
	if msg.APS.ProfileID == ezsp.ProfileZDO && msg.APS.ClusterID == zdo.ClusterDeviceAnnce {
		ann, err := zdo.ParseDeviceAnnce(msg.Contents)
		if err != nil {
			return
		}
		h.emit(Event{Kind: EventAnnounce, IEEE: ann.EUI64, NWK: ann.NWK, LastHopLQI: msg.LastHopLQI, LastHopRSSI: msg.LastHopRSSI, Message: "device announce"})
		return
	}
	if msg.APS.ProfileID != ezsp.ProfileHA {
		h.emit(Event{Kind: EventRawIncoming, NWK: msg.Sender, LastHopLQI: msg.LastHopLQI, LastHopRSSI: msg.LastHopRSSI, Message: fmt.Sprintf("aps cluster 0x%04x %d bytes", msg.APS.ClusterID, len(msg.Contents))})
		return
	}
	zf, err := zcl.DecodeFrame(msg.Contents)
	if err != nil {
		return
	}
	if !zf.ClusterSpecific && zf.Command == zcl.CmdReportAttributes {
		h.handleReportAttributes(ctx, msg, zf)
		return
	}
	if !zf.ClusterSpecific && zf.Command == zcl.CmdReadAttributes {
		h.handleReadAttributes(ctx, msg, zf)
		return
	}
	if zf.ClusterSpecific {
		h.handleClusterCommand(ctx, msg, zf)
		return
	}
	h.emit(Event{
		Kind: EventRawIncoming, NWK: msg.Sender,
		LastHopLQI: msg.LastHopLQI, LastHopRSSI: msg.LastHopRSSI,
		Message: fmt.Sprintf("zcl cluster 0x%04x cmd 0x%02x", msg.APS.ClusterID, zf.Command),
	})
}

func (h *Host) handleReportAttributes(ctx context.Context, msg ezsp.IncomingMessage, zf zcl.Frame) {
	reps, err := zcl.ParseReportAttributes(zf.Payload)
	if err != nil {
		return
	}
	ieee, _ := h.S.EZSP().LookupEUI64ByNodeId(ctx, msg.Sender)
	if msg.APS.ClusterID == zcl.ClusterIASZone {
		for _, r := range reps {
			if r.ID != zcl.AttrZoneType {
				continue
			}
			if v, ok := r.Uint(); ok {
				h.setIASZoneType(ieee, uint16(v))
			}
		}
	}
	attrs := converter.DecodeStandard(ieee, msg.Sender, msg.APS.SourceEndpoint, msg.APS.ClusterID, reps)
	if rec, ok := h.Catalog.Get(ieee); ok {
		if def, ok := h.Converters.MatchIASZone(rec.Manufacturer, rec.Model, h.iasZoneType(ieee)); ok {
			var extra []converter.Event
			if def.FromReport != nil {
				extra = append(extra, def.FromReport(ieee, msg.Sender, msg.APS.SourceEndpoint, msg.APS.ClusterID, zf, reps)...)
			}
			if msg.APS.ClusterID == zcl.ClusterIASZone && def.FromIASZone != nil {
				extra = append(extra, def.FromIASZone(ieee, msg.Sender, msg.APS.SourceEndpoint, msg.APS.ClusterID, zf)...)
			}
			if len(extra) > 0 {
				if msg.APS.ClusterID >= 0xfc00 {
					attrs = extra
				} else {
					attrs = mergeCommandAttrs(attrs, extra)
				}
			}
		}
	}
	h.emit(Event{Kind: EventReport, IEEE: ieee, NWK: msg.Sender, Attrs: stampLinkMetrics(attrs, msg), LastHopLQI: msg.LastHopLQI, LastHopRSSI: msg.LastHopRSSI, Message: "report"})
}

func (h *Host) setIASZoneType(ieee ezsp.EUI64, zoneType uint16) {
	if ieee.IsZero() || zoneType == 0 {
		return
	}
	h.iasMu.Lock()
	if h.iasZoneTypes == nil {
		h.iasZoneTypes = make(map[ezsp.EUI64]uint16)
	}
	h.iasZoneTypes[ieee] = zoneType
	h.iasMu.Unlock()
}

func (h *Host) iasZoneType(ieee ezsp.EUI64) uint16 {
	h.iasMu.RLock()
	defer h.iasMu.RUnlock()
	return h.iasZoneTypes[ieee]
}

// --- Transport implementation for zdo/zcl ---

func (h *Host) NextSeq() byte { return h.S.EZSP().NextAPSSequence() }

func (h *Host) SendUnicast(ctx context.Context, dest uint16, aps ezsp.APSFrame, tag byte, msg []byte) (byte, error) {
	return h.S.EZSP().SendUnicast(ctx, dest, aps, tag, msg)
}

func (h *Host) SendBroadcast(ctx context.Context, dest uint16, aps ezsp.APSFrame, radius, tag byte, msg []byte) (byte, error) {
	return h.S.EZSP().SendBroadcast(ctx, dest, aps, radius, tag, msg)
}

func (h *Host) LookupNodeIdByEUI64(ctx context.Context, e ezsp.EUI64) (uint16, error) {
	return h.S.EZSP().LookupNodeIdByEUI64(ctx, e)
}

func (h *Host) CoordinatorEUI64(ctx context.Context) (ezsp.EUI64, error) {
	if h.hasCoord {
		return h.coordEUI, nil
	}
	return h.S.EZSP().GetEui64(ctx)
}

func (h *Host) WaitZDO(ctx context.Context, cluster uint16, seq byte, d time.Duration) (ezsp.IncomingMessage, error) {
	return h.wait(ctx, pendingKey{cluster: cluster, seq: seq, zcl: false}, d)
}

func (h *Host) WaitZCL(ctx context.Context, nwk uint16, cluster uint16, seq byte, d time.Duration) (ezsp.IncomingMessage, error) {
	return h.wait(ctx, pendingKey{cluster: cluster, seq: seq, zcl: true, nwk: nwk}, d)
}

func (h *Host) wait(ctx context.Context, key pendingKey, d time.Duration) (ezsp.IncomingMessage, error) {
	ch := make(chan ezsp.IncomingMessage, 1)
	h.mu.Lock()
	if msg, ok := h.recent[key]; ok {
		delete(h.recent, key)
		h.mu.Unlock()
		return msg, nil
	}
	h.pending[key] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.pending, key)
		h.mu.Unlock()
	}()
	tctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	select {
	case msg := <-ch:
		return msg, nil
	case <-tctx.Done():
		return ezsp.IncomingMessage{}, tctx.Err()
	}
}

func (h *Host) ConfigureReporting(ctx context.Context, nwk uint16, ep byte, cluster uint16, entries ...[]byte) error {
	return h.ZCL.ConfigureReporting(ctx, nwk, ep, cluster, entries...)
}

// WriteAttributes writes ZCL attributes to a device by NWK address. It
// implements converter.Hooks.
func (h *Host) WriteAttributes(ctx context.Context, nwk uint16, ep byte, cluster uint16, records ...zcl.WriteAttr) error {
	return h.ZCL.WriteAttributes(ctx, nwk, ep, cluster, records...)
}

func (h *Host) Bind(ctx context.Context, src ezsp.EUI64, srcEP byte, cluster uint16, dst ezsp.EUI64, dstEP byte) error {
	return h.ZDO.Bind(ctx, src, srcEP, cluster, dst, dstEP)
}

// PermitJoin opens the network for joining.
//
// Opening or extending a window (seconds > 0) first installs the Zigbee
// 3.0 well-known transient link key (ZigBeeAlliance09) for the wildcard
// EUI64, so a joining device without an install code can decrypt the
// network key sent with that key; without it Z3 devices associate and
// immediately leave (#8). Closing the window (seconds == 0) disables
// joining and clears transient keys.
//
// Each step is logged at INFO (WARN with the error/status on failure):
// the request duration, importTransientKey/clearTransientLinkKeys,
// permitJoining, and the MgmtPermitJoining broadcast (#10). While a
// window opened here is active, incoming EZSP callbacks are also logged
// at INFO (see logCallbackFrame).
func (h *Host) PermitJoin(ctx context.Context, seconds byte) error {
	ez := h.S.EZSP()
	log := h.log()
	log.Info("permitJoin", slog.Uint64("duration_seconds", uint64(seconds)))
	stepOK := func(step string) {
		log.Info("permitJoin step",
			slog.String("step", step),
			slog.Uint64("duration_seconds", uint64(seconds)),
			slog.String("outcome", "ok"))
	}
	stepFailed := func(step string, err error) {
		attrs := []slog.Attr{
			slog.String("step", step),
			slog.Uint64("duration_seconds", uint64(seconds)),
			slog.String("error", err.Error()),
		}
		if code, ok := ezsp.StatusCode(err); ok {
			attrs = append(attrs, slog.String("status_code", fmt.Sprintf("0x%02x", code)))
		}
		log.LogAttrs(ctx, slog.LevelWarn, "permitJoin step failed", attrs...)
	}
	if seconds > 0 {
		if err := ez.AddTransientLinkKey(ctx, ezsp.WildcardEUI64, ezsp.ZigBeeAlliance09); err != nil {
			stepFailed("importTransientKey", err)
			return fmt.Errorf("ncp: install transient link key: %w", err)
		}
		stepOK("importTransientKey")
		if err := ez.PermitJoining(ctx, seconds); err != nil {
			stepFailed("permitJoining", err)
			return err
		}
		stepOK("permitJoining")
		h.setPairingWindow(seconds)
	} else {
		if err := ez.PermitJoining(ctx, 0); err != nil {
			stepFailed("permitJoining", err)
			return err
		}
		stepOK("permitJoining")
		h.setPairingWindow(0)
		if err := ez.ClearTransientLinkKeys(ctx); err != nil {
			stepFailed("clearTransientLinkKeys", err)
			return fmt.Errorf("ncp: clear transient link keys: %w", err)
		}
		stepOK("clearTransientLinkKeys")
	}
	if err := h.ZDO.MgmtPermitJoining(ctx, seconds, true); err != nil {
		stepFailed("mgmtPermitJoining", err)
	} else {
		stepOK("mgmtPermitJoining")
	}
	h.emit(Event{Kind: EventInfo, Message: fmt.Sprintf("permit-join %d s", seconds)})
	return nil
}

// Interview runs ZDO interview + Basic identity + optional converter setup + binds for reporting.
func (h *Host) Interview(ctx context.Context, ieee ezsp.EUI64) (device.Record, error) {
	nwk, err := h.S.EZSP().LookupNodeIdByEUI64(ctx, ieee)
	if err != nil {
		return device.Record{}, err
	}
	sds, err := h.ZDO.Interview(ctx, nwk)
	if err != nil {
		return device.Record{}, err
	}
	coord, coordErr := h.CoordinatorEUI64(ctx)
	// IAS Zone CIE enrollment must happen first, while a sleepy end device is
	// still awake immediately after Device_annce.
	for _, sd := range sds {
		if !containsU16(sd.InClusters, zcl.ClusterIASZone) {
			continue
		}
		if coordErr == nil && !coord.IsZero() {
			_ = h.ZCL.WriteAttributes(ctx, nwk, sd.Endpoint, zcl.ClusterIASZone,
				zcl.WriteAttrEUI64(zcl.AttrIASCIEAddress, coord))
		}
		_ = h.ZCL.IASZoneEnrollResponse(ctx, nwk, sd.Endpoint,
			zcl.ZoneEnrollSuccess, zcl.DefaultZoneID)
		_ = h.ZDO.Bind(ctx, ieee, sd.Endpoint, zcl.ClusterIASZone, coord, zcl.LocalHAEndpoint)
	}
	mfr, model := "", ""
	for _, sd := range sds {
		hasBasic := false
		for _, c := range sd.InClusters {
			if c == zcl.ClusterBasic {
				hasBasic = true
				break
			}
		}
		if hasBasic {
			var idErr error
			mfr, model, idErr = h.ZCL.BasicIdentity(ctx, nwk, sd.Endpoint)
			if idErr != nil {
				h.log().Warn("basic identity read failed",
					slog.String("eui64", ieee.String()),
					slog.Uint64("node_id", uint64(nwk)),
					slog.Uint64("endpoint", uint64(sd.Endpoint)),
					slog.String("error", idErr.Error()),
				)
			}
			break
		}
	}
	rec := device.FromInterview(ieee, nwk, mfr, model, sds)
	// Best-effort IAS Zone type read so unknown Shelly model IDs can still be
	// matched by water-leak / door-window zone type.
	for _, sd := range sds {
		if !containsU16(sd.InClusters, zcl.ClusterIASZone) {
			continue
		}
		tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		reps, err := h.ZCL.ReadAttributes(tctx, nwk, sd.Endpoint, zcl.ClusterIASZone, zcl.AttrZoneType)
		cancel()
		if err != nil {
			continue
		}
		for _, r := range reps {
			if r.ID == zcl.AttrZoneType {
				if v, ok := r.Uint(); ok {
					h.setIASZoneType(ieee, uint16(v))
				}
			}
		}
	}
	for _, sd := range sds {
		for _, cluster := range []uint16{zcl.ClusterTemperature, zcl.ClusterHumidity, zcl.ClusterOnOff, zcl.ClusterLevelControl, zcl.ClusterPowerConfig} {
			if !containsU16(sd.InClusters, cluster) {
				continue
			}
			_ = h.ZDO.Bind(ctx, ieee, sd.Endpoint, cluster, coord, zcl.LocalHAEndpoint)
			switch cluster {
			case zcl.ClusterTemperature, zcl.ClusterHumidity:
				entry := zcl.ConfigureReportingEntry(zcl.AttrMeasuredValue, zcl.TypeInt16, 30, 300, []byte{0x0a, 0x00})
				if cluster == zcl.ClusterHumidity {
					entry = zcl.ConfigureReportingEntry(zcl.AttrMeasuredValue, zcl.TypeUint16, 30, 300, []byte{0x0a, 0x00})
				}
				_ = h.ZCL.ConfigureReporting(ctx, nwk, sd.Endpoint, cluster, entry)
			case zcl.ClusterOnOff:
				_ = h.ZCL.ConfigureReporting(ctx, nwk, sd.Endpoint, cluster, zcl.ConfigureReportingEntry(zcl.AttrOnOff, zcl.TypeBool, 0, 300, []byte{1}))
			case zcl.ClusterLevelControl:
				_ = h.ZCL.ConfigureReporting(ctx, nwk, sd.Endpoint, cluster, zcl.ConfigureReportingEntry(zcl.AttrCurrentLevel, zcl.TypeUint8, 1, 300, []byte{1}))
			case zcl.ClusterPowerConfig:
				_ = h.ZCL.ConfigureReporting(ctx, nwk, sd.Endpoint, cluster, zcl.ConfigureReportingEntry(zcl.AttrBatteryPercentageRemaining, zcl.TypeUint8, 3600, 21600, []byte{1}))
			}
		}
	}
	// A re-interview must not drop an identity that is already known: a sleepy
	// device can miss the Basic read, and the model chooses the device's
	// converter and profile downstream. Keep each field separately so a
	// partially answered read still refreshes what it did return (#21). The
	// previous record is read here, after the long tail of interview reads, so
	// an operator's forget during the interview is not undone by a stale copy.
	if prev, ok := h.Catalog.Get(ieee); ok {
		if rec.Manufacturer == "" {
			rec.Manufacturer = prev.Manufacturer
		}
		if rec.Model == "" {
			rec.Model = prev.Model
		}
		if prev.FriendlyName != "" {
			rec.FriendlyName = prev.FriendlyName
		}
	}
	if def, ok := h.Converters.MatchIASZone(rec.Manufacturer, rec.Model, h.iasZoneType(ieee)); ok && def.AfterInterview != nil {
		_ = def.AfterInterview(ctx, h, rec)
	}
	if err := h.Catalog.Upsert(rec); err != nil {
		return rec, err
	}
	h.emit(Event{Kind: EventInfo, IEEE: ieee, NWK: nwk, Message: fmt.Sprintf("interviewed %s %s", rec.Manufacturer, rec.Model)})
	return rec, nil
}

func containsU16(xs []uint16, v uint16) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// OnOff sends an On/Off/Toggle cluster command to a device.
func (h *Host) OnOff(ctx context.Context, ieee ezsp.EUI64, cmd byte) error {
	rec, ok := h.Catalog.Get(ieee)
	if !ok {
		return fmt.Errorf("ncp: unknown device %s", ieee)
	}
	nwk, err := rec.NWKAddr()
	if err != nil {
		nwk, err = h.S.EZSP().LookupNodeIdByEUI64(ctx, ieee)
		if err != nil {
			return err
		}
	}
	ep := byte(1)
	for _, e := range rec.Endpoints {
		if containsU16(e.InClusters, zcl.ClusterOnOff) {
			ep = e.ID
			break
		}
	}
	return h.ZCL.OnOff(ctx, nwk, ep, cmd)
}

// SetLevel moves a dimmer/light to level 0–254.
func (h *Host) SetLevel(ctx context.Context, ieee ezsp.EUI64, level byte) error {
	rec, ok := h.Catalog.Get(ieee)
	if !ok {
		return fmt.Errorf("ncp: unknown device %s", ieee)
	}
	nwk, err := rec.NWKAddr()
	if err != nil {
		nwk, err = h.S.EZSP().LookupNodeIdByEUI64(ctx, ieee)
		if err != nil {
			return err
		}
	}
	ep := byte(1)
	for _, e := range rec.Endpoints {
		if containsU16(e.InClusters, zcl.ClusterLevelControl) {
			ep = e.ID
			break
		}
	}
	return h.ZCL.MoveToLevel(ctx, nwk, ep, level, 10, true)
}

// LeaveDevice asks a device to leave and optionally drops it from the catalog.
func (h *Host) LeaveDevice(ctx context.Context, ieee ezsp.EUI64, forget bool) error {
	if err := h.ZDO.Leave(ctx, ieee, false, false); err != nil {
		return err
	}
	if forget {
		_ = h.Catalog.Remove(ieee)
	}
	h.emit(Event{Kind: EventLeave, IEEE: ieee, Message: "leave requested"})
	return nil
}

// SetFriendlyName updates the local catalog display name.
func (h *Host) SetFriendlyName(ieee ezsp.EUI64, name string) error {
	rec, ok := h.Catalog.Get(ieee)
	if !ok {
		return fmt.Errorf("ncp: unknown device %s", ieee)
	}
	rec.FriendlyName = name
	return h.Catalog.Upsert(rec)
}

// ForgetDevice drops a device from the local catalog without sending Leave.
func (h *Host) ForgetDevice(ieee ezsp.EUI64) error {
	return h.Catalog.Remove(ieee)
}

// ReadAttrs reads ZCL attributes from a device endpoint/cluster.
func (h *Host) ReadAttrs(ctx context.Context, ieee ezsp.EUI64, ep byte, cluster uint16, ids ...uint16) ([]zcl.AttributeReport, error) {
	nwk, err := h.S.EZSP().LookupNodeIdByEUI64(ctx, ieee)
	if err != nil {
		return nil, err
	}
	if ep == 0 {
		ep = 1
	}
	return h.ZCL.ReadAttributes(ctx, nwk, ep, cluster, ids...)
}

// WriteAttrs writes ZCL attributes to a device identified by IEEE address.
func (h *Host) WriteAttrs(ctx context.Context, ieee ezsp.EUI64, ep byte, cluster uint16, attrs ...zcl.WriteAttr) error {
	nwk, err := h.S.EZSP().LookupNodeIdByEUI64(ctx, ieee)
	if err != nil {
		return err
	}
	if ep == 0 {
		ep = 1
	}
	return h.ZCL.WriteAttributes(ctx, nwk, ep, cluster, attrs...)
}

// ChildTable walks the NCP child table until entries run out.
func (h *Host) ChildTable(ctx context.Context) ([]ChildEntry, error) {
	var out []ChildEntry
	for i := 0; i < 32; i++ {
		nwk, eui, nt, err := h.S.EZSP().GetChildData(ctx, byte(i))
		if err != nil {
			break
		}
		out = append(out, ChildEntry{NWK: nwk, EUI64: eui, NodeType: nt})
	}
	return out, nil
}

// ChildEntry is one NCP child-table row.
type ChildEntry struct {
	NWK      uint16
	EUI64    ezsp.EUI64
	NodeType byte
}
