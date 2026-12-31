package fakencp

import (
	"io"
	"net"
	"sync"

	"github.com/jfriend/zncp/ash"
	"github.com/jfriend/zncp/ezsp"
)

// SyntheticTestKey is an obviously-fake 16-byte key for unit tests. Never a live PAN key.
var SyntheticTestKey = [16]byte{
	0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
	0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
}

// SyntheticTCLK is a fake hashed Trust Center link key for tests.
var SyntheticTCLK = [16]byte{
	0xb1, 0xb1, 0xb1, 0xb1, 0xb1, 0xb1, 0xb1, 0xb1,
	0xb1, 0xb1, 0xb1, 0xb1, 0xb1, 0xb1, 0xb1, 0xb1,
}

// DefaultEUI64 is 00:12:4b:00:00:00:00:01 (canonical / display order).
var DefaultEUI64 = ezsp.EUI64{0x00, 0x12, 0x4b, 0x00, 0x00, 0x00, 0x00, 0x01}

// NCP is a software Ember-style coordinator for tests. It speaks ASH and
// enough EZSP for version, form/adopt, info, backup, and messaging.
type NCP struct {
	ProtocolVersion uint8
	StackType       uint8
	StackVersion    uint16
	EUI64           ezsp.EUI64
	// NeighborTable and RouteTable seed the coordinator's own EZSP
	// neighbor/route tables (getNeighbor / getRouteTableEntry) (#18).
	// Set them before Pipe/Listen; reads are under mu.
	NeighborTable []ezsp.Neighbor
	RouteTable    []ezsp.RouteTableEntry

	mu    sync.Mutex
	frmTx uint8
	frmRx uint8
	ackRx uint8
	seq   uint8
	negot bool

	netStatus byte
	nodeType  byte
	params    ezsp.NetworkParameters
	nwkKey    [16]byte
	tclk      [16]byte
	keySeq    byte
	frameCtr  uint32
	sec       ezsp.InitialSecurityState
	hasSec    bool

	permit   byte
	devices  map[uint16]*FakeDevice
	active   net.Conn
	endpoint bool
	sent     []SentZCL
	calls    []uint16 // EZSP frame IDs received, in order (all ASH sessions)

	policies        []PolicyRecord
	transientKeys   []TransientKeyRecord
	clearTransient  int
	permitHistory   []byte
	setPolicyStatus byte   // injected setPolicy failure (0 = success)
	transientStatus uint32 // injected transient-key failure (0 = success)
	permitStatus    byte   // injected permitJoining failure (0 = success)

	// StackStarted is set once networkInit or formNetwork has run in
	// this ASH session; setConfigurationValue is then rejected with
	// INVALID_CALL (0x38), as on a real NCP once NETWORK_UP (#12).
	// config/values hold RAM config/value state (reset by ASH RST and
	// tokenFactoryReset); configWrites/valueWrites are append-only
	// histories across sessions, like calls.
	stackStarted bool
	config       map[byte]uint16
	values       map[byte][]byte
	configWrites []ConfigWriteRecord
	valueWrites  []ValueWriteRecord
}

// ConfigWriteRecord is one setConfigurationValue attempt seen by the
// fake NCP, including attempts rejected with INVALID_CALL (0x38) after
// networkInit/formNetwork ran (Status 0x38, Rejected true).
type ConfigWriteRecord struct {
	ID       byte
	Value    uint16
	Status   byte
	Rejected bool
}

// ValueWriteRecord is one setValue call seen by the fake NCP.
type ValueWriteRecord struct {
	ID    byte
	Value []byte
	Raw   []byte // full params: valueId + length + payload
}

// ConfigWrites returns copies of setConfigurationValue attempts so far.
func (n *NCP) ConfigWrites() []ConfigWriteRecord {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]ConfigWriteRecord(nil), n.configWrites...)
}

// SuccessfulConfigWrites returns config writes the fake accepted.
func (n *NCP) SuccessfulConfigWrites() []ConfigWriteRecord {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []ConfigWriteRecord
	for _, w := range n.configWrites {
		if !w.Rejected {
			out = append(out, w)
		}
	}
	return out
}

// ValueWrites returns copies of setValue calls so far.
func (n *NCP) ValueWrites() []ValueWriteRecord {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]ValueWriteRecord, len(n.valueWrites))
	for i, w := range n.valueWrites {
		out[i] = ValueWriteRecord{ID: w.ID, Value: append([]byte(nil), w.Value...), Raw: append([]byte(nil), w.Raw...)}
	}
	return out
}

// ConfigValue returns the fake's effective current value for a config
// id: the last accepted setConfigurationValue, a seeded value, or the
// fake's RAM default (see effectiveConfigLocked).
func (n *NCP) ConfigValue(id byte) uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.effectiveConfigLocked(id)
}

// SeedConfigValue sets a config id's current value directly, bypassing
// the NETWORK_UP rejection, so tests can model a firmware default at
// or above a minimum target before ConfigureStack runs.
func (n *NCP) SeedConfigValue(id byte, value uint16) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ensureConfigLocked()
	n.config[id] = value
}

// StackStarted reports whether networkInit/formNetwork has run in the
// current ASH session (cleared by ASH RST, leave, and token reset).
func (n *NCP) StackStarted() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stackStarted
}

func (n *NCP) ensureConfigLocked() {
	if n.config == nil {
		n.config = make(map[byte]uint16)
	}
	if n.values == nil {
		n.values = make(map[byte][]byte)
	}
}

// effectiveConfigLocked models RAM config defaults after ASH RST: the
// Silicon Labs SDK defaults named in #12 (stack profile 0, security
// level 0, trust-center address cache 0); every other id keeps the
// fake's historical default of 32 until written.
func (n *NCP) effectiveConfigLocked(id byte) uint16 {
	n.ensureConfigLocked()
	if v, ok := n.config[id]; ok {
		return v
	}
	switch id {
	case ezsp.ConfigStackProfile, ezsp.ConfigSecurityLevel, ezsp.ConfigTrustCenterAddressCacheSize:
		return 0
	default:
		return 32
	}
}

// PolicyRecord is one setPolicy call seen by the fake NCP.
type PolicyRecord struct {
	ID       byte
	Decision byte
	Raw      []byte
}

// TransientKeyRecord is one addTransientLinkKey / importTransientKey call.
type TransientKeyRecord struct {
	FrameID  uint16
	EUI64    ezsp.EUI64
	Key      [16]byte
	HasFlags bool
	Flags    byte
	Raw      []byte
}

// SetSetPolicyStatus makes subsequent setPolicy calls fail with this
// status (EzspStatus byte below EZSP v14, sl_status low bytes at v14+).
func (n *NCP) SetSetPolicyStatus(st byte) {
	n.mu.Lock()
	n.setPolicyStatus = st
	n.mu.Unlock()
}

// SetTransientKeyStatus makes subsequent transient-key installs fail
// with this status (sl_status for importTransientKey, EmberStatus low
// byte for the legacy addTransientLinkKey).
func (n *NCP) SetTransientKeyStatus(st uint32) {
	n.mu.Lock()
	n.transientStatus = st
	n.mu.Unlock()
}

// SetPermitJoiningStatus makes subsequent permitJoining calls fail with
// this EmberStatus byte (0 = success).
func (n *NCP) SetPermitJoiningStatus(st byte) {
	n.mu.Lock()
	n.permitStatus = st
	n.mu.Unlock()
}

// Policies returns copies of setPolicy calls received so far.
func (n *NCP) Policies() []PolicyRecord {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]PolicyRecord, len(n.policies))
	for i, p := range n.policies {
		out[i] = PolicyRecord{ID: p.ID, Decision: p.Decision, Raw: append([]byte(nil), p.Raw...)}
	}
	return out
}

// TransientKeys returns copies of transient-key installs received so far.
func (n *NCP) TransientKeys() []TransientKeyRecord {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]TransientKeyRecord, len(n.transientKeys))
	for i, k := range n.transientKeys {
		out[i] = TransientKeyRecord{FrameID: k.FrameID, EUI64: k.EUI64, Key: k.Key, HasFlags: k.HasFlags, Flags: k.Flags, Raw: append([]byte(nil), k.Raw...)}
	}
	return out
}

// ClearTransientCalls returns how many clearTransientLinkKeys calls arrived.
func (n *NCP) ClearTransientCalls() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.clearTransient
}

// PermitHistory returns every permitJoining duration received, in order.
func (n *NCP) PermitHistory() []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]byte(nil), n.permitHistory...)
}

// SentZCL is a ZCL/APS frame sent by the host to the fake NCP.
type SentZCL struct {
	NWK      uint16
	APS      ezsp.APSFrame
	Contents []byte
}

func (n *NCP) defaults() {
	if n.ProtocolVersion == 0 {
		n.ProtocolVersion = ezsp.MinProtocolVersion
	}
	if n.StackType == 0 {
		n.StackType = ezsp.StackTypeMesh
	}
	if n.StackVersion == 0 {
		n.StackVersion = 0x7400
	}
	if n.EUI64.IsZero() {
		n.EUI64 = DefaultEUI64
	}
}

// Pipe returns the host end of a connected fake NCP. Close the host side to stop.
func (n *NCP) Pipe() io.ReadWriteCloser {
	n.defaults()
	a, b := net.Pipe()
	go n.Serve(b)
	return a
}

// Listen accepts TCP connections on addr (use "127.0.0.1:0") and serves this NCP
// on each. Network state persists across reconnects (ASH RST does not wipe the PAN).
func (n *NCP) Listen(addr string) (net.Listener, error) {
	n.defaults()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go n.Serve(c)
		}
	}()
	return ln, nil
}

// Serve talks ASH+EZSP on conn until it closes.
func (n *NCP) Serve(conn net.Conn) {
	n.defaults()
	n.mu.Lock()
	n.active = conn
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		if n.active == conn {
			n.active = nil
		}
		n.mu.Unlock()
		conn.Close()
	}()
	sc := ash.NewScanner(conn)
	for {
		f, err := sc.Next()
		if err != nil {
			return
		}
		switch f.Type {
		case ash.TypeRST:
			n.resetLink()
			wire, err := ash.Encode(ash.Frame{Type: ash.TypeRSTACK, Data: []byte{ash.Version, byte(ash.ResetSoftware)}})
			if err != nil {
				return
			}
			if _, err := conn.Write(append([]byte{ash.Cancel}, wire...)); err != nil {
				return
			}
		case ash.TypeDATA:
			n.handleDATA(conn, f)
		case ash.TypeACK, ash.TypeNAK:
			n.applyAck(f.AckNum)
		}
	}
}

func (n *NCP) resetLink() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.frmTx, n.frmRx, n.ackRx = 0, 0, 0
	n.seq = 0
	n.negot = false
	// ASH RST reboots the stack; tokens (keys/params) remain, the PAN is not up
	// until networkInit — matching a real Ember NCP. The RAM endpoint table
	// does not survive the reboot, so a new session must re-register.
	// RAM stack config/values likewise revert to SDK defaults (#12);
	// the write histories survive, like the calls log.
	n.endpoint = false
	n.stackStarted = false
	n.config = make(map[byte]uint16)
	n.values = make(map[byte][]byte)
	if n.params.RadioChannel != 0 && n.nwkKey != [16]byte{} {
		n.netStatus = ezsp.NetworkStatusNoNetwork
	}
}

func (n *NCP) applyAck(ack uint8) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ackRx = ack
}

// HasEndpoint reports whether the host has registered an endpoint in the
// current ASH session (cleared by ASH RST, as on a real NCP).
func (n *NCP) HasEndpoint() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.endpoint
}

// Calls returns the EZSP frame IDs received so far, across all ASH sessions.
// Tests use it to assert wire ordering (e.g. addEndpoint before networkInit).
func (n *NCP) Calls() []uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]uint16(nil), n.calls...)
}

// Sent returns copies of frames sent by the host so far.
func (n *NCP) Sent() []SentZCL {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]SentZCL, len(n.sent))
	for i, s := range n.sent {
		out[i] = SentZCL{NWK: s.NWK, APS: s.APS, Contents: append([]byte(nil), s.Contents...)}
	}
	return out
}

func (n *NCP) handleDATA(conn net.Conn, f ash.Frame) {
	n.mu.Lock()
	n.ackRx = f.AckNum
	inSeq := f.FrmNum == n.frmRx
	if inSeq {
		n.frmRx = (n.frmRx + 1) & 7
	}
	ackNum := n.frmRx
	n.mu.Unlock()

	if !inSeq {
		wire, _ := ash.Encode(ash.Frame{Type: ash.TypeNAK, AckNum: ackNum})
		_, _ = conn.Write(wire)
		return
	}
	ack, _ := ash.Encode(ash.Frame{Type: ash.TypeACK, AckNum: ackNum})
	if _, err := conn.Write(ack); err != nil {
		return
	}

	reply, extra := n.ezspReply(f.Data)
	if reply != nil {
		if err := n.sendDATA(conn, ackNum, reply); err != nil {
			return
		}
	}
	for _, cb := range extra {
		if err := n.sendDATA(conn, ackNum, cb); err != nil {
			return
		}
	}
}

func (n *NCP) sendDATA(conn net.Conn, ackNum uint8, payload []byte) error {
	n.mu.Lock()
	frm := n.frmTx
	n.frmTx = (n.frmTx + 1) & 7
	n.mu.Unlock()
	data, err := ash.Encode(ash.Frame{Type: ash.TypeDATA, FrmNum: frm, AckNum: ackNum, Data: payload})
	if err != nil {
		return err
	}
	_, err = conn.Write(data)
	return err
}
