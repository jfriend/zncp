package ncp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/jfriend/zncp/backup"
	"github.com/jfriend/zncp/ezsp"
)

// Options configure a coordinator session.
type Options struct {
	Ezsp    ezsp.Options
	DataDir string
	Dialer  *net.Dialer
	Source  string // backup metadata.source, e.g. zncp@dev
	// Logger receives the pre-network stack configuration logs
	// (ConfigureStack runs inside Open/Dial, before a Host exists).
	// Nil falls back to slog.Default() at the time of the call.
	Logger *slog.Logger
}

func (o Options) withDefaults() Options {
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{Timeout: 10 * time.Second}
	}
	if o.Source == "" {
		o.Source = "zncp@dev"
	}
	return o
}

// Session is a live EZSP host plus optional data-dir.
type Session struct {
	ez   *ezsp.Conn
	rw   io.Closer
	opt  Options
	Dir  Dir
	Host string
	Port int

	// Local HA endpoint registration for this ASH session. ASH RST
	// reboots the NCP and forgets endpoints, so registration is owned
	// per Session: ensureLocalEndpoint runs before any call that brings
	// the stack to NETWORK_UP, and StartHost reuses it instead of
	// sending a second addEndpoint (which a NETWORK_UP NCP rejects
	// with EzspStatus 0x38). See #6.
	epMu               sync.Mutex
	endpointRegistered bool
	endpointEver       bool

	// stackConfigured records that ConfigureStack has been applied in
	// this ASH session. ASH RST in the next Open creates a fresh
	// Session, so it starts false again; FactoryReset clears it so
	// Restore/FormNetwork re-apply the table after a token wipe (#12).
	stackCfgMu      sync.Mutex
	stackConfigured bool
}

func (s *Session) EZSP() *ezsp.Conn { return s.ez }

func (s *Session) Close() error {
	err := s.ez.Close()
	if s.rw != nil {
		_ = s.rw.Close()
	}
	return err
}

// Open wraps an already-connected transport (tests, UART later).
// ezsp.Open performs ASH RST and version negotiation; ConfigureStack
// then runs immediately, before any addEndpoint/networkInit/
// formNetwork/restore can bring the stack to NETWORK_UP (#12).
func Open(ctx context.Context, rw io.ReadWriteCloser, opt Options) (*Session, error) {
	opt = opt.withDefaults()
	c, err := ezsp.Open(ctx, rw, opt.Ezsp)
	if err != nil {
		return nil, err
	}
	s := &Session{ez: c, rw: rw, opt: opt, Dir: Dir{Path: opt.DataDir}}
	if err := s.ensureStackConfigured(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// Dial opens TCP host:port and performs ASH/EZSP handshake.
func Dial(ctx context.Context, host string, port int, opt Options) (*Session, error) {
	opt = opt.withDefaults()
	if host == "" {
		return nil, fmt.Errorf("ncp: host is required")
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := opt.Dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	s, err := Open(ctx, conn, opt)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	s.Host = host
	s.Port = port
	return s, nil
}

// Info is a non-secret coordinator/network summary.
type Info struct {
	EUI64         ezsp.EUI64
	NodeID        uint16
	Version       ezsp.VersionInfo
	NetworkStatus byte
	NodeType      byte
	Parameters    ezsp.NetworkParameters
	HasNetwork    bool
}

func (s *Session) Info(ctx context.Context) (Info, error) {
	var inf Info
	var err error
	inf.Version = s.ez.Version()
	inf.EUI64, err = s.ez.GetEui64(ctx)
	if err != nil {
		return inf, err
	}
	inf.NodeID, err = s.ez.GetNodeId(ctx)
	if err != nil {
		return inf, err
	}
	inf.NetworkStatus, err = s.ez.NetworkState(ctx)
	if err != nil {
		return inf, err
	}
	if inf.NetworkStatus == ezsp.NetworkStatusNoNetwork {
		return inf, nil
	}
	nt, p, err := s.ez.GetNetworkParameters(ctx)
	if err != nil {
		return inf, err
	}
	inf.NodeType = nt
	inf.Parameters = p
	inf.HasNetwork = true
	return inf, nil
}

// ResumeNetwork calls networkInit so a stored PAN comes back up after ASH reset.
// The pre-network stack configuration is ensured first, before the
// already-joined early return below, so it is never skipped on a fresh
// session (#12). The local HA endpoint is registered next, while the
// stack is still down: once NETWORK_UP, the NCP rejects addEndpoint
// with EzspStatus 0x38 (#6).
func (s *Session) ResumeNetwork(ctx context.Context) (byte, error) {
	if err := s.ensureStackConfigured(ctx); err != nil {
		return 0, err
	}
	st, err := s.ez.NetworkState(ctx)
	if err != nil {
		return 0, err
	}
	if st == ezsp.NetworkStatusJoined || st == ezsp.NetworkStatusJoinedNoParent {
		return st, nil
	}
	if err := s.ensureLocalEndpoint(ctx); err != nil {
		return 0, err
	}
	initSt, err := s.ez.NetworkInit(ctx)
	if err != nil {
		return 0, err
	}
	if initSt != ezsp.EmberSuccess && initSt != ezsp.EmberNotJoined {
		return initSt, fmt.Errorf("%w: networkInit ember status 0x%02x", ezsp.ErrStatus, initSt)
	}
	return s.ez.NetworkState(ctx)
}

// ExportBackup reads PAN parameters and keys. Never log the result.
func (s *Session) ExportBackup(ctx context.Context) (backup.Snapshot, error) {
	inf, err := s.Info(ctx)
	if err != nil {
		return backup.Snapshot{}, err
	}
	if !inf.HasNetwork {
		return backup.Snapshot{}, ezsp.ErrNoNetwork
	}
	nwk, ninfo, err := s.ez.ExportNetworkKey(ctx)
	if err != nil {
		return backup.Snapshot{}, err
	}
	snap := backup.Snapshot{
		CoordinatorIEEE: inf.EUI64,
		PANID:           inf.Parameters.PANID,
		ExtendedPANID:   inf.Parameters.ExtendedPANID,
		Channel:         inf.Parameters.RadioChannel,
		ChannelMask:     ezsp.ChannelsFromMask(inf.Parameters.Channels),
		SecurityLevel:   backup.DefaultSec,
		NWKUpdateID:     inf.Parameters.NWKUpdateID,
		NetworkKey:      nwk,
		KeySequence:     ninfo.NetworkKeySequence,
		FrameCounter:    ninfo.NetworkKeyFrameCounter,
		EZSPProtocol:    inf.Version.Protocol,
		Source:          s.opt.Source,
		Devices:         []backup.Device{},
	}
	if tclk, err := s.ez.ExportTCLinkKey(ctx); err == nil {
		snap.HashedTCLK = tclk
		snap.HasHashedTCLK = true
	}
	return snap, nil
}

func (s *Session) WriteBackup(ctx context.Context) (string, error) {
	if s.Dir.Path == "" {
		return "", fmt.Errorf("ncp: data-dir is required to write backup")
	}
	snap, err := s.ExportBackup(ctx)
	if err != nil {
		return "", err
	}
	if err := s.Dir.Ensure(); err != nil {
		return "", err
	}
	path := s.Dir.BackupPath()
	if err := backup.WriteFile(path, snap.ToBackup()); err != nil {
		return "", err
	}
	_ = s.SaveCoordinator(snap)
	return path, nil
}

// SaveCoordinator writes coordinator.json (non-secret) from a backup snapshot.
func (s *Session) SaveCoordinator(snap backup.Snapshot) error {
	c := Coordinator{
		Host:          s.Host,
		Port:          s.Port,
		EUI64:         snap.CoordinatorIEEE.String(),
		Channel:       snap.Channel,
		PANID:         fmt.Sprintf("%04x", snap.PANID),
		ExtendedPANID: snap.ExtendedPANID.Hex(),
		EZSPProtocol:  snap.EZSPProtocol,
		BackedUpAt:    Timestamp(),
	}
	if prev, err := s.Dir.ReadCoordinator(); err == nil {
		if c.Host == "" {
			c.Host = prev.Host
		}
		if c.Port == 0 {
			c.Port = prev.Port
		}
	}
	return s.Dir.WriteCoordinator(c)
}

// FormOpts is used by setup to create a new PAN.
type FormOpts struct {
	Channel       byte // 0 = default
	PANID         uint16
	ExtendedPANID ezsp.EUI64
	NetworkKey    [16]byte
	HashedTCLK    [16]byte
}

func (o FormOpts) withRandom() (FormOpts, error) {
	if o.Channel == 0 {
		o.Channel = ezsp.DefaultChannel
	}
	if !ezsp.ValidChannel(o.Channel) {
		return o, fmt.Errorf("%w (%d)", ezsp.ErrBadChannel, o.Channel)
	}
	if o.PANID == 0 {
		var b [2]byte
		if _, err := rand.Read(b[:]); err != nil {
			return o, err
		}
		o.PANID = binary.LittleEndian.Uint16(b[:])
		if o.PANID == 0 || o.PANID == 0xffff {
			o.PANID = 0x1a2b
		}
	}
	if o.ExtendedPANID.IsZero() {
		if _, err := rand.Read(o.ExtendedPANID[:]); err != nil {
			return o, err
		}
	}
	if keyZero(o.NetworkKey) {
		if _, err := rand.Read(o.NetworkKey[:]); err != nil {
			return o, err
		}
	}
	if keyZero(o.HashedTCLK) {
		if _, err := rand.Read(o.HashedTCLK[:]); err != nil {
			return o, err
		}
	}
	return o, nil
}

func keyZero(k [16]byte) bool {
	return k == [16]byte{}
}

// FormNetwork configures Z3 security and forms a coordinator PAN.
// The local HA endpoint is registered before forming, while the stack
// is still down (#6).
func (s *Session) FormNetwork(ctx context.Context, o FormOpts) error {
	o, err := o.withRandom()
	if err != nil {
		return err
	}
	if err := s.ensureStackConfigured(ctx); err != nil {
		return err
	}
	if err := s.ensureLocalEndpoint(ctx); err != nil {
		return err
	}
	sec := ezsp.InitialSecurityState{
		Bitmask:            ezsp.SecFormZ3,
		PreconfiguredKey:   o.HashedTCLK,
		NetworkKey:         o.NetworkKey,
		NetworkKeySequence: 0,
	}
	if err := s.ez.SetInitialSecurityState(ctx, sec); err != nil {
		return err
	}
	p := ezsp.NetworkParameters{
		ExtendedPANID: o.ExtendedPANID,
		PANID:         o.PANID,
		RadioTxPower:  ezsp.DefaultRadioTxPower,
		RadioChannel:  o.Channel,
		JoinMethod:    ezsp.JoinMACAssociation,
		NWKManagerID:  0,
		NWKUpdateID:   0,
		Channels:      ezsp.ChannelMaskAll,
	}
	return s.ez.FormNetwork(ctx, p)
}

// Restore writes backup material to the NCP then forms that PAN. The local
// HA endpoint is (re-)registered after the factory reset and before
// forming, while the stack is still down (#6).
func (s *Session) Restore(ctx context.Context, snap backup.Snapshot) error {
	if err := s.FactoryReset(ctx); err != nil {
		return err
	}
	// FactoryReset clears stackConfigured, so the table is re-applied
	// here — after the token wipe, before any endpoint/form call (#12).
	if err := s.ensureStackConfigured(ctx); err != nil {
		return err
	}
	if snap.FrameCounter > 0 {
		if err := s.ez.SetNWKFrameCounter(ctx, snap.FrameCounter); err != nil {
			return err
		}
	}
	tclk := snap.HashedTCLK
	if !snap.HasHashedTCLK {
		tclk = ezsp.ZigBeeAlliance09
	}
	bitmask := ezsp.SecFormZ3 | ezsp.SecNoFrameCounterReset
	if !snap.HasHashedTCLK {
		bitmask = ezsp.SecTrustCenterGlobalLinkKey | ezsp.SecHavePreconfiguredKey |
			ezsp.SecHaveNetworkKey | ezsp.SecRequireEncryptedKey | ezsp.SecNoFrameCounterReset
	}
	sec := ezsp.InitialSecurityState{
		Bitmask:            bitmask,
		PreconfiguredKey:   tclk,
		NetworkKey:         snap.NetworkKey,
		NetworkKeySequence: snap.KeySequence,
	}
	if err := s.ez.SetInitialSecurityState(ctx, sec); err != nil {
		return err
	}
	chMask := ezsp.ChannelMask(snap.ChannelMask...)
	if chMask == 0 {
		chMask = ezsp.ChannelMaskAll
	}
	p := ezsp.NetworkParameters{
		ExtendedPANID: snap.ExtendedPANID,
		PANID:         snap.PANID,
		RadioTxPower:  ezsp.DefaultRadioTxPower,
		RadioChannel:  snap.Channel,
		JoinMethod:    ezsp.JoinMACAssociation,
		NWKManagerID:  0,
		NWKUpdateID:   snap.NWKUpdateID,
		Channels:      chMask,
	}
	if err := s.ensureLocalEndpoint(ctx); err != nil {
		return err
	}
	return s.ez.FormNetwork(ctx, p)
}

// FactoryReset leaves any PAN and clears NVM3 tokens. Whether the reset
// also drops the NCP's RAM endpoint table is firmware-dependent, so the
// session forgets its registration here and the next ensureLocalEndpoint
// re-registers (tolerating a duplicate only if this session registered
// the endpoint before the reset; see ensureLocalEndpoint).
func (s *Session) FactoryReset(ctx context.Context) error {
	_ = s.ez.LeaveNetwork(ctx)
	err := s.ez.TokenFactoryReset(ctx, false, false)
	s.invalidateLocalEndpoint()
	s.stackCfgMu.Lock()
	s.stackConfigured = false
	s.stackCfgMu.Unlock()
	return err
}

func (inf Info) Summary() string {
	if !inf.HasNetwork {
		return fmt.Sprintf("EUI64 %s  EZSP %s  network BLANK", inf.EUI64, inf.Version)
	}
	return fmt.Sprintf("EUI64 %s  EZSP %s  %s %s PAN 0x%04x EPID %s ch %d",
		inf.EUI64, inf.Version, ezsp.NetworkStatusName(inf.NetworkStatus),
		ezsp.NodeTypeName(inf.NodeType), inf.Parameters.PANID,
		inf.Parameters.ExtendedPANID.Hex(), inf.Parameters.RadioChannel)
}
