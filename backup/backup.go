package backup

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jfriend/zncp/ezsp"
)

const (
	FormatV1   = "zigpy/open-coordinator-backup"
	Version    = 1
	FileName   = "ncp-backup.json"
	FileMode   = os.FileMode(0o600)
	DefaultSec = 5 // ENC-MIC-32
)

// Backup is the open-coordinator-backup JSON document (version 1).
// Binary fields are MSB-first hex with no 0x prefix.
type Backup struct {
	Metadata        Metadata       `json:"metadata"`
	StackSpecific   *StackSpecific `json:"stack_specific,omitempty"`
	CoordinatorIEEE string         `json:"coordinator_ieee"`
	PANID           string         `json:"pan_id"`
	ExtendedPANID   string         `json:"extended_pan_id"`
	Channel         uint8          `json:"channel"`
	ChannelMask     []uint8        `json:"channel_mask"`
	SecurityLevel   uint8          `json:"security_level"`
	NWKUpdateID     uint8          `json:"nwk_update_id"`
	NetworkKey      NetworkKey     `json:"network_key"`
	Devices         []Device       `json:"devices"`
}

type Metadata struct {
	Format   string         `json:"format"`
	Version  int            `json:"version"`
	Source   string         `json:"source"`
	Internal map[string]any `json:"internal,omitempty"`
}

type StackSpecific struct {
	EZSP *EZSPStack `json:"ezsp,omitempty"`
}

type EZSPStack struct {
	HashedTCLK string `json:"hashed_tclk,omitempty"`
}

type NetworkKey struct {
	Key            string `json:"key"`
	SequenceNumber uint8  `json:"sequence_number"`
	FrameCounter   uint32 `json:"frame_counter"`
}

type Device struct {
	IEEEAddress string   `json:"ieee_address"`
	NWKAddress  *string  `json:"nwk_address"`
	IsChild     bool     `json:"is_child,omitempty"`
	LinkKey     *LinkKey `json:"link_key,omitempty"`
}

type LinkKey struct {
	Key       string `json:"key"`
	RXCounter uint32 `json:"rx_counter"`
	TXCounter uint32 `json:"tx_counter"`
}

// Snapshot is the typed view used by the ncp host (canonical byte arrays).
type Snapshot struct {
	CoordinatorIEEE ezsp.EUI64
	PANID           uint16
	ExtendedPANID   ezsp.EUI64
	Channel         uint8
	ChannelMask     []uint8
	SecurityLevel   uint8
	NWKUpdateID     uint8
	NetworkKey      [16]byte
	KeySequence     uint8
	FrameCounter    uint32
	HashedTCLK      [16]byte
	HasHashedTCLK   bool
	EZSPProtocol    uint8
	Source          string
	Devices         []Device
}

func (s Snapshot) ToBackup() Backup {
	mask := s.ChannelMask
	if len(mask) == 0 {
		mask = ezsp.ChannelsFromMask(ezsp.ChannelMaskAll)
	}
	sec := s.SecurityLevel
	if sec == 0 {
		sec = DefaultSec
	}
	src := s.Source
	if src == "" {
		src = "zncp@dev"
	}
	b := Backup{
		Metadata: Metadata{
			Format:  FormatV1,
			Version: Version,
			Source:  src,
			Internal: map[string]any{
				"ezspVersion": int(s.EZSPProtocol),
			},
		},
		CoordinatorIEEE: s.CoordinatorIEEE.Hex(),
		PANID:           fmt.Sprintf("%04x", s.PANID),
		ExtendedPANID:   s.ExtendedPANID.Hex(),
		Channel:         s.Channel,
		ChannelMask:     mask,
		SecurityLevel:   sec,
		NWKUpdateID:     s.NWKUpdateID,
		NetworkKey: NetworkKey{
			Key:            hex.EncodeToString(s.NetworkKey[:]),
			SequenceNumber: s.KeySequence,
			FrameCounter:   s.FrameCounter,
		},
		Devices: s.Devices,
	}
	if b.Devices == nil {
		b.Devices = []Device{}
	}
	if s.HasHashedTCLK {
		b.StackSpecific = &StackSpecific{EZSP: &EZSPStack{
			HashedTCLK: hex.EncodeToString(s.HashedTCLK[:]),
		}}
	}
	return b
}

func (b Backup) Snapshot() (Snapshot, error) {
	if err := b.Validate(); err != nil {
		return Snapshot{}, err
	}
	eui, err := ezsp.ParseEUI64(b.CoordinatorIEEE)
	if err != nil {
		return Snapshot{}, err
	}
	epid, err := ezsp.ParseEUI64(b.ExtendedPANID)
	if err != nil {
		return Snapshot{}, err
	}
	pan, err := parseU16Hex(b.PANID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("backup: pan_id: %w", err)
	}
	nwk, err := parseKey16(b.NetworkKey.Key)
	if err != nil {
		return Snapshot{}, fmt.Errorf("backup: network_key.key: %w", err)
	}
	s := Snapshot{
		CoordinatorIEEE: eui,
		PANID:           pan,
		ExtendedPANID:   epid,
		Channel:         b.Channel,
		ChannelMask:     b.ChannelMask,
		SecurityLevel:   b.SecurityLevel,
		NWKUpdateID:     b.NWKUpdateID,
		NetworkKey:      nwk,
		KeySequence:     b.NetworkKey.SequenceNumber,
		FrameCounter:    b.NetworkKey.FrameCounter,
		Devices:         b.Devices,
	}
	if b.Metadata.Internal != nil {
		if v, ok := b.Metadata.Internal["ezspVersion"]; ok {
			switch t := v.(type) {
			case float64:
				s.EZSPProtocol = uint8(t)
			case int:
				s.EZSPProtocol = uint8(t)
			case json.Number:
				n, _ := t.Int64()
				s.EZSPProtocol = uint8(n)
			}
		}
	}
	if b.StackSpecific != nil && b.StackSpecific.EZSP != nil && b.StackSpecific.EZSP.HashedTCLK != "" {
		k, err := parseKey16(b.StackSpecific.EZSP.HashedTCLK)
		if err != nil {
			return Snapshot{}, fmt.Errorf("backup: hashed_tclk: %w", err)
		}
		s.HashedTCLK = k
		s.HasHashedTCLK = true
	}
	return s, nil
}

func parseU16Hex(s string) (uint16, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 2 {
		return 0, fmt.Errorf("need 2-byte hex, got %q", s)
	}
	return uint16(raw[0])<<8 | uint16(raw[1]), nil
}

func parseKey16(s string) ([16]byte, error) {
	var k [16]byte
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 16 {
		return k, fmt.Errorf("need 16-byte hex")
	}
	copy(k[:], raw)
	return k, nil
}

func (b Backup) Validate() error {
	if b.Metadata.Format != FormatV1 {
		return fmt.Errorf("backup: unsupported format %q", b.Metadata.Format)
	}
	if b.Metadata.Version != Version {
		return fmt.Errorf("backup: unsupported version %d", b.Metadata.Version)
	}
	if !ezsp.ValidChannel(b.Channel) {
		return fmt.Errorf("backup: channel %d out of range", b.Channel)
	}
	return nil
}

// Marshal encodes pretty JSON. Callers must not log the result.
func Marshal(b Backup) ([]byte, error) {
	if b.Devices == nil {
		b.Devices = []Device{}
	}
	return json.MarshalIndent(b, "", "  ")
}

func Unmarshal(data []byte) (Backup, error) {
	var b Backup
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&b); err != nil {
		return Backup{}, err
	}
	if err := b.Validate(); err != nil {
		return Backup{}, err
	}
	return b, nil
}

// WriteFile writes JSON with mode 0600. The path's directory must already exist.
func WriteFile(path string, b Backup) error {
	data, err := Marshal(b)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, FileMode); err != nil {
		return err
	}
	return os.Chmod(path, FileMode)
}

func ReadFile(path string) (Backup, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Backup{}, err
	}
	return Unmarshal(data)
}

func Path(dataDir string) string {
	return filepath.Join(dataDir, FileName)
}

// NowRFC3339 is used in coordinator.json timestamps.
func NowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
