package backup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jfriend/zncp/ezsp"
)

func TestSnapshotRoundTrip(t *testing.T) {
	eui, _ := ezsp.ParseEUI64("00124b0000000001")
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")
	var nwk, tclk [16]byte
	for i := range nwk {
		nwk[i] = 0xa5
		tclk[i] = 0xb1
	}
	s := Snapshot{
		CoordinatorIEEE: eui,
		PANID:           0x1a2b,
		ExtendedPANID:   epid,
		Channel:         25,
		ChannelMask:     []uint8{25},
		SecurityLevel:   DefaultSec,
		NetworkKey:      nwk,
		FrameCounter:    42,
		HashedTCLK:      tclk,
		HasHashedTCLK:   true,
		EZSPProtocol:    13,
		Source:          "zncp@test",
	}
	b := s.ToBackup()
	if b.Metadata.Format != FormatV1 || b.PANID != "1a2b" {
		t.Fatalf("%+v", b.Metadata)
	}
	if b.CoordinatorIEEE != "00124b0000000001" {
		t.Fatalf("ieee %s", b.CoordinatorIEEE)
	}
	if b.StackSpecific == nil || b.StackSpecific.EZSP.HashedTCLK != "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1" {
		t.Fatalf("tclk missing")
	}
	got, err := b.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got.PANID != s.PANID || got.Channel != 25 || got.NetworkKey != nwk || !got.HasHashedTCLK {
		t.Fatalf("%+v", got)
	}
}

func TestWriteFileMode(t *testing.T) {
	dir := t.TempDir()
	// gitignore forbids **/ncp-backup.json in-repo; temp dir is fine.
	path := filepath.Join(dir, "open-coordinator.json")
	eui, _ := ezsp.ParseEUI64("00124b0000000001")
	s := Snapshot{
		CoordinatorIEEE: eui,
		ExtendedPANID:   eui,
		PANID:           1,
		Channel:         15,
		NetworkKey:      [16]byte{1},
		Source:          "zncp@test",
		EZSPProtocol:    13,
	}
	if err := WriteFile(path, s.ToBackup()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != FileMode {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	got, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Channel != 15 {
		t.Fatalf("%+v", got)
	}
	raw, _ := os.ReadFile(path)
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatal(err)
	}
	if probe["metadata"].(map[string]any)["format"] != FormatV1 {
		t.Fatalf("format")
	}
}

func TestRejectsBadFormat(t *testing.T) {
	_, err := Unmarshal([]byte(`{"metadata":{"format":"nope","version":1},"channel":15,"coordinator_ieee":"00124b0000000001","pan_id":"0001","extended_pan_id":"00124b0000000001","channel_mask":[15],"security_level":5,"nwk_update_id":0,"network_key":{"key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sequence_number":0,"frame_counter":0},"devices":[]}`))
	if err == nil {
		t.Fatal("expected error")
	}
}
