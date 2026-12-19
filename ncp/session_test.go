package ncp_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jfriend/zncp/ash"
	"github.com/jfriend/zncp/backup"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
)

func testOpt(dir string) ncp.Options {
	return ncp.Options{
		Ezsp: ezsp.Options{
			Ash: ash.Options{
				Window:        1,
				RSTAttempts:   3,
				RSTACKTimeout: 200 * time.Millisecond,
				AckTimeout:    200 * time.Millisecond,
			},
			CommandTimeout: time.Second,
		},
		DataDir: dir,
		Source:  "zncp@test",
	}
}

func TestFormExportRestore(t *testing.T) {
	fn := &fakencp.NCP{ProtocolVersion: 13}
	rw := fn.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	s, err := ncp.Open(ctx, rw, testOpt(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	if _, err := s.ResumeNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	inf, err := s.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inf.HasNetwork {
		t.Fatal("expected blank NCP")
	}

	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")
	if err := s.FormNetwork(ctx, ncp.FormOpts{
		Channel:       15,
		PANID:         0x1234,
		ExtendedPANID: epid,
		NetworkKey:    fakencp.SyntheticTestKey,
		HashedTCLK:    fakencp.SyntheticTCLK,
	}); err != nil {
		t.Fatal(err)
	}
	inf, err = s.Info(ctx)
	if err != nil || !inf.HasNetwork || inf.Parameters.PANID != 0x1234 || inf.Parameters.RadioChannel != 15 {
		t.Fatalf("%+v %v", inf, err)
	}
	path, err := s.WriteBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != backup.FileMode {
		t.Fatalf("backup mode %o", fi.Mode().Perm())
	}
	snap, err := s.ExportBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.NetworkKey != fakencp.SyntheticTestKey {
		t.Fatal("key mismatch")
	}

	if err := s.FactoryReset(ctx); err != nil {
		t.Fatal(err)
	}
	inf, err = s.Info(ctx)
	if err != nil || inf.HasNetwork {
		t.Fatalf("after reset %+v %v", inf, err)
	}
	if err := s.Restore(ctx, snap); err != nil {
		t.Fatal(err)
	}
	inf, err = s.Info(ctx)
	if err != nil || !inf.HasNetwork || inf.Parameters.PANID != 0x1234 {
		t.Fatalf("after restore %+v %v", inf, err)
	}
}

func TestDirMode(t *testing.T) {
	d := ncp.Dir{Path: t.TempDir() + "/zncp-state"}
	if err := d.Ensure(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != ncp.DirMode {
		t.Fatalf("dir mode %o", fi.Mode().Perm())
	}
}
