package ncp

import (
	"os"
	"testing"
)

func TestInstallCodesRoundTrip(t *testing.T) {
	d := Dir{Path: t.TempDir()}
	if err := d.WriteInstallCodes([]InstallCodeEntry{{IEEE: "00124b0000000001", InstallCode: "00112233445566778899aabbccddeeff"}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(d.InstallCodesPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	codes, err := d.ReadInstallCodes()
	if err != nil || len(codes) != 1 {
		t.Fatalf("%v %v", codes, err)
	}
}
