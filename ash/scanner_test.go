package ash

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestScannerFrames(t *testing.T) {
	rst := mustHex(t, "c038bc7e")
	ack := mustHex(t, "8160597e")
	r := bytes.NewReader(append(append([]byte{}, rst...), ack...))
	sc := NewScanner(r)
	f, err := sc.Next()
	if err != nil || f.Type != TypeRST {
		t.Fatalf("rst: %+v %v", f, err)
	}
	f, err = sc.Next()
	if err != nil || f.Type != TypeACK || f.AckNum != 1 {
		t.Fatalf("ack: %+v %v", f, err)
	}
	_, err = sc.Next()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("eof: %v", err)
	}
}

func TestScannerIgnoresXONXOFFAndFlags(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteByte(Flag)
	buf.WriteByte(XON)
	buf.Write(mustHex(t, "c038bc7e"))
	buf.WriteByte(XOFF)
	buf.WriteByte(Flag)
	sc := NewScanner(&buf)
	f, err := sc.Next()
	if err != nil || f.Type != TypeRST {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestScannerCancelDropsPartial(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0xC0, 0x00}) // partial junk
	buf.WriteByte(Cancel)
	buf.Write(mustHex(t, "c038bc7e"))
	sc := NewScanner(&buf)
	f, err := sc.Next()
	if err != nil || f.Type != TypeRST {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestScannerSubstituteSkipsUntilFlag(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0xC0, Substitute, 0x38, 0xBC, Flag})
	buf.Write(mustHex(t, "8160597e"))
	sc := NewScanner(&buf)
	f, err := sc.Next()
	if err != nil || f.Type != TypeACK {
		t.Fatalf("want ACK after substitute, got %+v %v", f, err)
	}
}

func TestScannerCRCThenGoodFrame(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(mustHex(t, "c038bd7e")) // bad CRC
	buf.Write(mustHex(t, "c038bc7e"))
	sc := NewScanner(&buf)
	_, err := sc.Next()
	if !errors.Is(err, ErrCRC) {
		t.Fatalf("want CRC, got %v", err)
	}
	f, err := sc.Next()
	if err != nil || f.Type != TypeRST {
		t.Fatalf("second %+v %v", f, err)
	}
}

func TestScannerRSTAfterCancels(t *testing.T) {
	sc := NewScanner(bytes.NewReader(EncodeRST()))
	f, err := sc.Next()
	if err != nil || f.Type != TypeRST {
		t.Fatalf("%+v %v", f, err)
	}
}
