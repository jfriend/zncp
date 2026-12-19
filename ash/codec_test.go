package ash

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type ug101File struct {
	Vectors []struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Wire     string `json:"wire"`
		Data     string `json:"data"`
		FrmNum   uint8  `json:"frmNum"`
		AckNum   uint8  `json:"ackNum"`
		ReTx     bool   `json:"reTx"`
		NotReady bool   `json:"notReady"`
	} `json:"vectors"`
	Stuffing []struct {
		Plain   string `json:"plain"`
		Stuffed string `json:"stuffed"`
	} `json:"stuffing"`
	LFSR string `json:"lfsr"`
}

func loadUG101(t *testing.T) ug101File {
	t.Helper()
	p := filepath.Join("..", "testdata", "ash", "ug101.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc ug101File
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestCRCUG101(t *testing.T) {
	cases := []struct {
		name string
		body string
		crc  uint16
	}{
		{"rst", "c0", 0x38BC},
		{"rstack", "c10202", 0x9B7B},
		{"ack1+", "81", 0x6059},
		{"ack6-", "8e", 0x91B6},
		{"nak6+", "a6", 0x34DC},
		{"nak5-", "ad", 0x85B7},
		{"data plain", "2500000002", 0x1AAD},
		{"data rand", "254221a856", 0xA609},
		{"data rsp plain", "5300800002021130", 0x6316},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CRC(mustHex(t, tc.body))
			if got != tc.crc {
				t.Fatalf("CRC=%04X want %04X", got, tc.crc)
			}
		})
	}
}

func TestLFSRPrefix(t *testing.T) {
	doc := loadUG101(t)
	want := mustHex(t, doc.LFSR)
	zeros := make([]byte, len(want))
	got := Randomize(zeros)
	if !bytes.Equal(got, want) {
		t.Fatalf("LFSR=%x want %x", got, want)
	}
}

func TestRandomizeInvolution(t *testing.T) {
	in := []byte{0x00, 0x80, 0x00, 0x02, 0x02, 0x11, 0x30}
	once := Randomize(in)
	twice := Randomize(once)
	if bytes.Equal(once, in) {
		t.Fatal("randomize was a no-op")
	}
	if !bytes.Equal(twice, in) {
		t.Fatalf("involution failed: %x", twice)
	}
}

func TestStuffingUG101(t *testing.T) {
	doc := loadUG101(t)
	for _, tc := range doc.Stuffing {
		plain := mustHex(t, tc.Plain)
		want := mustHex(t, tc.Stuffed)
		got := Stuff(plain)
		if !bytes.Equal(got, want) {
			t.Fatalf("Stuff(%x)=%x want %x", plain, got, want)
		}
		back, err := Unstuff(got)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(back, plain) {
			t.Fatalf("Unstuff=%x want %x", back, plain)
		}
	}
}

func TestStuffRoundTrip(t *testing.T) {
	var all []byte
	for i := 0; i < 256; i++ {
		all = append(all, byte(i))
	}
	back, err := Unstuff(Stuff(all))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, all) {
		t.Fatal("full-range stuff round-trip failed")
	}
}

func TestEncodeParseUG101(t *testing.T) {
	doc := loadUG101(t)
	for _, tc := range doc.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			wire := mustHex(t, tc.Wire)
			if wire[len(wire)-1] != Flag {
				t.Fatal("vector missing flag")
			}
			unstuffed, err := Unstuff(wire[:len(wire)-1])
			if err != nil {
				t.Fatal(err)
			}
			f, err := Parse(unstuffed)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.Type {
			case "rst":
				if f.Type != TypeRST {
					t.Fatalf("type %s", f.Type)
				}
			case "rstack":
				if f.Type != TypeRSTACK {
					t.Fatalf("type %s", f.Type)
				}
				if !bytes.Equal(f.Data, mustHex(t, tc.Data)) {
					t.Fatalf("data %x", f.Data)
				}
			case "ack":
				if f.Type != TypeACK || f.AckNum != tc.AckNum || f.NotReady != tc.NotReady {
					t.Fatalf("%+v", f)
				}
			case "nak":
				if f.Type != TypeNAK || f.AckNum != tc.AckNum || f.NotReady != tc.NotReady {
					t.Fatalf("%+v", f)
				}
			case "data":
				if f.Type != TypeDATA || f.FrmNum != tc.FrmNum || f.AckNum != tc.AckNum || f.ReTx != tc.ReTx {
					t.Fatalf("%+v", f)
				}
				if !bytes.Equal(f.Data, mustHex(t, tc.Data)) {
					t.Fatalf("data %x want %s", f.Data, tc.Data)
				}
				enc, err := Encode(Frame{Type: TypeDATA, FrmNum: tc.FrmNum, AckNum: tc.AckNum, ReTx: tc.ReTx, Data: mustHex(t, tc.Data)})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(enc, wire) {
					t.Fatalf("encode %x want %x", enc, wire)
				}
			case "data_plain":
				if f.Type != TypeDATA {
					t.Fatalf("type %s", f.Type)
				}
			default:
				t.Fatalf("unknown type %s", tc.Type)
			}
		})
	}
}

func TestEncodeRSTPrefix(t *testing.T) {
	wire := EncodeRST()
	if len(wire) < RSTCancels+4 {
		t.Fatalf("short: %x", wire)
	}
	for i := 0; i < RSTCancels; i++ {
		if wire[i] != Cancel {
			t.Fatalf("missing cancel at %d", i)
		}
	}
	if !bytes.Equal(wire[RSTCancels:], mustHex(t, "c038bc7e")) {
		t.Fatalf("rst %x", wire[RSTCancels:])
	}
}

func TestEncodeDATAStuffsReserved(t *testing.T) {
	// First LFSR byte is 0x42; 0x3C^0x42 = 0x7E, which must be stuffed.
	payload := []byte{0x3C, 0x00, 0x00}
	wire, err := Encode(Frame{Type: TypeDATA, Data: payload})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.IndexByte(wire[:len(wire)-1], Flag) >= 0 {
		t.Fatalf("unescaped flag inside frame: %x", wire)
	}
	if !bytes.Contains(wire, []byte{Escape, Flag ^ EscapeXOR}) {
		t.Fatalf("expected stuffed flag, got %x", wire)
	}
	unstuffed, err := Unstuff(wire[:len(wire)-1])
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(unstuffed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.Data, payload) {
		t.Fatalf("got %x", f.Data)
	}
}

func TestParseRejectsBadCRC(t *testing.T) {
	_, err := Parse(mustHex(t, "c038bd"))
	if err != ErrCRC {
		t.Fatalf("err=%v", err)
	}
}

func TestSeqWindow(t *testing.T) {
	if inc3(7) != 0 {
		t.Fatal("wrap")
	}
	if !within3(6, 0, 1) || !within3(6, 6, 1) || !within3(6, 1, 1) {
		t.Fatal("expected [6,7,0,1] to be inside [6,1]")
	}
	if within3(6, 2, 1) {
		t.Fatal("2 should be outside [6,1]")
	}
	if !within3(0, 0, 0) || within3(0, 1, 0) {
		t.Fatal("empty window only allows start")
	}
}

func TestERRORRoundTrip(t *testing.T) {
	f := Frame{Type: TypeERROR, Data: []byte{Version, byte(ErrorAckTimeout)}}
	wire, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	u, err := Unstuff(wire[:len(wire)-1])
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != TypeERROR || !bytes.Equal(got.Data, f.Data) {
		t.Fatalf("%+v", got)
	}
}
