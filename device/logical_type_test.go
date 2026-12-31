package device

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfriend/zncp/ezsp"
)

func TestRecordLogicalTypeRoundTrip(t *testing.T) {
	eui, err := ezsp.ParseEUI64("00158d0001234567")
	if err != nil {
		t.Fatal(err)
	}
	for _, lt := range []string{"router", "end_device", "coordinator", ""} {
		t.Run(lt, func(t *testing.T) {
			dir := t.TempDir()
			c, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			rec := Record{IEEE: eui.Hex(), Model: "X", LogicalType: lt}
			if err := c.Upsert(rec); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			if lt == "" {
				if strings.Contains(string(data), "logical_type") {
					t.Fatalf("empty logical_type should be omitted: %s", data)
				}
			} else if !strings.Contains(string(data), `"logical_type": "`+lt+`"`) {
				t.Fatalf("devices.json missing logical_type %q: %s", lt, data)
			}
			c2, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := c2.Get(eui)
			if !ok || got.LogicalType != lt {
				t.Fatalf("round trip %+v ok=%v want logical_type %q", got, ok, lt)
			}
		})
	}
}
