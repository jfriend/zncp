package zcl

import (
	"encoding/binary"
	"testing"
	"time"
	_ "time/tzdata"
)

func reportMap(reports []AttributeReport) map[uint16]AttributeReport {
	out := make(map[uint16]AttributeReport, len(reports))
	for _, r := range reports {
		out[r.ID] = r
	}
	return out
}

func zigbeeTestSeconds(t time.Time) uint32 {
	return uint32(t.UTC().Unix() - ZigbeeEpochOffset)
}

func TestTimeAttributesWithDST(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	ids := []uint16{
		AttrTime, AttrTimeStatus, AttrTimeZone,
		AttrDstStart, AttrDstEnd, AttrDstShift,
		AttrStandardTime, AttrLocalTime, 0x9999,
	}

	dstStart := time.Date(2024, time.March, 31, 1, 0, 0, 0, time.UTC)
	dstEnd := time.Date(2024, time.October, 27, 1, 0, 0, 0, time.UTC)

	t.Run("summer", func(t *testing.T) {
		now := time.Date(2024, time.July, 1, 12, 0, 0, 0, time.UTC)
		reports := TimeAttributesAt(ids, now, loc)
		if len(reports) != 8 {
			t.Fatalf("got %d reports: %+v", len(reports), reports)
		}
		got := reportMap(reports)
		if _, ok := got[0x9999]; ok {
			t.Fatal("unsupported attribute should be omitted")
		}

		ztime := zigbeeTestSeconds(now)
		if r := got[AttrTime]; r.Type != TypeUTC {
			t.Fatalf("time type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(ztime) {
			t.Fatalf("time value %d want %d", v, ztime)
		}
		if r := got[AttrTimeStatus]; r.Type != TypeBitmap8 || len(r.Data) != 1 || r.Data[0] != TimeStatusMaster|TimeStatusSynchronized {
			t.Fatalf("time status %+v", r)
		}
		if r := got[AttrTimeZone]; r.Type != TypeInt32 {
			t.Fatalf("timezone type %+v", r)
		} else if v, ok := r.Int(); !ok || v != 3600 {
			t.Fatalf("timezone %d", v)
		}
		if r := got[AttrDstStart]; r.Type != TypeUint32 {
			t.Fatalf("dst start type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(zigbeeTestSeconds(dstStart)) {
			t.Fatalf("dst start %d want %d", v, zigbeeTestSeconds(dstStart))
		}
		if r := got[AttrDstEnd]; r.Type != TypeUint32 {
			t.Fatalf("dst end type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(zigbeeTestSeconds(dstEnd)) {
			t.Fatalf("dst end %d want %d", v, zigbeeTestSeconds(dstEnd))
		}
		if r := got[AttrDstShift]; r.Type != TypeInt32 {
			t.Fatalf("dst shift type %+v", r)
		} else if v, ok := r.Int(); !ok || v != 3600 {
			t.Fatalf("dst shift %d", v)
		}
		if r := got[AttrStandardTime]; r.Type != TypeUTC {
			t.Fatalf("standard time type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(ztime+3600) {
			t.Fatalf("standard time %d want %d", v, ztime+3600)
		}
		if r := got[AttrLocalTime]; r.Type != TypeUTC {
			t.Fatalf("local time type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(ztime+7200) {
			t.Fatalf("local time %d want %d", v, ztime+7200)
		}
	})

	t.Run("winter", func(t *testing.T) {
		now := time.Date(2024, time.January, 15, 12, 0, 0, 0, time.UTC)
		reports := TimeAttributesAt(ids, now, loc)
		got := reportMap(reports)
		ztime := zigbeeTestSeconds(now)
		if r := got[AttrLocalTime]; r.Type != TypeUTC {
			t.Fatalf("local time type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(ztime+3600) {
			t.Fatalf("local time %d want %d", v, ztime+3600)
		}
		if r := got[AttrStandardTime]; r.Type != TypeUTC {
			t.Fatalf("standard time type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(ztime+3600) {
			t.Fatalf("standard time %d want %d", v, ztime+3600)
		}
		if r := got[AttrTimeZone]; r.Type != TypeInt32 {
			t.Fatalf("timezone type %+v", r)
		} else if v, ok := r.Int(); !ok || v != 3600 {
			t.Fatalf("timezone %d", v)
		}
		if r := got[AttrDstStart]; r.Type != TypeUint32 {
			t.Fatalf("dst start type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(zigbeeTestSeconds(dstStart)) {
			t.Fatalf("dst start %d want %d", v, zigbeeTestSeconds(dstStart))
		}
		if r := got[AttrDstEnd]; r.Type != TypeUint32 {
			t.Fatalf("dst end type %+v", r)
		} else if v, ok := r.Uint(); !ok || v != uint64(zigbeeTestSeconds(dstEnd)) {
			t.Fatalf("dst end %d want %d", v, zigbeeTestSeconds(dstEnd))
		}
		if r := got[AttrDstShift]; r.Type != TypeInt32 {
			t.Fatalf("dst shift type %+v", r)
		} else if v, ok := r.Int(); !ok || v != 3600 {
			t.Fatalf("dst shift %d", v)
		}
	})

	t.Run("now location default", func(t *testing.T) {
		now := time.Date(2024, time.July, 1, 12, 0, 0, 0, loc)
		got := reportMap(TimeAttributes([]uint16{AttrTimeZone, AttrLocalTime}, now))
		if v, ok := got[AttrTimeZone].Int(); !ok || v != 3600 {
			t.Fatalf("timezone %d", v)
		}
		if v, ok := got[AttrLocalTime].Uint(); !ok || v != uint64(zigbeeTestSeconds(now)+7200) {
			t.Fatalf("local time %d", v)
		}
	})
}

func TestTimeAttributesNegativeOffset(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2024, time.July, 1, 12, 0, 0, 0, time.UTC)
	got := reportMap(TimeAttributesAt([]uint16{
		AttrTimeZone, AttrDstStart, AttrDstEnd, AttrDstShift, AttrLocalTime,
	}, now, loc))

	if v, ok := got[AttrTimeZone].Int(); !ok || v != -18000 {
		t.Fatalf("timezone %d", v)
	}
	if v, ok := got[AttrDstShift].Int(); !ok || v != 3600 {
		t.Fatalf("dst shift %d", v)
	}
	if v, ok := got[AttrDstStart].Uint(); !ok || v != uint64(zigbeeTestSeconds(time.Date(2024, time.March, 10, 7, 0, 0, 0, time.UTC))) {
		t.Fatalf("dst start %d", v)
	}
	if v, ok := got[AttrDstEnd].Uint(); !ok || v != uint64(zigbeeTestSeconds(time.Date(2024, time.November, 3, 6, 0, 0, 0, time.UTC))) {
		t.Fatalf("dst end %d", v)
	}
	if v, ok := got[AttrLocalTime].Uint(); !ok || v != uint64(zigbeeTestSeconds(now)-14400) {
		t.Fatalf("local time %d", v)
	}
}

func TestTimeAttributesWithoutDST(t *testing.T) {
	loc := time.FixedZone("UTC+5:30", 19800)
	now := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	got := reportMap(TimeAttributesAt([]uint16{
		AttrTimeZone, AttrDstStart, AttrDstEnd, AttrDstShift,
		AttrStandardTime, AttrLocalTime,
	}, now, loc))

	if v, ok := got[AttrTimeZone].Int(); !ok || v != 19800 {
		t.Fatalf("timezone %d", v)
	}
	if v, ok := got[AttrDstStart].Uint(); !ok || v != 0xffffffff {
		t.Fatalf("dst start %x", v)
	}
	if v, ok := got[AttrDstEnd].Uint(); !ok || v != 0xffffffff {
		t.Fatalf("dst end %x", v)
	}
	if v, ok := got[AttrDstShift].Int(); !ok || v != 0 {
		t.Fatalf("dst shift %d", v)
	}
	ztime := zigbeeTestSeconds(now)
	if v, ok := got[AttrStandardTime].Uint(); !ok || v != uint64(ztime+19800) {
		t.Fatalf("standard time %d", v)
	}
	if v, ok := got[AttrLocalTime].Uint(); !ok || v != uint64(ztime+19800) {
		t.Fatalf("local time %d", v)
	}
}

func TestTimeReadAttributesResponseUnsupported(t *testing.T) {
	now := time.Unix(ZigbeeEpochOffset+1234, 0).UTC()
	ids := []uint16{AttrTime, AttrTimeZone, 0x9999}
	reports := TimeAttributes(ids, now)
	payload := EncodeReadAttributesResponse(ids, reports)

	off := 0
	if binary.LittleEndian.Uint16(payload[off:off+2]) != AttrTime || payload[off+2] != StatusSuccess ||
		payload[off+3] != TypeUTC {
		t.Fatalf("time response %x", payload)
	}
	if binary.LittleEndian.Uint32(payload[off+4:off+8]) != 1234 {
		t.Fatalf("time response %x", payload)
	}
	off += 8
	if binary.LittleEndian.Uint16(payload[off:off+2]) != AttrTimeZone || payload[off+2] != StatusSuccess ||
		payload[off+3] != TypeInt32 {
		t.Fatalf("timezone response %x", payload)
	}
	off += 8
	if binary.LittleEndian.Uint16(payload[off:off+2]) != 0x9999 || payload[off+2] != StatusUnsupportedAttribute {
		t.Fatalf("unsupported response %x", payload)
	}
	if len(payload) != off+3 {
		t.Fatalf("unexpected trailing bytes: %x", payload)
	}
}
