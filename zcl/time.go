package zcl

import (
	"encoding/binary"
	"time"
)

// ZigbeeEpochOffset is the number of Unix seconds between 1970-01-01 and the
// ZCL UTC epoch of 2000-01-01 00:00:00 UTC.
const ZigbeeEpochOffset int64 = 946684800

// Time cluster TimeStatus bitmap bits.
const (
	TimeStatusMaster        byte = 0x01
	TimeStatusSynchronized  byte = 0x02
	TimeStatusMasterZoneDst byte = 0x04
	TimeStatusSuperseding   byte = 0x08
)

const (
	// timeStatusReported advertises the coordinator as the time master with a
	// synchronized clock.
	timeStatusReported byte = TimeStatusMaster | TimeStatusSynchronized
	// timeNotApplicable is the ZCL sentinel for DstStart/DstEnd when DST is not
	// used by the location.
	timeNotApplicable uint32 = 0xffffffff
)

// TimeAttributes returns standard Time cluster attribute reports for the
// requested attribute IDs, evaluated at now using now's location. Unknown IDs
// are omitted so the caller can answer them with StatusUnsupportedAttribute.
// An optional location overrides now's location; a nil location defaults to
// the system local time zone.
func TimeAttributes(ids []uint16, now time.Time, locs ...*time.Location) []AttributeReport {
	if len(locs) > 0 {
		return TimeAttributesAt(ids, now, locs[0])
	}
	return TimeAttributesAt(ids, now, now.Location())
}

// TimeAttributesAt is TimeAttributes with an explicit location. A nil location
// defaults to the system local time zone.
func TimeAttributesAt(ids []uint16, now time.Time, loc *time.Location) []AttributeReport {
	if loc == nil {
		loc = time.Local
	}
	local := now.In(loc)
	ztime := zigbeeSeconds(now)
	_, localOffset := local.Zone()
	zone := timeZoneInfo(local, loc)

	out := make([]AttributeReport, 0, len(ids))
	for _, id := range ids {
		switch id {
		case AttrTime:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUTC,
				Data: binary.LittleEndian.AppendUint32(nil, ztime),
			})
		case AttrTimeStatus:
			out = append(out, AttributeReport{ID: id, Type: TypeBitmap8, Data: []byte{timeStatusReported}})
		case AttrTimeZone:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeInt32,
				Data: binary.LittleEndian.AppendUint32(nil, uint32(zone.timeZone)),
			})
		case AttrDstStart:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUint32,
				Data: binary.LittleEndian.AppendUint32(nil, zone.dstStart),
			})
		case AttrDstEnd:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUint32,
				Data: binary.LittleEndian.AppendUint32(nil, zone.dstEnd),
			})
		case AttrDstShift:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeInt32,
				Data: binary.LittleEndian.AppendUint32(nil, uint32(zone.dstShift)),
			})
		case AttrStandardTime:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUTC,
				Data: binary.LittleEndian.AppendUint32(nil, uint32(int64(ztime)+int64(zone.timeZone))),
			})
		case AttrLocalTime:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUTC,
				Data: binary.LittleEndian.AppendUint32(nil, uint32(int64(ztime)+int64(localOffset))),
			})
		case AttrLastSetTime:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUTC,
				Data: binary.LittleEndian.AppendUint32(nil, ztime),
			})
		case AttrValidUntilTime:
			out = append(out, AttributeReport{
				ID:   id,
				Type: TypeUTC,
				Data: binary.LittleEndian.AppendUint32(nil, ztime+300),
			})
		}
	}
	return out
}

func zigbeeSeconds(t time.Time) uint32 {
	return uint32(t.UTC().Unix() - ZigbeeEpochOffset)
}

type timeZoneAttributes struct {
	timeZone int32
	dstStart uint32
	dstEnd   uint32
	dstShift int32
}

type zonePeriod struct {
	offset int32
	isDST  bool
	start  time.Time
	end    time.Time
}

// timeZoneInfo derives the standard UTC offset, DST shift, and the current or
// next DST window for local.
func timeZoneInfo(local time.Time, loc *time.Location) timeZoneAttributes {
	_, currentOffset := local.Zone()
	info := timeZoneAttributes{
		timeZone: int32(currentOffset),
		dstStart: timeNotApplicable,
		dstEnd:   timeNotApplicable,
	}
	year := local.Year()
	periods := zonePeriods(loc, year-1, year+2)
	if len(periods) == 0 {
		return info
	}

	curIdx := -1
	for i, p := range periods {
		if !p.start.After(local) && (p.end.IsZero() || local.Before(p.end)) {
			curIdx = i
			break
		}
	}

	// Standard offset is the current offset when standard time is in effect,
	// otherwise the offset of an adjacent standard-time period.
	currentDST := local.IsDST()
	if currentDST {
		found := false
		if curIdx >= 0 {
			for j := curIdx - 1; j >= 0; j-- {
				if !periods[j].isDST {
					info.timeZone = periods[j].offset
					found = true
					break
				}
			}
			if !found {
				for j := curIdx + 1; j < len(periods); j++ {
					if !periods[j].isDST {
						info.timeZone = periods[j].offset
						found = true
						break
					}
				}
			}
		}
		if !found {
			for _, p := range periods {
				if !p.isDST {
					info.timeZone = p.offset
					break
				}
			}
		}
	}

	// Find the DST offset from the current or next DST period.
	var dstOffset int32
	hasDST := false
	if curIdx >= 0 && periods[curIdx].isDST {
		hasDST = true
		dstOffset = periods[curIdx].offset
	} else if curIdx >= 0 {
		for j := curIdx + 1; j < len(periods); j++ {
			if periods[j].isDST {
				hasDST = true
				dstOffset = periods[j].offset
				break
			}
		}
	}
	if !hasDST {
		for _, p := range periods {
			if p.isDST {
				hasDST = true
				dstOffset = p.offset
				break
			}
		}
	}
	if !hasDST {
		return info
	}
	info.dstShift = dstOffset - info.timeZone

	// Report the DST window that is currently in effect, or the next one when
	// standard time is in effect, so DstStart is always before DstEnd.
	if curIdx >= 0 {
		if periods[curIdx].isDST {
			if !periods[curIdx].start.IsZero() {
				info.dstStart = zigbeeSeconds(periods[curIdx].start)
			}
			if !periods[curIdx].end.IsZero() {
				info.dstEnd = zigbeeSeconds(periods[curIdx].end)
			}
		} else {
			for j := curIdx + 1; j < len(periods); j++ {
				if !periods[j].isDST {
					continue
				}
				if !periods[j].start.IsZero() {
					info.dstStart = zigbeeSeconds(periods[j].start)
				}
				if !periods[j].end.IsZero() {
					info.dstEnd = zigbeeSeconds(periods[j].end)
				}
				break
			}
		}
	}

	// Fall back to transitions within the local calendar year if the current
	// or next DST period was not found in the scan window.
	if info.dstStart == timeNotApplicable || info.dstEnd == timeNotApplicable {
		for i := 0; i+1 < len(periods); i++ {
			cur, next := periods[i], periods[i+1]
			if cur.isDST == next.isDST || cur.end.IsZero() || cur.end.In(loc).Year() != year {
				continue
			}
			if next.isDST && info.dstStart == timeNotApplicable {
				info.dstStart = zigbeeSeconds(cur.end)
			} else if !next.isDST && info.dstEnd == timeNotApplicable {
				info.dstEnd = zigbeeSeconds(cur.end)
			}
		}
	}
	return info
}

// zonePeriods walks the zone periods that overlap the local calendar years
// [startYear, endYear), using ZoneBounds to jump directly between transitions.
func zonePeriods(loc *time.Location, startYear, endYear int) []zonePeriod {
	cursor := time.Date(startYear, time.January, 1, 0, 0, 0, 0, loc)
	limit := time.Date(endYear, time.January, 1, 0, 0, 0, 0, loc)
	var out []zonePeriod
	for cursor.Before(limit) {
		_, off := cursor.Zone()
		pStart, pEnd := cursor.ZoneBounds()
		out = append(out, zonePeriod{
			offset: int32(off),
			isDST:  cursor.IsDST(),
			start:  pStart,
			end:    pEnd,
		})
		if pEnd.IsZero() || !pEnd.After(cursor) || !pEnd.Before(limit) {
			break
		}
		cursor = pEnd
	}
	return out
}
