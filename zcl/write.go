package zcl

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/jfriend/zncp/ezsp"
)

// WriteAttr is one Write Attributes record.
type WriteAttr struct {
	ID   uint16
	Type byte
	Data []byte
}

// NewWriteAttr builds a raw write-attribute record. It copies data.
func NewWriteAttr(attr uint16, dataType byte, data []byte) WriteAttr {
	return WriteAttr{ID: attr, Type: dataType, Data: append([]byte(nil), data...)}
}

// WriteAttributeRecord is an alias for NewWriteAttr.
func WriteAttributeRecord(attr uint16, dataType byte, data []byte) WriteAttr {
	return NewWriteAttr(attr, dataType, data)
}

// WriteAttrBool builds a boolean write-attribute record.
func WriteAttrBool(attr uint16, v bool) WriteAttr {
	var b byte
	if v {
		b = 1
	}
	return WriteAttr{ID: attr, Type: TypeBool, Data: []byte{b}}
}

// WriteAttrEnum8 builds an enum8 write-attribute record.
func WriteAttrEnum8(attr uint16, v uint8) WriteAttr {
	return WriteAttr{ID: attr, Type: TypeEnum8, Data: []byte{v}}
}

// WriteAttrEnum builds an enum8 or enum16 write-attribute record.
func WriteAttrEnum(attr uint16, dataType byte, v uint16) WriteAttr {
	switch dataType {
	case TypeEnum8:
		return WriteAttrEnum8(attr, byte(v))
	case TypeEnum16:
		return WriteAttr{ID: attr, Type: TypeEnum16, Data: binary.LittleEndian.AppendUint16(nil, v)}
	default:
		return WriteAttr{ID: attr, Type: dataType, Data: nil}
	}
}

// WriteAttrUint builds an unsigned-integer write-attribute record for one of
// the ZCL uint types (uint8/16/24/32, including bitmap/enum aliases).
func WriteAttrUint(attr uint16, dataType byte, v uint64) WriteAttr {
	var data []byte
	switch dataType {
	case TypeBitmap8, TypeUint8, TypeEnum8:
		data = []byte{byte(v)}
	case TypeBitmap16, TypeUint16, TypeEnum16:
		data = binary.LittleEndian.AppendUint16(nil, uint16(v))
	case TypeUint24:
		data = []byte{byte(v), byte(v >> 8), byte(v >> 16)}
	case TypeBitmap32, TypeUint32:
		data = binary.LittleEndian.AppendUint32(nil, uint32(v))
	}
	return WriteAttr{ID: attr, Type: dataType, Data: data}
}

// WriteAttrUint8 builds a uint8 write-attribute record.
func WriteAttrUint8(attr uint16, v uint8) WriteAttr {
	return WriteAttrUint(attr, TypeUint8, uint64(v))
}

// WriteAttrUint16 builds a uint16 write-attribute record.
func WriteAttrUint16(attr uint16, v uint16) WriteAttr {
	return WriteAttrUint(attr, TypeUint16, uint64(v))
}

// WriteAttrUint32 builds a uint32 write-attribute record.
func WriteAttrUint32(attr uint16, v uint32) WriteAttr {
	return WriteAttrUint(attr, TypeUint32, uint64(v))
}

// WriteAttrEUI64 builds an IEEE-address (EUI64) write-attribute record. ZCL
// carries EUI64 values in little-endian byte order on the wire.
func WriteAttrEUI64(attr uint16, e ezsp.EUI64) WriteAttr {
	return WriteAttr{ID: attr, Type: TypeIEEEAddress, Data: ezsp.EncodeEUI64LE(e)}
}

// WriteAttributes builds a Write Attributes command payload.
func WriteAttributes(attrs ...WriteAttr) []byte {
	var out []byte
	for _, a := range attrs {
		out = binary.LittleEndian.AppendUint16(out, a.ID)
		out = append(out, a.Type)
		out = append(out, a.Data...)
	}
	return out
}

// ParseWriteAttributes decodes a Write Attributes request payload.
func ParseWriteAttributes(payload []byte) ([]WriteAttr, error) {
	var out []WriteAttr
	off := 0
	for off < len(payload) {
		if off+3 > len(payload) {
			return out, fmt.Errorf("zcl: short write attributes record")
		}
		id := binary.LittleEndian.Uint16(payload[off : off+2])
		typ := payload[off+2]
		off += 3
		n, err := typeSize(typ, payload[off:])
		if err != nil {
			return out, err
		}
		if off+n > len(payload) {
			return out, fmt.Errorf("zcl: short write attribute data")
		}
		out = append(out, WriteAttr{
			ID:   id,
			Type: typ,
			Data: append([]byte(nil), payload[off:off+n]...),
		})
		off += n
	}
	return out, nil
}

// AttributeStatus is one status entry in a Write Attributes Response.
type AttributeStatus struct {
	ID     uint16
	Status byte
}

// ParseWriteAttributesResponse decodes a Write Attributes Response payload.
// Devices normally include only failed attributes in the response.
func ParseWriteAttributesResponse(payload []byte) ([]AttributeStatus, error) {
	var out []AttributeStatus
	for off := 0; off < len(payload); {
		if off+3 > len(payload) {
			return out, fmt.Errorf("zcl: short write attributes response")
		}
		st := payload[off]
		id := binary.LittleEndian.Uint16(payload[off+1 : off+3])
		out = append(out, AttributeStatus{ID: id, Status: st})
		off += 3
	}
	return out, nil
}

// WriteError reports one or more failed attribute writes.
type WriteError struct {
	Cluster  uint16
	Failures []AttributeStatus
}

func (e *WriteError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "zcl: write attributes on cluster 0x%04x failed", e.Cluster)
	for i, f := range e.Failures {
		if i == 0 {
			b.WriteString(":")
		} else {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, " attr 0x%04x status 0x%02x", f.ID, f.Status)
	}
	return b.String()
}
