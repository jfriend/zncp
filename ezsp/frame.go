package ezsp

import "encoding/binary"

// Frame is a decoded EZSP command or response (no ASH wrapping).
type Frame struct {
	Seq             uint8
	ID              uint16
	Params          []byte
	Response        bool
	AsyncCallback   bool
	Overflow        bool
	Truncated       bool
	CallbackPending bool
}

// Encode marshals f. Version commands always use the legacy header even when
// extended is true; all other frames use the v8+ header when extended is true.
func Encode(f Frame, extended bool) ([]byte, error) {
	if f.ID == IDVersion {
		return encodeLegacy(f), nil
	}
	if extended {
		return encodeExtended(f), nil
	}
	return encodeLegacy(f), nil
}

func encodeLegacy(f Frame) []byte {
	fc := fcCommand
	if f.Response {
		fc = fcResponse
	}
	out := []byte{f.Seq, fc, byte(f.ID)}
	return append(out, f.Params...)
}

func encodeExtended(f Frame) []byte {
	fcL := fcCommand
	if f.Response {
		fcL = fcResponse
	}
	if f.AsyncCallback {
		fcL |= fcAsyncCB
	}
	out := []byte{f.Seq, fcL, fcExtFormatV1, byte(f.ID), byte(f.ID >> 8)}
	return append(out, f.Params...)
}

// Parse decodes an EZSP payload. Pass extended=false for the version handshake
// (legacy 3-byte header) and true afterwards.
func Parse(p []byte, extended bool) (Frame, error) {
	if extended && len(p) >= extendedMinLen && p[2] == fcExtFormatV1 {
		return parseExtended(p)
	}
	return parseLegacy(p)
}

func parseLegacy(p []byte) (Frame, error) {
	if len(p) < legacyMinLen {
		return Frame{}, ErrShort
	}
	fc := p[1]
	f := Frame{
		Seq:             p[0],
		ID:              uint16(p[2]),
		Params:          append([]byte(nil), p[3:]...),
		Response:        fc&fcDirMask != 0,
		AsyncCallback:   fc&fcAsyncCB != 0,
		Overflow:        fc&fcOverflow != 0,
		Truncated:       fc&fcTrunc != 0,
		CallbackPending: fc&fcPending != 0,
	}
	return f, nil
}

func parseExtended(p []byte) (Frame, error) {
	if len(p) < extendedMinLen {
		return Frame{}, ErrShort
	}
	fc := p[1]
	f := Frame{
		Seq:             p[0],
		ID:              binary.LittleEndian.Uint16(p[3:5]),
		Params:          append([]byte(nil), p[5:]...),
		Response:        fc&fcDirMask != 0,
		AsyncCallback:   fc&fcAsyncCB != 0,
		Overflow:        fc&fcOverflow != 0,
		Truncated:       fc&fcTrunc != 0,
		CallbackPending: fc&fcPending != 0,
	}
	return f, nil
}

func parseVersionParams(p []byte) (VersionInfo, error) {
	if len(p) < 4 {
		return VersionInfo{}, ErrShort
	}
	return VersionInfo{
		Protocol:     p[0],
		StackType:    p[1],
		StackVersion: binary.LittleEndian.Uint16(p[2:4]),
	}, nil
}
