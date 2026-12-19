package ash

import "time"

// Reserved bytes (UG101 §4.2). These must be byte-stuffed inside a frame.
const (
	Flag       byte = 0x7E // ends a frame
	Escape     byte = 0x7D // next byte has bit 5 inverted
	XON        byte = 0x11
	XOFF       byte = 0x13
	Substitute byte = 0x18 // UART error; discard until Flag
	Cancel     byte = 0x1A // discard the current partial frame
	Wake       byte = 0xFF // between frames only; not escaped inside a frame
	EscapeXOR  byte = 0x20
)

// Protocol constants.
const (
	Version       = 0x02
	SeqMod        = 8
	MinDataLen    = 3
	MaxDataLen    = 128
	MaxWindow     = 7
	DefaultWindow = 1
	RSTAttempts   = 5
	RSTCancels    = 3
)

// Control-byte layout (UG101 Table 1).
const (
	ctrlDATAMask  byte = 0x80
	ctrlShortMask byte = 0xE0
	ctrlACK       byte = 0x80
	ctrlNAK       byte = 0xA0
	ctrlRST       byte = 0xC0
	ctrlRSTACK    byte = 0xC1
	ctrlERROR     byte = 0xC2

	frmNumShift = 4
	frmNumMask  = 0x07
	reTxMask    = 0x08
	nRdyMask    = 0x08
	ackNumMask  = 0x07
)

// Timing defaults from UG101 Table 4, used by the host link.
const (
	defaultRSTACKTimeout  = 5 * time.Second
	defaultAckTimeout     = 1600 * time.Millisecond
	defaultAckTimeoutMin  = 400 * time.Millisecond
	defaultAckTimeoutMax  = 3200 * time.Millisecond
	defaultMaxAckTimeouts = 4
)

// LFSR used to randomize DATA payloads (UG101 §4.3).
const (
	lfsrSeed = 0x42
	lfsrPoly = 0xB8
)

// ResetCode is the RSTACK reset reason or ERROR code (UG101 Table 3).
type ResetCode byte

const (
	ResetUnknown    ResetCode = 0x00
	ResetExternal   ResetCode = 0x01
	ResetPowerOn    ResetCode = 0x02
	ResetWatchdog   ResetCode = 0x03
	ResetAssert     ResetCode = 0x06
	ResetBootloader ResetCode = 0x09
	ResetSoftware   ResetCode = 0x0B
	ErrorAckTimeout ResetCode = 0x51
)

func (c ResetCode) String() string {
	switch c {
	case ResetUnknown:
		return "unknown"
	case ResetExternal:
		return "external"
	case ResetPowerOn:
		return "power-on"
	case ResetWatchdog:
		return "watchdog"
	case ResetAssert:
		return "assert"
	case ResetBootloader:
		return "bootloader"
	case ResetSoftware:
		return "software"
	case ErrorAckTimeout:
		return "ack-timeout"
	default:
		if c >= 0x80 {
			return "chip-specific"
		}
		return "other"
	}
}

func reserved(b byte) bool {
	switch b {
	case Flag, Escape, XON, XOFF, Substitute, Cancel:
		return true
	default:
		return false
	}
}

func inc3(n uint8) uint8 { return (n + 1) & 7 }

// within3 reports whether val lies on the modulo-8 interval [start, end].
func within3(start, val, end uint8) bool {
	return (val-start)&7 <= (end-start)&7
}
