package ezsp

import (
	"errors"
	"fmt"
)

var (
	ErrShort           = errors.New("ezsp: frame too short")
	ErrDirection       = errors.New("ezsp: expected a response frame")
	ErrTruncated       = errors.New("ezsp: NCP truncated the response")
	ErrUnexpectedID    = errors.New("ezsp: unexpected frame ID")
	ErrProtocolVersion = errors.New("ezsp: NCP EZSP version is below 13")
	ErrClosed          = errors.New("ezsp: closed")
	ErrNotConnected    = errors.New("ezsp: not connected")
	ErrStatus          = errors.New("ezsp: NCP returned an error status")
	ErrNoNetwork       = errors.New("ezsp: NCP has no formed network")
	ErrBadChannel      = errors.New("ezsp: channel must be 11–26")
	ErrNotFound        = errors.New("ezsp: not found")
)

// StatusError is an NCP error status returned for a command. It matches
// ErrStatus via errors.Is; use StatusCode to inspect the numeric status
// (EmberStatus or EzspStatus, depending on the command) without parsing
// the message.
type StatusError struct {
	Op     string
	Kind   string // "ember" or "ezsp"
	Status byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: %s %s status 0x%02x", ErrStatus, e.Op, e.Kind, e.Status)
}

func (e *StatusError) Is(target error) bool { return target == ErrStatus }

// StatusCode returns the numeric NCP status carried by err, if any.
func StatusCode(err error) (byte, bool) {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status, true
	}
	return 0, false
}
