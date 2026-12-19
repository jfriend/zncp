package ezsp

import "errors"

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
