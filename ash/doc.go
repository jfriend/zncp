// Package ash implements the ASH (Asynchronous Serial Host) framing layer
// for Silicon Labs EZSP coordinators, as specified in UG101.
//
// ASH sits below EZSP and above an io.ReadWriteCloser (TCP, UART, or a test
// double). This package has no EZSP semantics: it encodes and decodes frames,
// randomizes DATA payloads, byte-stuffs reserved values, and runs the link
// protocol (RST/RSTACK, sliding ACK window, NAK/retransmit).
package ash
