// Package ezsp implements the EmberZNet Serial Protocol host side (UG100).
//
// Version negotiation uses the legacy 3-byte header so a v13+ NCP can still
// be discovered. After a successful version exchange, frames use the EZSP v8+
// extended header (2-byte frame control and frame ID). Networking commands
// (form, networkInit, exportKey) live here; file I/O lives in package backup.
package ezsp
