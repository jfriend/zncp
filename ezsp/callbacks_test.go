package ezsp

import "testing"

func TestFrameNameKnownAndUnknown(t *testing.T) {
	cases := map[uint16]string{
		IDVersion:                "version",
		IDStackStatusHandler:     "stackStatusHandler",
		IDPermitJoining:          "permitJoining",
		IDChildJoinHandler:       "childJoinHandler",
		IDTrustCenterJoinHandler: "trustCenterJoinHandler",
		IDMessageSentHandler:     "messageSentHandler",
		IDIncomingMessageHandler: "incomingMessageHandler",
		IDImportTransientKey:     "secManImportTransientKey",
		IDClearTransientLinkKeys: "clearTransientLinkKeys",
		IDGetConfigurationValue:  "getConfigurationValue",
	}
	for id, want := range cases {
		if got := FrameName(id); got != want {
			t.Errorf("FrameName(0x%04x) = %q, want %q", id, got, want)
		}
	}
	// Callback IDs zncp does not decode still report as unknown; hosts
	// log them by hex ID during a permit-join window (#10).
	for _, id := range []uint16{0x00c8, 0x0fff} {
		if got := FrameName(id); got != "unknown" {
			t.Errorf("FrameName(0x%04x) = %q, want unknown", id, got)
		}
	}
}
