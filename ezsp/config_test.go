package ezsp_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
)

func TestConfigIDConstants(t *testing.T) {
	cases := map[byte]byte{
		ezsp.ConfigPacketBufferCount:                  0x01,
		ezsp.ConfigAPSUnicastMessageCount:             0x03,
		ezsp.ConfigBindingTableSize:                   0x04,
		ezsp.ConfigAddressTableSize:                   0x05,
		ezsp.ConfigMulticastTableSize:                 0x06,
		ezsp.ConfigStackProfile:                       0x0C,
		ezsp.ConfigSecurityLevel:                      0x0D,
		ezsp.ConfigMaxHops:                            0x10,
		ezsp.ConfigMaxEndDeviceChildren:               0x11,
		ezsp.ConfigIndirectTransmissionTimeout:        0x12,
		ezsp.ConfigEndDevicePollTimeout:               0x13,
		ezsp.ConfigTrustCenterAddressCacheSize:        0x19,
		ezsp.ConfigSourceRouteTableSize:               0x1A,
		ezsp.ConfigFragmentWindowSize:                 0x1C,
		ezsp.ConfigKeyTableSize:                       0x1E,
		ezsp.ConfigEndDeviceBindTimeout:               0x21,
		ezsp.ConfigPANIDConflictReportThreshold:       0x22,
		ezsp.ConfigApplicationZDOFlags:                0x2A,
		ezsp.ConfigSupportedNetworks:                  0x2D,
		ezsp.ConfigTransientKeyTimeoutS:               0x36,
		ezsp.ConfigTCRejoinsUsingWellKnownKeyTimeoutS: 0x38,
		ezsp.ValueForceTxAfterFailedCcaAttempts:       0x3A,
	}
	for got, want := range cases {
		if got != want {
			t.Fatalf("config/value id 0x%02x, want 0x%02x", got, want)
		}
	}
	if ezsp.ConfigTCAddressCacheSize != ezsp.ConfigTrustCenterAddressCacheSize {
		t.Fatal("TC address cache alias mismatch")
	}
	if ezsp.StackProfileZigbeePro != 2 || ezsp.SecurityLevelZ3 != 5 {
		t.Fatal("Zigbee Pro / Z3 constants mismatch")
	}
}

func TestEncodeSetValueParamsForceTx(t *testing.T) {
	// Bellows writes VALUE_FORCE_TX_AFTER_FAILED_CCA_ATTEMPTS as
	// uint8_t(1) via setValue: valueId + LVBytes [len=1, 0x01] (#12).
	got := ezsp.EncodeSetValueParams(ezsp.ValueForceTxAfterFailedCcaAttempts, []byte{1})
	want := []byte{0x3A, 0x01, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeSetValueParams = %x, want %x", got, want)
	}
}

func TestSetValueWireForceTxAfterFailedCca(t *testing.T) {
	c, fake := openFakeConn(t, 13)
	ctx := context.Background()
	if err := c.SetValue(ctx, ezsp.ValueForceTxAfterFailedCcaAttempts, []byte{1}); err != nil {
		t.Fatal(err)
	}
	writes := fake.ValueWrites()
	if len(writes) != 1 {
		t.Fatalf("value writes %+v, want 1", writes)
	}
	if writes[0].ID != 0x3A || !bytes.Equal(writes[0].Value, []byte{1}) ||
		!bytes.Equal(writes[0].Raw, []byte{0x3A, 0x01, 0x01}) {
		t.Fatalf("force-tx write %+v raw %x, want id 0x3a value [01] raw [3a 01 01]", writes[0], writes[0].Raw)
	}
	v, err := c.GetValue(ctx, ezsp.ValueForceTxAfterFailedCcaAttempts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v, []byte{1}) {
		t.Fatalf("GetValue = %x, want [01]", v)
	}
}

func TestSetConfigurationValueAfterNetworkInitRejected(t *testing.T) {
	c, fake := openFakeConn(t, 13)
	ctx := context.Background()

	if err := c.SetConfigurationValue(ctx, ezsp.ConfigStackProfile, 2); err != nil {
		t.Fatalf("setConfigurationValue before networkInit: %v", err)
	}
	if v, err := c.GetConfigurationValue(ctx, ezsp.ConfigStackProfile); err != nil || v != 2 {
		t.Fatalf("stored stack profile = %d, %v; want 2", v, err)
	}
	// networkInit on a blank fake returns NOT_JOINED, but it has run:
	// real firmware rejects further config writes from here on.
	st, err := c.NetworkInit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st != ezsp.EmberNotJoined {
		t.Fatalf("networkInit status 0x%02x, want NOT_JOINED on blank fake", st)
	}
	err = c.SetConfigurationValue(ctx, ezsp.ConfigStackProfile, 2)
	if err == nil {
		t.Fatal("setConfigurationValue after networkInit must fail")
	}
	if !errors.Is(err, ezsp.ErrStatus) {
		t.Fatalf("err %v does not wrap ErrStatus", err)
	}
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidCall {
		t.Fatalf("status = 0x%02x ok=%v, want INVALID_CALL 0x38", code, ok)
	}
	writes := fake.ConfigWrites()
	last := writes[len(writes)-1]
	if !last.Rejected || last.Status != ezsp.EzspErrorInvalidCall {
		t.Fatalf("last config write %+v, want rejected 0x38", last)
	}
	// Stored value was not overwritten by the rejected write.
	if v := fake.ConfigValue(ezsp.ConfigStackProfile); v != 2 {
		t.Fatalf("config value after rejected write = %d, want 2", v)
	}
}

func TestSetConfigurationValueAfterFormNetworkRejected(t *testing.T) {
	c, _ := openFakeConn(t, 13)
	ctx := context.Background()
	epid := fakencp.DefaultEUI64
	if err := c.FormNetwork(ctx, ezsp.NetworkParameters{
		ExtendedPANID: epid,
		PANID:         0x1234,
		RadioTxPower:  ezsp.DefaultRadioTxPower,
		RadioChannel:  15,
		JoinMethod:    ezsp.JoinMACAssociation,
		Channels:      ezsp.ChannelMaskAll,
	}); err != nil {
		t.Fatal(err)
	}
	err := c.SetConfigurationValue(ctx, ezsp.ConfigSecurityLevel, 5)
	if err == nil {
		t.Fatal("setConfigurationValue after formNetwork must fail")
	}
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidCall {
		t.Fatalf("status = 0x%02x ok=%v, want INVALID_CALL 0x38 (err %v)", code, ok, err)
	}
}
