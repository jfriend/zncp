package ncp

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jfriend/zncp/ezsp"
)

// stackConfigEntry is one row of the pre-network stack configuration
// table. minimum entries are only written when the NCP's current value
// (read via getConfigurationValue) is below value; skipIfEqual entries
// are only written when the current value differs from value; all
// other entries are set unconditionally.
type stackConfigEntry struct {
	id          byte
	name        string
	value       uint16
	minimum     bool
	skipIfEqual bool
}

// preNetworkStackConfig is the bellows EZSP v13 DEFAULT_CONFIG_NEW table
// plus herdsman's CONFIG_MAX_HOPS (0x10) and CONFIG_TRANSIENT_KEY_TIMEOUT_S
// (0x36), in the order given in #12. CONFIG_PACKET_BUFFER_COUNT (0x01)
// must remain last: setting it to 0xFF allocates all remaining RAM to
// packet buffers, so every table-size entry above it must be written
// first. The setValue entry for VALUE_FORCE_TX_AFTER_FAILED_CCA_ATTEMPTS
// (0x3A) is interleaved at its documented position; it goes through
// ezsp.SetValue (frame 0x00AB, LVBytes uint8 payload), not
// setConfigurationValue.
var preNetworkStackConfig = []stackConfigEntry{
	{id: ezsp.ConfigSourceRouteTableSize, name: "config_source_route_table_size", value: 200, minimum: true},
	{id: ezsp.ConfigEndDevicePollTimeout, name: "config_end_device_poll_timeout", value: 8},
	{id: ezsp.ConfigTCRejoinsUsingWellKnownKeyTimeoutS, name: "config_tc_rejoins_using_well_known_key_timeout_s", value: 90},
	// setValue 0x3A (uint8 1) is written here by configureStackLocked.
	{id: ezsp.ConfigIndirectTransmissionTimeout, name: "config_indirect_transmission_timeout_ms", value: 7680},
	{id: ezsp.ConfigStackProfile, name: "config_stack_profile", value: uint16(ezsp.StackProfileZigbeePro)},
	{id: ezsp.ConfigSupportedNetworks, name: "config_supported_networks", value: 1, minimum: true},
	{id: ezsp.ConfigMulticastTableSize, name: "config_multicast_table_size", value: 16, minimum: true},
	{id: ezsp.ConfigTrustCenterAddressCacheSize, name: "config_tc_address_cache_size", value: 2, minimum: true},
	{id: ezsp.ConfigSecurityLevel, name: "config_security_level", value: uint16(ezsp.SecurityLevelZ3)},
	{id: ezsp.ConfigAddressTableSize, name: "config_address_table_size", value: 16, minimum: true},
	{id: ezsp.ConfigPANIDConflictReportThreshold, name: "config_pan_id_conflict_report_threshold", value: 2},
	{id: ezsp.ConfigKeyTableSize, name: "config_key_table_size", value: 4, minimum: true},
	{id: ezsp.ConfigMaxEndDeviceChildren, name: "config_max_end_device_children", value: 32, minimum: true},
	{id: ezsp.ConfigApplicationZDOFlags, name: "config_application_zdo_flags", value: 0x03},
	{id: ezsp.ConfigMaxHops, name: "config_max_hops", value: 30},
	{id: ezsp.ConfigTransientKeyTimeoutS, name: "config_transient_key_timeout_s", value: 300},
	// skipIfEqual (#14): on real EZSP v13 firmware the boot readback
	// already reports 0xFF, and an unconditional setConfigurationValue
	// then logs a spurious WARN (status 0x37). Skip the write only
	// when current == target; it stays last when a write is needed.
	{id: ezsp.ConfigPacketBufferCount, name: "config_packet_buffer_count", value: 0xFF, skipIfEqual: true},
}

// forceTxAfterFailedCcaAttempts is the setValue payload written after
// the third config entry above (see preNetworkStackConfig).
const forceTxAfterFailedCcaAttemptsIndex = 3 // insert before this index

func (s *Session) logger() *slog.Logger {
	if s.opt.Logger != nil {
		return s.opt.Logger
	}
	return slog.Default()
}

// ConfigureStack writes the pre-network EZSP stack configuration:
// immediately after version negotiation (Open/Dial do this), and
// strictly before addEndpoint, networkInit, formNetwork, or restore
// brings the stack to NETWORK_UP. Once NETWORK_UP the NCP rejects
// setConfigurationValue with INVALID_CALL (0x38), which ConfigureStack
// surfaces as a hard error instead of silently joining with the SDK
// defaults (stack profile 0, no Zigbee 3.0 security), which Zigbee 3.0
// devices ignore (#12).
//
// Every call re-applies the table (minimum entries whose current value
// already meets the target, and skipIfEqual entries whose current
// value already equals the target, are logged and skipped), so calling
// it explicitly after the stack is up fails loudly. Internal callers
// use ensureStackConfigured, which applies it once per ASH session.
func (s *Session) ConfigureStack(ctx context.Context) error {
	s.stackCfgMu.Lock()
	defer s.stackCfgMu.Unlock()
	return s.configureStackLocked(ctx)
}

// ensureStackConfigured applies ConfigureStack once per ASH session.
// A factory reset clears the flag (see FactoryReset), so FormNetwork
// and Restore re-apply the table after a reset, still before forming.
func (s *Session) ensureStackConfigured(ctx context.Context) error {
	s.stackCfgMu.Lock()
	defer s.stackCfgMu.Unlock()
	if s.stackConfigured {
		return nil
	}
	return s.configureStackLocked(ctx)
}

func (s *Session) configureStackLocked(ctx context.Context) error {
	ez := s.ez
	log := s.logger()
	setValueDone := false
	writeForceTxValue := func() error {
		err := ez.SetValue(ctx, ezsp.ValueForceTxAfterFailedCcaAttempts, []byte{1})
		attrs := []slog.Attr{
			slog.String("value_id", fmt.Sprintf("0x%02x", ezsp.ValueForceTxAfterFailedCcaAttempts)),
			slog.String("value_name", "VALUE_FORCE_TX_AFTER_FAILED_CCA_ATTEMPTS"),
			slog.Uint64("config_value", 1),
		}
		if err != nil {
			if code, ok := ezsp.StatusCode(err); ok && code == ezsp.EzspErrorInvalidCall {
				attrs = append(attrs,
					slog.String("outcome", "invalid_call"),
					slog.String("status_code", fmt.Sprintf("0x%02x", code)),
					slog.String("error", err.Error()),
				)
				log.LogAttrs(ctx, slog.LevelError, "ezsp stack value failed", attrs...)
				return fmt.Errorf("ncp: setValue VALUE_FORCE_TX_AFTER_FAILED_CCA_ATTEMPTS (0x%02x) = 1 rejected with INVALID_CALL (0x38): stack config must be written before NETWORK_UP (before addEndpoint, networkInit, formNetwork, or restore): %w", ezsp.ValueForceTxAfterFailedCcaAttempts, err)
			}
			attrs = append(attrs, slog.String("outcome", "failed"), slog.String("error", err.Error()))
			log.LogAttrs(ctx, slog.LevelWarn, "ezsp stack value failed", attrs...)
			return nil
		}
		attrs = append(attrs, slog.String("outcome", "set"))
		log.LogAttrs(ctx, slog.LevelInfo, "ezsp stack value set", attrs...)
		return nil
	}
	for i, e := range preNetworkStackConfig {
		if i == forceTxAfterFailedCcaAttemptsIndex && !setValueDone {
			setValueDone = true
			if err := writeForceTxValue(); err != nil {
				s.stackConfigured = false
				return err
			}
		}
		if e.minimum || e.skipIfEqual {
			cur, err := ez.GetConfigurationValue(ctx, e.id)
			if err == nil && ((e.minimum && cur >= e.value) || (e.skipIfEqual && cur == e.value)) {
				log.LogAttrs(ctx, slog.LevelInfo, "ezsp stack config skipped",
					slog.String("config_id", fmt.Sprintf("0x%02x", e.id)),
					slog.String("config_name", e.name),
					slog.Uint64("config_value", uint64(e.value)),
					slog.Uint64("config_current", uint64(cur)),
					slog.String("outcome", "skipped"),
				)
				continue
			}
			if err != nil {
				log.LogAttrs(ctx, slog.LevelWarn, "ezsp stack config read failed, will set",
					slog.String("config_id", fmt.Sprintf("0x%02x", e.id)),
					slog.String("config_name", e.name),
					slog.Uint64("config_value", uint64(e.value)),
					slog.String("outcome", "read_failed"),
					slog.String("error", err.Error()),
				)
			}
		}
		if err := ez.SetConfigurationValue(ctx, e.id, e.value); err != nil {
			attrs := []slog.Attr{
				slog.String("config_id", fmt.Sprintf("0x%02x", e.id)),
				slog.String("config_name", e.name),
				slog.Uint64("config_value", uint64(e.value)),
				slog.String("error", err.Error()),
			}
			if code, ok := ezsp.StatusCode(err); ok && code == ezsp.EzspErrorInvalidCall {
				attrs = append(attrs,
					slog.String("outcome", "invalid_call"),
					slog.String("status_code", fmt.Sprintf("0x%02x", code)),
				)
				log.LogAttrs(ctx, slog.LevelError, "ezsp stack config failed", attrs...)
				s.stackConfigured = false
				return fmt.Errorf("ncp: setConfigurationValue %s (0x%02x) = %d rejected with INVALID_CALL (0x38): stack config must be written before NETWORK_UP (before addEndpoint, networkInit, formNetwork, or restore): %w", e.name, e.id, e.value, err)
			}
			attrs = append(attrs, slog.String("outcome", "failed"))
			log.LogAttrs(ctx, slog.LevelWarn, "ezsp stack config failed", attrs...)
			continue
		}
		log.LogAttrs(ctx, slog.LevelInfo, "ezsp stack config set",
			slog.String("config_id", fmt.Sprintf("0x%02x", e.id)),
			slog.String("config_name", e.name),
			slog.Uint64("config_value", uint64(e.value)),
			slog.String("outcome", "set"),
		)
	}
	if !setValueDone {
		if err := writeForceTxValue(); err != nil {
			s.stackConfigured = false
			return err
		}
	}
	s.stackConfigured = true
	return nil
}
