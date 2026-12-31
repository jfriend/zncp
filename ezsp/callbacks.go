package ezsp

// FrameName returns the EZSP name (UG100/UG600) for a frame ID — a command
// or an async callback handler — or "unknown" for an ID zncp does not
// otherwise use. Diagnostic logging pairs this name with the numeric ID
// (formatted 0x%04x) so callbacks zncp does not decode (for example
// incomingRouteRecordHandler or zigbeeKeyEstablishmentHandler on newer
// firmware) are still identifiable by ID during a permit-join window.
func FrameName(id uint16) string {
	switch id {
	case IDVersion:
		return "version"
	case IDAddEndpoint:
		return "addEndpoint"
	case IDNop:
		return "nop"
	case IDSetManufacturerCode:
		return "setManufacturerCode"
	case IDNetworkInit:
		return "networkInit"
	case IDNetworkState:
		return "networkState"
	case IDStackStatusHandler:
		return "stackStatusHandler"
	case IDFormNetwork:
		return "formNetwork"
	case IDLeaveNetwork:
		return "leaveNetwork"
	case IDPermitJoining:
		return "permitJoining"
	case IDChildJoinHandler:
		return "childJoinHandler"
	case IDTrustCenterJoinHandler:
		return "trustCenterJoinHandler"
	case IDGetEui64:
		return "getEui64"
	case IDGetNodeId:
		return "getNodeId"
	case IDGetNetworkParameters:
		return "getNetworkParameters"
	case IDSendUnicast:
		return "sendUnicast"
	case IDSendBroadcast:
		return "sendBroadcast"
	case IDSendMulticast:
		return "sendMulticast"
	case IDMessageSentHandler:
		return "messageSentHandler"
	case IDIncomingMessageHandler:
		return "incomingMessageHandler"
	case IDGetNeighbor:
		return "getNeighbor"
	case IDNeighborCount:
		return "neighborCount"
	case IDGetRouteTableEntry:
		return "getRouteTableEntry"
	case IDGetChildData:
		return "getChildData"
	case IDGetConfigurationValue:
		return "getConfigurationValue"
	case IDSetConfigurationValue:
		return "setConfigurationValue"
	case IDSetPolicy:
		return "setPolicy"
	case IDGetPolicy:
		return "getPolicy"
	case IDLookupNodeIdByEUI64:
		return "lookupNodeIdByEUI64"
	case IDLookupEUI64ByNodeId:
		return "lookupEui64ByNodeId"
	case IDSetInitialSecurity:
		return "setInitialSecurityState"
	case IDGetCurrentSecurity:
		return "getCurrentSecurityState"
	case IDClearTransientLinkKeys:
		return "clearTransientLinkKeys"
	case IDTokenFactoryReset:
		return "tokenFactoryReset"
	case IDGetValue:
		return "getValue"
	case IDSetValue:
		return "setValue"
	case IDAddTransientLinkKey:
		return "addTransientLinkKey"
	case IDClearKeyTable:
		return "clearKeyTable"
	case IDImportTransientKey:
		return "secManImportTransientKey"
	case IDSecManExportKey:
		return "secManExportKey"
	case IDSecManImportKey:
		return "secManImportKey"
	case IDSecManGetNetworkKeyInfo:
		return "secManGetNetworkKeyInfo"
	default:
		return "unknown"
	}
}
