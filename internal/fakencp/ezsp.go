package fakencp

import (
	"encoding/binary"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
	"github.com/jfriend/zncp/zdo"
)

func (n *NCP) ezspReply(payload []byte) (reply []byte, callbacks [][]byte) {
	n.mu.Lock()
	extended := n.negot
	n.mu.Unlock()

	f, err := ezsp.Parse(payload, extended)
	if err != nil {
		f, err = ezsp.Parse(payload, false)
		if err != nil {
			return nil, nil
		}
	}
	n.mu.Lock()
	n.calls = append(n.calls, f.ID)
	n.mu.Unlock()

	switch f.ID {
	case ezsp.IDVersion:
		if len(f.Params) < 1 {
			return nil, nil
		}
		info := ezsp.VersionInfo{Protocol: n.ProtocolVersion, StackType: n.StackType, StackVersion: n.StackVersion}
		n.mu.Lock()
		n.negot = true
		n.mu.Unlock()
		out, _ := ezsp.Encode(ezsp.Frame{
			Seq:      f.Seq,
			ID:       ezsp.IDVersion,
			Response: true,
			Params:   []byte{info.Protocol, info.StackType, byte(info.StackVersion), byte(info.StackVersion >> 8)},
		}, false)
		return out, nil

	case ezsp.IDNop:
		return n.rsp(f, ezsp.IDNop, nil), nil

	case ezsp.IDGetEui64:
		n.mu.Lock()
		e := n.EUI64
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDGetEui64, ezsp.EncodeEUI64LE(e)), nil

	case ezsp.IDGetNodeId:
		n.mu.Lock()
		id := uint16(0xffff)
		if n.netStatus == ezsp.NetworkStatusJoined {
			id = 0
		}
		n.mu.Unlock()
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], id)
		return n.rsp(f, ezsp.IDGetNodeId, p[:]), nil

	case ezsp.IDNetworkState:
		n.mu.Lock()
		st := n.netStatus
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDNetworkState, []byte{st}), nil

	case ezsp.IDNetworkInit:
		n.mu.Lock()
		n.stackStarted = true
		st := ezsp.EmberNotJoined
		up := false
		if n.netStatus == ezsp.NetworkStatusJoined || n.hasStoredNetwork() {
			n.netStatus = ezsp.NetworkStatusJoined
			n.nodeType = ezsp.NodeTypeCoordinator
			st = ezsp.EmberSuccess
			up = true
		}
		n.mu.Unlock()
		var cbs [][]byte
		if up {
			cbs = [][]byte{n.callback(ezsp.IDStackStatusHandler, []byte{ezsp.EmberNetworkUp})}
		}
		return n.rsp(f, ezsp.IDNetworkInit, []byte{st}), cbs

	case ezsp.IDGetNetworkParameters:
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.netStatus != ezsp.NetworkStatusJoined {
			p := []byte{ezsp.EmberNotJoined, ezsp.NodeTypeUnknown}
			p = append(p, ezsp.EncodeNetworkParameters(ezsp.NetworkParameters{})...)
			return n.rsp(f, ezsp.IDGetNetworkParameters, p), nil
		}
		p := []byte{ezsp.EmberSuccess, n.nodeType}
		p = append(p, ezsp.EncodeNetworkParameters(n.params)...)
		return n.rsp(f, ezsp.IDGetNetworkParameters, p), nil

	case ezsp.IDSetInitialSecurity:
		sec, err := ezsp.DecodeInitialSecurity(f.Params)
		if err != nil {
			return n.rsp(f, ezsp.IDSetInitialSecurity, []byte{ezsp.EmberInvalidCall}), nil
		}
		n.mu.Lock()
		n.sec = sec
		n.hasSec = true
		n.nwkKey = sec.NetworkKey
		n.tclk = sec.PreconfiguredKey
		n.keySeq = sec.NetworkKeySequence
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDSetInitialSecurity, []byte{ezsp.EmberSuccess}), nil

	case ezsp.IDFormNetwork:
		p, err := ezsp.DecodeNetworkParameters(f.Params)
		if err != nil {
			return n.rsp(f, ezsp.IDFormNetwork, []byte{ezsp.EmberInvalidCall}), nil
		}
		n.mu.Lock()
		n.stackStarted = true
		if n.netStatus == ezsp.NetworkStatusJoined {
			n.mu.Unlock()
			return n.rsp(f, ezsp.IDFormNetwork, []byte{ezsp.EmberInvalidCall}), nil
		}
		if !n.hasSec {
			// Form with synthetic keys if the host skipped setInitialSecurityState.
			n.nwkKey = SyntheticTestKey
			n.tclk = SyntheticTCLK
		}
		n.params = p
		n.netStatus = ezsp.NetworkStatusJoined
		n.nodeType = ezsp.NodeTypeCoordinator
		if n.frameCtr == 0 {
			n.frameCtr = 1
		}
		n.mu.Unlock()
		cb := n.callback(ezsp.IDStackStatusHandler, []byte{ezsp.EmberNetworkUp})
		return n.rsp(f, ezsp.IDFormNetwork, []byte{ezsp.EmberSuccess}), [][]byte{cb}

	case ezsp.IDLeaveNetwork:
		n.mu.Lock()
		n.stackStarted = false
		joined := n.netStatus == ezsp.NetworkStatusJoined
		n.netStatus = ezsp.NetworkStatusNoNetwork
		n.nodeType = ezsp.NodeTypeUnknown
		n.mu.Unlock()
		if !joined {
			return n.rsp(f, ezsp.IDLeaveNetwork, []byte{ezsp.EmberNotJoined}), nil
		}
		cb := n.callback(ezsp.IDStackStatusHandler, []byte{ezsp.EmberNetworkDown})
		return n.rsp(f, ezsp.IDLeaveNetwork, []byte{ezsp.EmberSuccess}), [][]byte{cb}

	case ezsp.IDTokenFactoryReset:
		n.mu.Lock()
		n.netStatus = ezsp.NetworkStatusNoNetwork
		n.nodeType = ezsp.NodeTypeUnknown
		n.params = ezsp.NetworkParameters{}
		n.nwkKey = [16]byte{}
		n.tclk = [16]byte{}
		n.hasSec = false
		n.frameCtr = 0
		n.keySeq = 0
		n.stackStarted = false
		n.config = make(map[byte]uint16)
		n.values = make(map[byte][]byte)
		// The RAM endpoint table intentionally survives a token wipe in this
		// model (it is cleared by ASH RST in resetLink). Firmware varies
		// here; ncp.Session tolerates either outcome after a reset (#6).
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDTokenFactoryReset, nil), nil

	case ezsp.IDSecManExportKey:
		ctxn, err := ezsp.DecodeSecManContext(f.Params)
		if err != nil {
			return n.rsp(f, ezsp.IDSecManExportKey, exportKeyParams([16]byte{}, ezsp.SLStatusFail)), nil
		}
		n.mu.Lock()
		var key [16]byte
		st := ezsp.SLStatusOK
		switch ctxn.CoreKeyType {
		case ezsp.SecManKeyNetwork:
			if n.netStatus != ezsp.NetworkStatusJoined && !n.hasSec {
				st = ezsp.SLStatusFail
			} else {
				key = n.nwkKey
			}
		case ezsp.SecManKeyTCLink:
			key = n.tclk
			if keyZero16(key) {
				key = SyntheticTCLK
			}
		default:
			st = ezsp.SLStatusFail
		}
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDSecManExportKey, exportKeyParams(key, st)), nil

	case ezsp.IDSecManImportKey:
		if len(f.Params) < 18+16 {
			return n.rsp(f, ezsp.IDSecManImportKey, slStatus(ezsp.SLStatusFail)), nil
		}
		ctxn, err := ezsp.DecodeSecManContext(f.Params[:18])
		if err != nil {
			return n.rsp(f, ezsp.IDSecManImportKey, slStatus(ezsp.SLStatusFail)), nil
		}
		var key [16]byte
		copy(key[:], f.Params[18:34])
		n.mu.Lock()
		switch ctxn.CoreKeyType {
		case ezsp.SecManKeyNetwork:
			n.nwkKey = key
		case ezsp.SecManKeyTCLink:
			n.tclk = key
		}
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDSecManImportKey, slStatus(ezsp.SLStatusOK)), nil

	case ezsp.IDSecManGetNetworkKeyInfo:
		n.mu.Lock()
		info := ezsp.NetworkKeyInfo{
			NetworkKeySet:          n.netStatus == ezsp.NetworkStatusJoined || n.hasSec,
			NetworkKeySequence:     n.keySeq,
			NetworkKeyFrameCounter: n.frameCtr,
		}
		n.mu.Unlock()
		p := slStatus(ezsp.SLStatusOK)
		p = append(p, ezsp.EncodeNetworkKeyInfo(info)...)
		return n.rsp(f, ezsp.IDSecManGetNetworkKeyInfo, p), nil

	case ezsp.IDSetValue:
		if len(f.Params) < 2 {
			return n.rsp(f, ezsp.IDSetValue, []byte{0x01}), nil
		}
		id, nlen := f.Params[0], int(f.Params[1])
		if len(f.Params) < 2+nlen {
			return n.rsp(f, ezsp.IDSetValue, []byte{0x01}), nil
		}
		val := append([]byte(nil), f.Params[2:2+nlen]...)
		n.mu.Lock()
		n.ensureConfigLocked()
		n.values[id] = val
		n.valueWrites = append(n.valueWrites, ValueWriteRecord{
			ID: id, Value: val, Raw: append([]byte(nil), f.Params...),
		})
		if id == ezsp.ValueNWKFrameCounter && nlen >= 4 {
			n.frameCtr = binary.LittleEndian.Uint32(f.Params[2:6])
		}
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDSetValue, []byte{ezsp.EzspSuccess}), nil

	case ezsp.IDGetValue:
		if len(f.Params) < 1 {
			return n.rsp(f, ezsp.IDGetValue, []byte{0x01, 0}), nil
		}
		if f.Params[0] == ezsp.ValueNWKFrameCounter {
			n.mu.Lock()
			fc := n.frameCtr
			n.mu.Unlock()
			var val [4]byte
			binary.LittleEndian.PutUint32(val[:], fc)
			p := []byte{ezsp.EzspSuccess, 4}
			p = append(p, val[:]...)
			return n.rsp(f, ezsp.IDGetValue, p), nil
		}
		n.mu.Lock()
		n.ensureConfigLocked()
		stored, ok := n.values[f.Params[0]]
		n.mu.Unlock()
		if ok {
			p := []byte{ezsp.EzspSuccess, byte(len(stored))}
			p = append(p, stored...)
			return n.rsp(f, ezsp.IDGetValue, p), nil
		}
		return n.rsp(f, ezsp.IDGetValue, []byte{0x01, 0}), nil

	case ezsp.IDPermitJoining:
		if len(f.Params) < 1 {
			return n.rsp(f, ezsp.IDPermitJoining, []byte{ezsp.EmberInvalidCall}), nil
		}
		n.mu.Lock()
		n.permit = f.Params[0]
		n.permitHistory = append(n.permitHistory, f.Params[0])
		st := n.permitStatus
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDPermitJoining, []byte{st}), nil

	case ezsp.IDAddEndpoint:
		// UG100: endpoints can be added after reset but not once the stack
		// is NETWORK_UP (EzspStatus 0x38); a duplicate add while down is
		// EzspStatus 0x36. See #6.
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.netStatus == ezsp.NetworkStatusJoined || n.netStatus == ezsp.NetworkStatusJoinedNoParent {
			return n.rsp(f, ezsp.IDAddEndpoint, []byte{ezsp.EzspErrorInvalidCall}), nil
		}
		if n.endpoint {
			return n.rsp(f, ezsp.IDAddEndpoint, []byte{ezsp.EzspErrorInvalidValue}), nil
		}
		n.endpoint = true
		return n.rsp(f, ezsp.IDAddEndpoint, []byte{ezsp.EzspSuccess}), nil

	case ezsp.IDSetPolicy:
		// Wire: policyId (uint8) + EzspDecisionId (uint8) at every
		// supported version. Reject anything else so host encoding
		// regressions surface as errors instead of passing silently.
		if len(f.Params) == 2 {
			n.mu.Lock()
			n.policies = append(n.policies, PolicyRecord{
				ID: f.Params[0], Decision: f.Params[1], Raw: append([]byte(nil), f.Params...),
			})
			st := n.setPolicyStatus
			proto := n.ProtocolVersion
			n.mu.Unlock()
			if proto >= 14 {
				return n.rsp(f, ezsp.IDSetPolicy, slStatus(uint32(st))), nil
			}
			return n.rsp(f, ezsp.IDSetPolicy, []byte{st}), nil
		}
		n.mu.Lock()
		proto := n.ProtocolVersion
		n.mu.Unlock()
		if proto >= 14 {
			return n.rsp(f, ezsp.IDSetPolicy, slStatus(uint32(ezsp.EzspErrorInvalidValue))), nil
		}
		return n.rsp(f, ezsp.IDSetPolicy, []byte{ezsp.EzspErrorInvalidValue}), nil

	case ezsp.IDAddTransientLinkKey:
		if len(f.Params) != 24 {
			return n.rsp(f, ezsp.IDAddTransientLinkKey, []byte{ezsp.EmberInvalidCall}), nil
		}
		eui, err := ezsp.DecodeEUI64LE(f.Params[:8])
		if err != nil {
			return n.rsp(f, ezsp.IDAddTransientLinkKey, []byte{ezsp.EmberInvalidCall}), nil
		}
		var key [16]byte
		copy(key[:], f.Params[8:24])
		n.mu.Lock()
		n.transientKeys = append(n.transientKeys, TransientKeyRecord{
			FrameID: ezsp.IDAddTransientLinkKey, EUI64: eui, Key: key, Raw: append([]byte(nil), f.Params...),
		})
		st := n.transientStatus
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDAddTransientLinkKey, []byte{byte(st)}), nil

	case ezsp.IDImportTransientKey:
		// v13 and below carry a trailing flags byte; v14+ dropped it.
		want := 25
		n.mu.Lock()
		if n.ProtocolVersion >= 14 {
			want = 24
		}
		n.mu.Unlock()
		if len(f.Params) != want {
			return n.rsp(f, ezsp.IDImportTransientKey, slStatus(ezsp.SLStatusFail)), nil
		}
		eui, err := ezsp.DecodeEUI64LE(f.Params[:8])
		if err != nil {
			return n.rsp(f, ezsp.IDImportTransientKey, slStatus(ezsp.SLStatusFail)), nil
		}
		var key [16]byte
		copy(key[:], f.Params[8:24])
		rec := TransientKeyRecord{
			FrameID: ezsp.IDImportTransientKey, EUI64: eui, Key: key, Raw: append([]byte(nil), f.Params...),
		}
		if want == 25 {
			rec.HasFlags = true
			rec.Flags = f.Params[24]
		}
		n.mu.Lock()
		n.transientKeys = append(n.transientKeys, rec)
		st := n.transientStatus
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDImportTransientKey, slStatus(st)), nil

	case ezsp.IDClearTransientLinkKeys:
		n.mu.Lock()
		n.clearTransient++
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDClearTransientLinkKeys, nil), nil

	case ezsp.IDSetConfigurationValue:
		// Real NCPs reject stack config once NETWORK_UP (networkInit or
		// formNetwork has run in this ASH session) with INVALID_CALL
		// (0x38); accepted writes are stored for getConfigurationValue (#12).
		if len(f.Params) < 3 {
			return n.rsp(f, ezsp.IDSetConfigurationValue, []byte{ezsp.EzspErrorInvalidValue}), nil
		}
		id := f.Params[0]
		value := binary.LittleEndian.Uint16(f.Params[1:3])
		n.mu.Lock()
		n.ensureConfigLocked()
		status := ezsp.EzspSuccess
		rejected := n.stackStarted ||
			n.netStatus == ezsp.NetworkStatusJoined ||
			n.netStatus == ezsp.NetworkStatusJoinedNoParent
		if rejected {
			status = ezsp.EzspErrorInvalidCall
		} else {
			n.config[id] = value
		}
		n.configWrites = append(n.configWrites, ConfigWriteRecord{
			ID: id, Value: value, Status: status, Rejected: rejected,
		})
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDSetConfigurationValue, []byte{status}), nil

	case ezsp.IDSetManufacturerCode:
		return n.rsp(f, f.ID, []byte{ezsp.EzspSuccess}), nil

	case ezsp.IDGetConfigurationValue:
		if len(f.Params) < 1 {
			return n.rsp(f, ezsp.IDGetConfigurationValue, []byte{ezsp.EzspErrorInvalidValue, 0, 0}), nil
		}
		n.mu.Lock()
		v := n.effectiveConfigLocked(f.Params[0])
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDGetConfigurationValue, []byte{ezsp.EzspSuccess, byte(v), byte(v >> 8)}), nil

	case ezsp.IDClearKeyTable:
		return n.rsp(f, ezsp.IDClearKeyTable, []byte{ezsp.EmberSuccess}), nil

	case ezsp.IDLookupNodeIdByEUI64:
		e, err := ezsp.DecodeEUI64LE(f.Params)
		if err != nil {
			return n.rsp(f, ezsp.IDLookupNodeIdByEUI64, []byte{0xff, 0xff}), nil
		}
		n.mu.Lock()
		d := n.findByEUI(e)
		n.mu.Unlock()
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], 0xffff)
		if d != nil {
			binary.LittleEndian.PutUint16(p[:], d.NWK)
		}
		return n.rsp(f, ezsp.IDLookupNodeIdByEUI64, p[:]), nil

	case ezsp.IDLookupEUI64ByNodeId:
		if len(f.Params) < 2 {
			return n.rsp(f, ezsp.IDLookupEUI64ByNodeId, []byte{ezsp.EmberInvalidCall}), nil
		}
		nwk := binary.LittleEndian.Uint16(f.Params[:2])
		n.mu.Lock()
		d := n.findByNWK(nwk)
		n.mu.Unlock()
		if d == nil {
			return n.rsp(f, ezsp.IDLookupEUI64ByNodeId, []byte{ezsp.EmberNotJoined}), nil
		}
		p := append([]byte{ezsp.EmberSuccess}, ezsp.EncodeEUI64LE(d.EUI64)...)
		return n.rsp(f, ezsp.IDLookupEUI64ByNodeId, p), nil

	case ezsp.IDGetChildData:
		if len(f.Params) < 1 {
			return n.rsp(f, ezsp.IDGetChildData, []byte{ezsp.EmberInvalidCall}), nil
		}
		idx := int(f.Params[0])
		n.mu.Lock()
		n.ensureDevices()
		list := make([]*FakeDevice, 0, len(n.devices))
		for _, d := range n.devices {
			list = append(list, d)
		}
		n.mu.Unlock()
		// Stable-ish order by NWK for tests.
		for i := 0; i < len(list); i++ {
			for j := i + 1; j < len(list); j++ {
				if list[j].NWK < list[i].NWK {
					list[i], list[j] = list[j], list[i]
				}
			}
		}
		if idx < 0 || idx >= len(list) {
			return n.rsp(f, ezsp.IDGetChildData, []byte{ezsp.EmberNotJoined}), nil
		}
		d := list[idx]
		p := []byte{ezsp.EmberSuccess}
		p = binary.LittleEndian.AppendUint16(p, d.NWK)
		p = append(p, ezsp.EncodeEUI64LE(d.EUI64)...)
		p = append(p, d.NodeType)
		return n.rsp(f, ezsp.IDGetChildData, p), nil

	case ezsp.IDNeighborCount:
		n.mu.Lock()
		c := byte(len(n.NeighborTable))
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDNeighborCount, []byte{c}), nil

	case ezsp.IDGetNeighbor:
		if len(f.Params) < 1 {
			return n.rsp(f, ezsp.IDGetNeighbor, n.tableFailParams()), nil
		}
		idx := int(f.Params[0])
		n.mu.Lock()
		var p []byte
		if idx < len(n.NeighborTable) {
			p = n.tableOKParams(ezsp.EncodeNeighbor(n.NeighborTable[idx]))
		} else {
			p = n.tableFailParams()
		}
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDGetNeighbor, p), nil

	case ezsp.IDGetRouteTableEntry:
		if len(f.Params) < 1 {
			return n.rsp(f, ezsp.IDGetRouteTableEntry, n.tableFailParams()), nil
		}
		idx := int(f.Params[0])
		n.mu.Lock()
		var p []byte
		if idx < len(n.RouteTable) {
			p = n.tableOKParams(ezsp.EncodeRouteTableEntry(n.RouteTable[idx]))
		} else {
			// Unused entry, as on real firmware beyond the filled rows.
			p = n.tableOKParams(ezsp.EncodeRouteTableEntry(ezsp.RouteTableEntry{
				Destination: 0xFFFF, NextHop: 0xFFFF, Status: ezsp.RouteStatusUnused,
			}))
		}
		n.mu.Unlock()
		return n.rsp(f, ezsp.IDGetRouteTableEntry, p), nil

	case ezsp.IDSendUnicast:
		return n.handleSendUnicast(f)

	case ezsp.IDSendBroadcast:
		return n.rsp(f, ezsp.IDSendBroadcast, []byte{ezsp.EmberSuccess, f.Seq}), nil

	default:
		return nil, nil
	}
}

func (n *NCP) handleSendUnicast(f ezsp.Frame) ([]byte, [][]byte) {
	const hdr = 1 + 2 + 11 + 1 // type + nwk + APS + tag
	if len(f.Params) < hdr+1 {
		return n.rsp(f, ezsp.IDSendUnicast, []byte{ezsp.EmberInvalidCall, 0}), nil
	}
	nwk := binary.LittleEndian.Uint16(f.Params[1:3])
	aps, err := ezsp.DecodeAPSFrame(f.Params[3:14])
	if err != nil {
		return n.rsp(f, ezsp.IDSendUnicast, []byte{ezsp.EmberInvalidCall, 0}), nil
	}
	msg, _, err := ezsp.DecodeLVBytes(f.Params[15:])
	if err != nil {
		return n.rsp(f, ezsp.IDSendUnicast, []byte{ezsp.EmberInvalidCall, 0}), nil
	}
	reply := n.rsp(f, ezsp.IDSendUnicast, []byte{ezsp.EmberSuccess, f.Seq})
	var cbs [][]byte
	n.mu.Lock()
	d := n.findByNWK(nwk)
	n.sent = append(n.sent, SentZCL{NWK: nwk, APS: aps, Contents: append([]byte(nil), msg...)})
	n.mu.Unlock()
	if d != nil {
		if aps.ProfileID == ezsp.ProfileZDO {
			if cb := n.zdoReply(d, aps, msg); cb != nil {
				cbs = append(cbs, cb)
			}
		} else if aps.ProfileID == ezsp.ProfileHA {
			if cb := n.zclReply(d, aps, msg); cb != nil {
				cbs = append(cbs, cb)
			}
		}
	}
	return reply, cbs
}

func (n *NCP) zdoReply(d *FakeDevice, aps ezsp.APSFrame, msg []byte) []byte {
	if len(msg) < 1 {
		return nil
	}
	seq := msg[0]
	switch aps.ClusterID {
	case zdo.ClusterActiveEPReq:
		payload := []byte{seq, zdo.StatusSuccess}
		payload = binary.LittleEndian.AppendUint16(payload, d.NWK)
		payload = append(payload, byte(len(d.Endpoints)))
		for _, ep := range d.Endpoints {
			payload = append(payload, ep.ID)
		}
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterActiveEPRsp,
			SourceEndpoint: 0, DestinationEndpoint: 0, Sequence: seq,
		}, payload)
	case zdo.ClusterSimpleDescReq:
		if len(msg) < 4 {
			return nil
		}
		epID := msg[3]
		var ep *FakeEndpoint
		for i := range d.Endpoints {
			if d.Endpoints[i].ID == epID {
				ep = &d.Endpoints[i]
				break
			}
		}
		if ep == nil {
			return n.incoming(d.NWK, ezsp.APSFrame{
				ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterSimpleDescRsp, Sequence: seq,
			}, []byte{seq, 0x83})
		}
		desc := []byte{0} // length placeholder
		desc = append(desc, ep.ID)
		desc = binary.LittleEndian.AppendUint16(desc, ep.ProfileID)
		desc = binary.LittleEndian.AppendUint16(desc, ep.DeviceID)
		desc = append(desc, 1) // version
		desc = append(desc, byte(len(ep.InClusters)))
		for _, c := range ep.InClusters {
			desc = binary.LittleEndian.AppendUint16(desc, c)
		}
		desc = append(desc, 0) // out clusters
		desc[0] = byte(len(desc) - 1)
		payload := append([]byte{seq, zdo.StatusSuccess}, binary.LittleEndian.AppendUint16(nil, d.NWK)...)
		payload = append(payload, desc...)
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterSimpleDescRsp, Sequence: seq,
		}, payload)
	case zdo.ClusterMgmtLqiReq:
		if len(msg) < 2 {
			return nil
		}
		start := int(msg[1])
		page := pageNeighbors(d.Neighbors, start)
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterMgmtLqiRsp, Sequence: seq,
		}, zdo.EncodeMgmtLqiRsp(seq, mgmtStatus(d.MgmtLqiStatus), byte(len(d.Neighbors)), byte(start), page))
	case zdo.ClusterMgmtRtgReq:
		if len(msg) < 2 {
			return nil
		}
		start := int(msg[1])
		page := pageRoutes(d.Routes, start)
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterMgmtRtgRsp, Sequence: seq,
		}, zdo.EncodeMgmtRtgRsp(seq, mgmtStatus(d.MgmtRtgStatus), byte(len(d.Routes)), byte(start), page))
	case zdo.ClusterBindReq:
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterBindRsp, Sequence: seq,
		}, []byte{seq, zdo.StatusSuccess})
	case zdo.ClusterMgmtLeaveReq:
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterMgmtLeaveRsp, Sequence: seq,
		}, []byte{seq, zdo.StatusSuccess})
	}
	return nil
}

func (n *NCP) zclReply(d *FakeDevice, aps ezsp.APSFrame, msg []byte) []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	zf, err := zcl.Parse(msg)
	if err != nil {
		return nil
	}
	var ep *FakeEndpoint
	for i := range d.Endpoints {
		if d.Endpoints[i].ID == aps.DestinationEndpoint {
			ep = &d.Endpoints[i]
			break
		}
	}
	if ep == nil && len(d.Endpoints) > 0 {
		ep = &d.Endpoints[0]
	}
	if ep == nil {
		return nil
	}
	switch {
	case !zf.ClusterSpecific && zf.Command == zcl.CmdReadAttributes:
		if n.suppressesRead(d, aps.ClusterID) {
			return nil
		}
		return n.zclReadRsp(d, aps, zf, ep)
	case !zf.ClusterSpecific && zf.Command == zcl.CmdWriteAttributes:
		return n.zclWriteRsp(d, aps, zf, ep)
	case zf.ClusterSpecific && aps.ClusterID == zcl.ClusterOnOff:
		switch zf.Command {
		case zcl.CmdOn:
			ep.OnOff = true
		case zcl.CmdOff:
			ep.OnOff = false
		case zcl.CmdToggle:
			ep.OnOff = !ep.OnOff
		}
		return nil
	case zf.ClusterSpecific && aps.ClusterID == zcl.ClusterLevelControl:
		if len(zf.Payload) > 0 {
			ep.Level = zf.Payload[0]
			ep.OnOff = ep.Level > 0
		}
		return nil
	case zf.ClusterSpecific && aps.ClusterID == zcl.ClusterIASZone && zf.Command == zcl.CmdZoneEnrollResponse:
		if resp, err := zcl.ParseZoneEnrollResponse(zf.Payload); err == nil {
			ep.EnrollResponseCode = resp.ResponseCode
			ep.Enrolled = resp.ResponseCode == zcl.ZoneEnrollSuccess
			if ep.Enrolled {
				ep.EnrolledZoneID = resp.ZoneID
				ep.ZoneID = resp.ZoneID
				ep.ZoneState = 1
			}
		}
		return nil
	case !zf.ClusterSpecific && zf.Command == zcl.CmdConfigureReporting:
		// Accept and ack so hosts do not wait out the soft timeout.
		nAttrs := 0
		for off := 0; off+8 <= len(zf.Payload); {
			// direction(1)+attr(2)+type(1)+min(2)+max(2)+change(var)
			off += 1 + 2 + 1 + 2 + 2
			nAttrs++
			// reportable change: assume 1–2 bytes for our tests
			if off < len(zf.Payload) {
				off++
			}
			if off > len(zf.Payload) {
				break
			}
		}
		if nAttrs == 0 {
			nAttrs = 1
		}
		payload := make([]byte, 0, nAttrs)
		for i := 0; i < nAttrs; i++ {
			payload = append(payload, 0x00)
		}
		out := zcl.Encode(zcl.Frame{
			Seq: zf.Seq, Command: 0x07, // Configure Reporting Response
			DirectionToClient: true, DisableDefaultResp: true, Payload: payload,
		})
		return n.incoming(d.NWK, ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: aps.ClusterID,
			SourceEndpoint: aps.DestinationEndpoint, DestinationEndpoint: aps.SourceEndpoint,
			Sequence: zf.Seq,
		}, out)
	}
	return nil
}

func (n *NCP) zclWriteRsp(d *FakeDevice, aps ezsp.APSFrame, zf zcl.Frame, ep *FakeEndpoint) []byte {
	attrs, err := zcl.ParseWriteAttributes(zf.Payload)
	if err != nil {
		return nil
	}
	var failures []byte
	for _, a := range attrs {
		st := byte(0)
		if ep.WriteStatus != nil {
			if forced, ok := ep.WriteStatus[a.ID]; ok {
				st = forced
			}
		}
		if st == 0 {
			if ep.Written == nil {
				ep.Written = make(map[uint16]FakeAttr)
			}
			ep.Written[a.ID] = FakeAttr{Type: a.Type, Data: append([]byte(nil), a.Data...)}
			continue
		}
		failures = append(failures, st)
		failures = binary.LittleEndian.AppendUint16(failures, a.ID)
	}
	out := zcl.Encode(zcl.Frame{
		Seq: zf.Seq, Command: zcl.CmdWriteAttributesResponse,
		DirectionToClient: true, DisableDefaultResp: true, Payload: failures,
	})
	return n.incoming(d.NWK, ezsp.APSFrame{
		ProfileID: ezsp.ProfileHA, ClusterID: aps.ClusterID,
		SourceEndpoint: aps.DestinationEndpoint, DestinationEndpoint: aps.SourceEndpoint,
		Sequence: zf.Seq,
	}, out)
}

func (n *NCP) zclReadRsp(d *FakeDevice, aps ezsp.APSFrame, zf zcl.Frame, ep *FakeEndpoint) []byte {
	var payload []byte
	for off := 0; off+2 <= len(zf.Payload); off += 2 {
		id := binary.LittleEndian.Uint16(zf.Payload[off : off+2])
		payload = binary.LittleEndian.AppendUint16(payload, id)
		payload = append(payload, 0x00) // success
		if a, ok := ep.Written[id]; ok {
			payload = append(payload, a.Type)
			payload = append(payload, a.Data...)
			continue
		}
		switch {
		case aps.ClusterID == zcl.ClusterBasic && id == zcl.AttrManufacturerName:
			payload = append(payload, zcl.TypeString)
			payload = append(payload, byte(len(d.Mfr)))
			payload = append(payload, d.Mfr...)
		case aps.ClusterID == zcl.ClusterBasic && id == zcl.AttrModelIdentifier:
			payload = append(payload, zcl.TypeString)
			payload = append(payload, byte(len(d.Model)))
			payload = append(payload, d.Model...)
		case aps.ClusterID == zcl.ClusterOnOff && id == zcl.AttrOnOff:
			payload = append(payload, zcl.TypeBool)
			if ep.OnOff {
				payload = append(payload, 1)
			} else {
				payload = append(payload, 0)
			}
		case aps.ClusterID == zcl.ClusterLevelControl && id == zcl.AttrCurrentLevel:
			payload = append(payload, zcl.TypeUint8, ep.Level)
		case aps.ClusterID == zcl.ClusterTemperature && id == zcl.AttrMeasuredValue:
			payload = append(payload, zcl.TypeInt16)
			payload = binary.LittleEndian.AppendUint16(payload, uint16(ep.Temp))
		case aps.ClusterID == zcl.ClusterHumidity && id == zcl.AttrMeasuredValue:
			payload = append(payload, zcl.TypeUint16)
			payload = binary.LittleEndian.AppendUint16(payload, ep.Humidity)
		case aps.ClusterID == zcl.ClusterPowerConfig && id == zcl.AttrBatteryPercentageRemaining:
			payload = append(payload, zcl.TypeUint8, ep.Battery)
		case aps.ClusterID == zcl.ClusterIASZone && id == zcl.AttrZoneState:
			payload = append(payload, zcl.TypeEnum8, ep.ZoneState)
		case aps.ClusterID == zcl.ClusterIASZone && id == zcl.AttrZoneType:
			payload = append(payload, zcl.TypeEnum16)
			payload = binary.LittleEndian.AppendUint16(payload, ep.ZoneType)
		case aps.ClusterID == zcl.ClusterIASZone && id == zcl.AttrZoneStatus:
			payload = append(payload, zcl.TypeBitmap16)
			payload = binary.LittleEndian.AppendUint16(payload, ep.ZoneStatus)
		case aps.ClusterID == zcl.ClusterIASZone && id == zcl.AttrZoneID:
			payload = append(payload, zcl.TypeUint8, ep.ZoneID)
		case aps.ClusterID == converter.ClusterShellyLightLevel && id == converter.AttrShellyLightLevel:
			payload = append(payload, zcl.TypeUint8, ep.LightLevel)
		default:
			// overwrite last success with unsupported
			payload = payload[:len(payload)-1]
			payload = append(payload, 0x86)
		}
	}
	out := zcl.Encode(zcl.Frame{
		Seq: zf.Seq, Command: zcl.CmdReadAttributesResponse, Payload: payload,
		DirectionToClient: true, DisableDefaultResp: true,
	})
	return n.incoming(d.NWK, ezsp.APSFrame{
		ProfileID: ezsp.ProfileHA, ClusterID: aps.ClusterID,
		SourceEndpoint: aps.DestinationEndpoint, DestinationEndpoint: aps.SourceEndpoint,
		Sequence: zf.Seq,
	}, out)
}

// suppressesRead reports whether the device silently ignores Read Attributes
// commands for cluster.
func (n *NCP) suppressesRead(d *FakeDevice, cluster uint16) bool {
	for _, c := range d.SuppressReads {
		if c == cluster {
			return true
		}
	}
	return false
}

func (n *NCP) incoming(sender uint16, aps ezsp.APSFrame, contents []byte) []byte {
	msg := ezsp.IncomingMessage{
		Type: ezsp.InUnicast, APS: aps, LastHopLQI: 200, Sender: sender, Contents: contents,
	}
	return n.callback(ezsp.IDIncomingMessageHandler, encodeIncoming(msg))
}

func (n *NCP) hasStoredNetwork() bool {
	return n.params.RadioChannel != 0 && !keyZero16(n.nwkKey)
}

func (n *NCP) rsp(f ezsp.Frame, id uint16, params []byte) []byte {
	out, _ := ezsp.Encode(ezsp.Frame{Seq: f.Seq, ID: id, Response: true, Params: params}, true)
	return out
}

func (n *NCP) callback(id uint16, params []byte) []byte {
	out, _ := ezsp.Encode(ezsp.Frame{
		Seq:           0xff,
		ID:            id,
		Response:      true,
		AsyncCallback: true,
		Params:        params,
	}, true)
	return out
}

const fakeMgmtPageSize = 2

func mgmtStatus(forced byte) byte {
	if forced != 0 {
		return forced
	}
	return zdo.StatusSuccess
}

func pageNeighbors(all []zdo.NeighborEntry, start int) []zdo.NeighborEntry {
	if start < 0 || start >= len(all) {
		return nil
	}
	end := start + fakeMgmtPageSize
	if end > len(all) {
		end = len(all)
	}
	return all[start:end]
}

func pageRoutes(all []zdo.RoutingEntry, start int) []zdo.RoutingEntry {
	if start < 0 || start >= len(all) {
		return nil
	}
	end := start + fakeMgmtPageSize
	if end > len(all) {
		end = len(all)
	}
	return all[start:end]
}

// tableOKParams/tableFailParams build v<14 EmberStatus / v14+
// sl_status prefixed table responses. Callers hold n.mu.
func (n *NCP) tableOKParams(entry []byte) []byte {
	if n.ProtocolVersion >= 14 {
		return append(slStatus(ezsp.SLStatusOK), entry...)
	}
	return append([]byte{ezsp.EmberSuccess}, entry...)
}

func (n *NCP) tableFailParams() []byte {
	if n.ProtocolVersion >= 14 {
		return slStatus(ezsp.SLStatusFail)
	}
	return []byte{0x01} // EMBER_ERR_FATAL
}

func exportKeyParams(key [16]byte, st uint32) []byte {
	p := make([]byte, 0, 20)
	p = append(p, key[:]...)
	p = append(p, slStatus(st)...)
	return p
}

func slStatus(st uint32) []byte {
	var p [4]byte
	binary.LittleEndian.PutUint32(p[:], st)
	return p[:]
}

func keyZero16(k [16]byte) bool {
	return k == [16]byte{}
}
