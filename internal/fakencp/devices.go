package fakencp

import (
	"encoding/binary"
	"net"

	"github.com/jfriend/zncp/ash"
	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

// FakeEndpoint describes one simulated device endpoint.
type FakeEndpoint struct {
	ID         byte
	ProfileID  uint16
	DeviceID   uint16
	InClusters []uint16
	OnOff      bool
	Level      byte
	Temp       int16  // 0.01 °C
	Humidity   uint16 // 0.01 %
	Battery    byte   // 0.5 % units
	LightLevel byte   // Shelly 0/1/2
	// IAS Zone state and enrollment.
	ZoneState          byte
	ZoneType           uint16
	ZoneStatus         uint16
	ZoneID             byte
	Enrolled           bool
	EnrollResponseCode byte
	EnrolledZoneID     byte
	// Written holds attributes written to this endpoint by the host.
	Written map[uint16]FakeAttr
	// WriteStatus optionally forces a non-zero Write Attributes status per attr.
	WriteStatus map[uint16]byte
}

// FakeAttr is one attribute value stored by the fake device.
type FakeAttr struct {
	Type byte
	Data []byte
}

// FakeDevice is a joined end device the fake NCP can answer for.
type FakeDevice struct {
	EUI64    ezsp.EUI64
	NWK      uint16
	NodeType byte
	// SuppressReads lists clusters whose Read Attributes commands are
	// silently ignored, like a sleepy device that does not answer before
	// the host's ZCL read timeout.
	SuppressReads []uint16
	// LogicalType optionally declares the ZDO Node Descriptor logical
	// type answered to Node_Desc_req ("coordinator", "router",
	// "end_device"); empty derives it from NodeType (#19).
	LogicalType string
	// NoNodeDesc makes the device silently ignore Node_Desc_req,
	// like a sleepy device that never answers (#19 fallback tests).
	NoNodeDesc bool
	Mfr        string
	Model      string
	Endpoints  []FakeEndpoint
}

func DefaultSensor() FakeDevice {
	eui, _ := ezsp.ParseEUI64("00158d0001234567")
	return FakeDevice{
		EUI64: eui, NWK: 0xab12, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "TestCo", Model: "TH-1",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0302,
			InClusters: []uint16{zcl.ClusterBasic, zcl.ClusterPowerConfig, zcl.ClusterTemperature, zcl.ClusterHumidity},
			Temp:       2150, Humidity: 5200, Battery: 180,
		}},
	}
}

func ShellyDisplaySensor() FakeDevice {
	eui, _ := ezsp.ParseEUI64("083af20000aabb01")
	return FakeDevice{
		EUI64: eui, NWK: 0xcd34, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "Shelly", Model: "SBHT-103C",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0302,
			InClusters: []uint16{
				zcl.ClusterBasic, zcl.ClusterPowerConfig, zcl.ClusterTemperature,
				zcl.ClusterHumidity, converter.ClusterShellyLightLevel,
			},
			Temp: 2000, Humidity: 4500, Battery: 160, LightLevel: 1,
		}},
	}
}

func DefaultPlug() FakeDevice {
	eui, _ := ezsp.ParseEUI64("00124b0011223344")
	return FakeDevice{
		EUI64: eui, NWK: 0x1111, NodeType: ezsp.NodeTypeRouter,
		Mfr: "TestCo", Model: "PLUG-1",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0009,
			InClusters: []uint16{zcl.ClusterBasic, zcl.ClusterOnOff},
			OnOff:      true,
		}},
	}
}

func DefaultDimmer() FakeDevice {
	eui, _ := ezsp.ParseEUI64("00124b00deadbeef")
	return FakeDevice{
		EUI64: eui, NWK: 0x2222, NodeType: ezsp.NodeTypeRouter,
		Mfr: "TestCo", Model: "DIM-1",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0101,
			InClusters: []uint16{zcl.ClusterBasic, zcl.ClusterOnOff, zcl.ClusterLevelControl},
			OnOff:      true, Level: 128,
		}},
	}
}

// DefaultPureRouter is a dedicated repeater exposing only the Basic
// cluster (#19 / circus-ringmaster #3439 classification tests).
func DefaultPureRouter() FakeDevice {
	eui, _ := ezsp.ParseEUI64("00124b00abcdef01")
	return FakeDevice{
		EUI64: eui, NWK: 0x3300, NodeType: ezsp.NodeTypeRouter,
		LogicalType: "router",
		Mfr:         "TestCo", Model: "REPEATER-1",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0008,
			InClusters: []uint16{zcl.ClusterBasic},
		}},
	}
}

// DefaultWaterSensor is a sleepy IAS Zone water-leak sensor.
func DefaultWaterSensor() FakeDevice {
	eui, _ := ezsp.ParseEUI64("00158d0001a2b3c4")
	return FakeDevice{
		EUI64: eui, NWK: 0x9a01, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "TestCo", Model: "WL-1",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0402,
			InClusters: []uint16{
				zcl.ClusterBasic, zcl.ClusterPowerConfig, zcl.ClusterIASZone,
			},
			ZoneType: zcl.ZoneTypeWaterSensor, ZoneID: zcl.DefaultZoneID,
			Battery: 170,
		}},
	}
}

// DefaultWaterLeakSensor is an alias for DefaultWaterSensor.
func DefaultWaterLeakSensor() FakeDevice { return DefaultWaterSensor() }

// DefaultContactSensor is a sleepy IAS Zone door/window contact sensor.
func DefaultContactSensor() FakeDevice {
	eui, _ := ezsp.ParseEUI64("00158d0001a2b3c5")
	return FakeDevice{
		EUI64: eui, NWK: 0x9a02, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "TestCo", Model: "CS-1",
		Endpoints: []FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0402,
			InClusters: []uint16{
				zcl.ClusterBasic, zcl.ClusterPowerConfig, zcl.ClusterIASZone,
			},
			ZoneType: zcl.ZoneTypeContactSwitch, ZoneID: zcl.DefaultZoneID,
			Battery: 190,
		}},
	}
}

// DefaultDoorSensor is an alias for DefaultContactSensor.
func DefaultDoorSensor() FakeDevice { return DefaultContactSensor() }

func (n *NCP) ensureDevices() {
	if n.devices == nil {
		n.devices = make(map[uint16]*FakeDevice)
	}
}

// AddDevice registers a simulated joined device.
func (n *NCP) AddDevice(d FakeDevice) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ensureDevices()
	cp := cloneFakeDevice(d)
	n.devices[d.NWK] = &cp
}

// Device returns a copy of a simulated device by NWK, or false if missing.
func (n *NCP) Device(nwk uint16) (FakeDevice, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ensureDevices()
	d := n.devices[nwk]
	if d == nil {
		return FakeDevice{}, false
	}
	return cloneFakeDevice(*d), true
}

func cloneFakeDevice(d FakeDevice) FakeDevice {
	cp := d
	cp.SuppressReads = append([]uint16(nil), d.SuppressReads...)
	cp.Endpoints = make([]FakeEndpoint, len(d.Endpoints))
	for i, ep := range d.Endpoints {
		cp.Endpoints[i] = ep
		cp.Endpoints[i].InClusters = append([]uint16(nil), ep.InClusters...)
		if ep.Written != nil {
			cp.Endpoints[i].Written = make(map[uint16]FakeAttr, len(ep.Written))
			for id, a := range ep.Written {
				cp.Endpoints[i].Written[id] = FakeAttr{Type: a.Type, Data: append([]byte(nil), a.Data...)}
			}
		}
		if ep.WriteStatus != nil {
			cp.Endpoints[i].WriteStatus = make(map[uint16]byte, len(ep.WriteStatus))
			for id, st := range ep.WriteStatus {
				cp.Endpoints[i].WriteStatus[id] = st
			}
		}
	}
	return cp
}

// InjectIncoming pushes an incomingMessageHandler callback on the active ASH link.
func (n *NCP) InjectIncoming(msg ezsp.IncomingMessage) error {
	return n.injectCallback(ezsp.IDIncomingMessageHandler, encodeIncoming(msg))
}

// InjectTrustCenterJoin pushes a trustCenterJoinHandler callback (0x0024).
func (n *NCP) InjectTrustCenterJoin(tc ezsp.TrustCenterJoin) error {
	return n.injectCallback(ezsp.IDTrustCenterJoinHandler, ezsp.EncodeTrustCenterJoin(tc))
}

// InjectChildJoin pushes a childJoinHandler callback (0x0023).
func (n *NCP) InjectChildJoin(cj ezsp.ChildJoin) error {
	p := []byte{cj.Index}
	if cj.Joining {
		p = append(p, 1)
	} else {
		p = append(p, 0)
	}
	p = binary.LittleEndian.AppendUint16(p, cj.ChildID)
	p = append(p, ezsp.EncodeEUI64LE(cj.EUI64)...)
	p = append(p, cj.Type)
	return n.injectCallback(ezsp.IDChildJoinHandler, p)
}

// InjectCallback pushes an arbitrary EZSP callback frame (e.g. an
// unknown/native callback ID) on the active ASH link, for diagnostic
// logging tests.
func (n *NCP) InjectCallback(id uint16, params []byte) error {
	return n.injectCallback(id, params)
}

func (n *NCP) injectCallback(id uint16, params []byte) error {
	n.mu.Lock()
	conn := n.active
	ackNum := n.frmRx
	frm := n.frmTx
	n.frmTx = (n.frmTx + 1) & 7
	n.mu.Unlock()
	if conn == nil {
		return net.ErrClosed
	}
	cb := n.callback(id, params)
	data, err := ash.Encode(ash.Frame{Type: ash.TypeDATA, FrmNum: frm, AckNum: ackNum, Data: cb})
	if err != nil {
		return err
	}
	_, err = conn.Write(data)
	return err
}

// InjectZoneStatusNotification pushes an IAS Zone Status Change Notification
// from a simulated device endpoint.
func (n *NCP) InjectZoneStatusNotification(sender uint16, ep byte, ntf zcl.ZoneStatusNotification) error {
	if ep == 0 {
		ep = 1
	}
	return n.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: zcl.ClusterIASZone,
			SourceEndpoint: ep, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sender,
		Contents: zcl.Encode(zcl.Frame{
			Seq: n.nextInjectSeq(), ClusterSpecific: true, DirectionToClient: true,
			Command: zcl.CmdZoneStatusChangeNotification,
			Payload: zcl.EncodeZoneStatusNotification(ntf),
		}),
	})
}

func (n *NCP) nextInjectSeq() byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seq++
	return n.seq
}

func encodeIncoming(msg ezsp.IncomingMessage) []byte {
	p := []byte{msg.Type}
	p = append(p, ezsp.EncodeAPSFrame(msg.APS)...)
	p = append(p, msg.LastHopLQI, byte(msg.LastHopRSSI))
	p = binary.LittleEndian.AppendUint16(p, msg.Sender)
	p = append(p, msg.BindingIndex, msg.AddressIndex)
	lv, _ := ezsp.EncodeLVBytes(msg.Contents)
	p = append(p, lv...)
	return p
}

func (n *NCP) findByNWK(nwk uint16) *FakeDevice {
	n.ensureDevices()
	return n.devices[nwk]
}

func (n *NCP) findByEUI(e ezsp.EUI64) *FakeDevice {
	n.ensureDevices()
	for _, d := range n.devices {
		if d.EUI64 == e {
			return d
		}
	}
	return nil
}
