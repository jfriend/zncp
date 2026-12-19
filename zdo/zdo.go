package zdo

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/jfriend/zncp/ezsp"
)

// ZDO cluster IDs (request / response pairs).
const (
	ClusterNodeDescReq       uint16 = 0x0002
	ClusterNodeDescRsp       uint16 = 0x8002
	ClusterSimpleDescReq     uint16 = 0x0004
	ClusterSimpleDescRsp     uint16 = 0x8004
	ClusterActiveEPReq       uint16 = 0x0005
	ClusterActiveEPRsp       uint16 = 0x8005
	ClusterBindReq           uint16 = 0x0021
	ClusterBindRsp           uint16 = 0x8021
	ClusterUnbindReq         uint16 = 0x0022
	ClusterUnbindRsp         uint16 = 0x8022
	ClusterMgmtLeaveReq      uint16 = 0x0034
	ClusterMgmtLeaveRsp      uint16 = 0x8034
	ClusterMgmtPermitJoin    uint16 = 0x0036
	ClusterMgmtPermitJoinRsp uint16 = 0x8036
	ClusterDeviceAnnce       uint16 = 0x0013
)

const StatusSuccess byte = 0x00

const defaultZDOTimeout = 8 * time.Second

// DeviceAnnce is a ZDO Device_annce indication.
type DeviceAnnce struct {
	NWK   uint16
	EUI64 ezsp.EUI64
	Cap   byte
}

func ParseDeviceAnnce(payload []byte) (DeviceAnnce, error) {
	if len(payload) < 12 {
		return DeviceAnnce{}, fmt.Errorf("zdo: short device_annce")
	}
	e, err := ezsp.DecodeEUI64LE(payload[3:11])
	if err != nil {
		return DeviceAnnce{}, err
	}
	return DeviceAnnce{
		NWK:   binary.LittleEndian.Uint16(payload[1:3]),
		EUI64: e,
		Cap:   payload[11],
	}, nil
}

// SimpleDescriptor describes one application endpoint.
type SimpleDescriptor struct {
	Endpoint      byte
	ProfileID     uint16
	DeviceID      uint16
	DeviceVersion byte
	InClusters    []uint16
	OutClusters   []uint16
}

// Transport sends APS frames and waits for matching ZDO responses.
type Transport interface {
	NextSeq() byte
	SendUnicast(ctx context.Context, dest uint16, aps ezsp.APSFrame, tag byte, msg []byte) (byte, error)
	SendBroadcast(ctx context.Context, dest uint16, aps ezsp.APSFrame, radius, tag byte, msg []byte) (byte, error)
	LookupNodeIdByEUI64(ctx context.Context, e ezsp.EUI64) (uint16, error)
	WaitZDO(ctx context.Context, cluster uint16, seq byte, d time.Duration) (ezsp.IncomingMessage, error)
}

// Client sends ZDO requests through a host-owned transport.
type Client struct {
	T Transport
}

func (c *Client) ActiveEndpoints(ctx context.Context, nwk uint16) ([]byte, error) {
	var req [2]byte
	binary.LittleEndian.PutUint16(req[:], nwk)
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{
		ProfileID: ezsp.ProfileZDO, ClusterID: ClusterActiveEPReq,
		Options: ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery, Sequence: seq,
	}
	body := append([]byte{seq}, req[:]...)
	if _, err := c.T.SendUnicast(ctx, nwk, aps, seq, body); err != nil {
		return nil, err
	}
	msg, err := c.T.WaitZDO(ctx, ClusterActiveEPRsp, seq, defaultZDOTimeout)
	if err != nil {
		return nil, err
	}
	if len(msg.Contents) < 5 || msg.Contents[1] != StatusSuccess {
		if len(msg.Contents) >= 2 {
			return nil, fmt.Errorf("zdo: active_ep status 0x%02x", msg.Contents[1])
		}
		return nil, fmt.Errorf("zdo: short active_ep")
	}
	count := int(msg.Contents[4])
	if len(msg.Contents) < 5+count {
		return nil, fmt.Errorf("zdo: short active_ep list")
	}
	return append([]byte(nil), msg.Contents[5:5+count]...), nil
}

func (c *Client) SimpleDescriptor(ctx context.Context, nwk uint16, ep byte) (SimpleDescriptor, error) {
	var req [3]byte
	binary.LittleEndian.PutUint16(req[0:2], nwk)
	req[2] = ep
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{
		ProfileID: ezsp.ProfileZDO, ClusterID: ClusterSimpleDescReq,
		Options: ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery, Sequence: seq,
	}
	body := append([]byte{seq}, req[:]...)
	if _, err := c.T.SendUnicast(ctx, nwk, aps, seq, body); err != nil {
		return SimpleDescriptor{}, err
	}
	msg, err := c.T.WaitZDO(ctx, ClusterSimpleDescRsp, seq, defaultZDOTimeout)
	if err != nil {
		return SimpleDescriptor{}, err
	}
	if len(msg.Contents) < 5 || msg.Contents[1] != StatusSuccess {
		if len(msg.Contents) >= 2 {
			return SimpleDescriptor{}, fmt.Errorf("zdo: simple_desc status 0x%02x", msg.Contents[1])
		}
		return SimpleDescriptor{}, fmt.Errorf("zdo: short simple_desc")
	}
	return parseSimpleDesc(msg.Contents[4:])
}

func parseSimpleDesc(p []byte) (SimpleDescriptor, error) {
	if len(p) < 8 {
		return SimpleDescriptor{}, fmt.Errorf("zdo: short simple_desc")
	}
	sd := SimpleDescriptor{
		Endpoint:      p[1],
		ProfileID:     binary.LittleEndian.Uint16(p[2:4]),
		DeviceID:      binary.LittleEndian.Uint16(p[4:6]),
		DeviceVersion: p[6] & 0x0f,
	}
	off := 7
	inN := int(p[off])
	off++
	for i := 0; i < inN; i++ {
		if len(p) < off+2 {
			return SimpleDescriptor{}, fmt.Errorf("zdo: short inClusters")
		}
		sd.InClusters = append(sd.InClusters, binary.LittleEndian.Uint16(p[off:off+2]))
		off += 2
	}
	if len(p) <= off {
		return SimpleDescriptor{}, fmt.Errorf("zdo: short outCount")
	}
	outN := int(p[off])
	off++
	for i := 0; i < outN; i++ {
		if len(p) < off+2 {
			return SimpleDescriptor{}, fmt.Errorf("zdo: short outClusters")
		}
		sd.OutClusters = append(sd.OutClusters, binary.LittleEndian.Uint16(p[off:off+2]))
		off += 2
	}
	return sd, nil
}

func (c *Client) Bind(ctx context.Context, src ezsp.EUI64, srcEP byte, cluster uint16, dst ezsp.EUI64, dstEP byte) error {
	p := append(ezsp.EncodeEUI64LE(src), srcEP)
	p = binary.LittleEndian.AppendUint16(p, cluster)
	p = append(p, 0x03) // IEEE destination
	p = append(p, ezsp.EncodeEUI64LE(dst)...)
	p = append(p, dstEP)
	nwk, err := c.T.LookupNodeIdByEUI64(ctx, src)
	if err != nil {
		return err
	}
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{
		ProfileID: ezsp.ProfileZDO, ClusterID: ClusterBindReq,
		Options: ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery, Sequence: seq,
	}
	body := append([]byte{seq}, p...)
	if _, err := c.T.SendUnicast(ctx, nwk, aps, seq, body); err != nil {
		return err
	}
	msg, err := c.T.WaitZDO(ctx, ClusterBindRsp, seq, defaultZDOTimeout)
	if err != nil {
		return err
	}
	if len(msg.Contents) < 2 || msg.Contents[1] != StatusSuccess {
		st := byte(0xff)
		if len(msg.Contents) >= 2 {
			st = msg.Contents[1]
		}
		return fmt.Errorf("zdo: bind status 0x%02x", st)
	}
	return nil
}

func (c *Client) Leave(ctx context.Context, eui ezsp.EUI64, removeChildren, rejoin bool) error {
	nwk, err := c.T.LookupNodeIdByEUI64(ctx, eui)
	if err != nil {
		return err
	}
	opts := byte(0)
	if rejoin {
		opts |= 0x01
	}
	if removeChildren {
		opts |= 0x02
	}
	p := append(ezsp.EncodeEUI64LE(eui), opts)
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{
		ProfileID: ezsp.ProfileZDO, ClusterID: ClusterMgmtLeaveReq,
		Options: ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery, Sequence: seq,
	}
	body := append([]byte{seq}, p...)
	if _, err := c.T.SendUnicast(ctx, nwk, aps, seq, body); err != nil {
		return err
	}
	msg, err := c.T.WaitZDO(ctx, ClusterMgmtLeaveRsp, seq, defaultZDOTimeout)
	if err != nil {
		return err
	}
	if len(msg.Contents) < 2 || msg.Contents[1] != StatusSuccess {
		st := byte(0xff)
		if len(msg.Contents) >= 2 {
			st = msg.Contents[1]
		}
		return fmt.Errorf("zdo: leave status 0x%02x", st)
	}
	return nil
}

func (c *Client) MgmtPermitJoining(ctx context.Context, duration byte, tcSignificance bool) error {
	sig := byte(0)
	if tcSignificance {
		sig = 1
	}
	seq := c.T.NextSeq()
	aps := ezsp.APSFrame{ProfileID: ezsp.ProfileZDO, ClusterID: ClusterMgmtPermitJoin, Sequence: seq}
	body := append([]byte{seq}, duration, sig)
	_, err := c.T.SendBroadcast(ctx, ezsp.BroadcastRoutersCoords, aps, 0, seq, body)
	return err
}

func (c *Client) Interview(ctx context.Context, nwk uint16) ([]SimpleDescriptor, error) {
	eps, err := c.ActiveEndpoints(ctx, nwk)
	if err != nil {
		return nil, err
	}
	out := make([]SimpleDescriptor, 0, len(eps))
	for _, ep := range eps {
		sd, err := c.SimpleDescriptor(ctx, nwk, ep)
		if err != nil {
			return out, err
		}
		out = append(out, sd)
	}
	return out, nil
}
