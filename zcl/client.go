package zcl

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/jfriend/zncp/ezsp"
)

const defaultZCLTimeout = 8 * time.Second

// LocalHAEndpoint is the application endpoint zncp registers on the NCP.
const LocalHAEndpoint byte = 1

// Transport sends ZCL frames and waits for responses.
type Transport interface {
	NextSeq() byte
	CoordinatorEUI64(ctx context.Context) (ezsp.EUI64, error)
	SendUnicast(ctx context.Context, dest uint16, aps ezsp.APSFrame, tag byte, msg []byte) (byte, error)
	WaitZCL(ctx context.Context, nwk uint16, cluster uint16, seq byte, d time.Duration) (ezsp.IncomingMessage, error)
}

// Client talks ZCL over a host transport.
type Client struct {
	T Transport
}

func (c *Client) send(ctx context.Context, nwk uint16, ep byte, cluster uint16, f Frame) error {
	aps := ezsp.APSFrame{
		ProfileID:           ezsp.ProfileHA,
		ClusterID:           cluster,
		SourceEndpoint:      LocalHAEndpoint,
		DestinationEndpoint: ep,
		Options:             ezsp.APSOptionRetry | ezsp.APSOptionEnableRouteDiscovery | ezsp.APSOptionEncryption,
		Sequence:            f.Seq,
	}
	_, err := c.T.SendUnicast(ctx, nwk, aps, f.Seq, Encode(f))
	return err
}

func (c *Client) ReadAttributes(ctx context.Context, nwk uint16, ep byte, cluster uint16, ids ...uint16) ([]AttributeReport, error) {
	seq := c.T.NextSeq()
	f := Frame{Seq: seq, Command: CmdReadAttributes, Payload: ReadAttributes(ids...), DisableDefaultResp: true}
	if err := c.send(ctx, nwk, ep, cluster, f); err != nil {
		return nil, err
	}
	msg, err := c.T.WaitZCL(ctx, nwk, cluster, seq, defaultZCLTimeout)
	if err != nil {
		return nil, err
	}
	zf, err := Parse(msg.Contents)
	if err != nil {
		return nil, err
	}
	if zf.Command != CmdReadAttributesResponse {
		return nil, fmt.Errorf("zcl: expected read rsp, got 0x%02x", zf.Command)
	}
	return parseReadRsp(zf.Payload)
}

func parseReadRsp(p []byte) ([]AttributeReport, error) {
	var out []AttributeReport
	off := 0
	for off+3 <= len(p) {
		id := binary.LittleEndian.Uint16(p[off : off+2])
		st := p[off+2]
		off += 3
		if st != 0 {
			continue
		}
		if off >= len(p) {
			return out, fmt.Errorf("zcl: short read rsp")
		}
		typ := p[off]
		off++
		n, err := typeSize(typ, p[off:])
		if err != nil {
			return out, err
		}
		if off+n > len(p) {
			return out, fmt.Errorf("zcl: short read data")
		}
		out = append(out, AttributeReport{ID: id, Type: typ, Data: append([]byte(nil), p[off:off+n]...)})
		off += n
	}
	return out, nil
}

func (c *Client) ConfigureReporting(ctx context.Context, nwk uint16, ep byte, cluster uint16, entries ...[]byte) error {
	seq := c.T.NextSeq()
	var payload []byte
	for _, e := range entries {
		payload = append(payload, e...)
	}
	f := Frame{Seq: seq, Command: CmdConfigureReporting, Payload: payload, DisableDefaultResp: true}
	if err := c.send(ctx, nwk, ep, cluster, f); err != nil {
		return err
	}
	// Many devices omit the configure reporting response; treat timeout as soft success.
	_, err := c.T.WaitZCL(ctx, nwk, cluster, seq, 500*time.Millisecond)
	if err != nil {
		return nil
	}
	return nil
}

// WriteAttributes sends a Write Attributes command and waits for the Write
// Attributes Response, checking every per-attribute status code.
func (c *Client) WriteAttributes(ctx context.Context, nwk uint16, ep byte, cluster uint16, records ...WriteAttr) error {
	if len(records) == 0 {
		return fmt.Errorf("zcl: no attributes to write")
	}
	seq := c.T.NextSeq()
	f := Frame{Seq: seq, Command: CmdWriteAttributes, Payload: WriteAttributes(records...), DisableDefaultResp: true}
	if err := c.send(ctx, nwk, ep, cluster, f); err != nil {
		return err
	}
	msg, err := c.T.WaitZCL(ctx, nwk, cluster, seq, defaultZCLTimeout)
	if err != nil {
		return err
	}
	zf, err := Parse(msg.Contents)
	if err != nil {
		return err
	}
	if zf.Command != CmdWriteAttributesResponse {
		return fmt.Errorf("zcl: expected write rsp, got 0x%02x", zf.Command)
	}
	statuses, err := ParseWriteAttributesResponse(zf.Payload)
	if err != nil {
		return err
	}
	var failures []AttributeStatus
	for _, st := range statuses {
		if st.Status != StatusSuccess {
			failures = append(failures, st)
		}
	}
	if len(failures) > 0 {
		return &WriteError{Cluster: cluster, Failures: failures}
	}
	return nil
}

// SendCommand sends a cluster-specific command with an optional manufacturer
// code.
func (c *Client) SendCommand(ctx context.Context, nwk uint16, ep byte, cluster uint16, cmd byte, payload []byte) error {
	return c.SendClusterCommand(ctx, nwk, ep, cluster, cmd, payload, 0)
}

// SendClusterCommand sends a cluster-specific command, optionally
// manufacturer-specific when manufCode is non-zero.
func (c *Client) SendClusterCommand(ctx context.Context, nwk uint16, ep byte, cluster uint16, cmd byte, payload []byte, manufCode uint16) error {
	seq := c.T.NextSeq()
	f := Frame{
		Seq: seq, Command: cmd, ClusterSpecific: true, Payload: payload,
		DisableDefaultResp: true,
	}
	if manufCode != 0 {
		f.ManufacturerSpecific = true
		f.ManufacturerCode = manufCode
	}
	return c.send(ctx, nwk, ep, cluster, f)
}

// IASZoneEnrollResponse replies to an IAS Zone Enroll Request.
func (c *Client) IASZoneEnrollResponse(ctx context.Context, nwk uint16, ep byte, responseCode, zoneID byte) error {
	return c.SendCommand(ctx, nwk, ep, ClusterIASZone, CmdZoneEnrollResponse,
		EncodeZoneEnrollResponsePayload(responseCode, zoneID))
}

func (c *Client) OnOff(ctx context.Context, nwk uint16, ep byte, cmd byte) error {
	return c.SendCommand(ctx, nwk, ep, ClusterOnOff, cmd, nil)
}

func (c *Client) MoveToLevel(ctx context.Context, nwk uint16, ep byte, level byte, transitionTenths uint16, withOnOff bool) error {
	cmd := CmdMoveToLevel
	if withOnOff {
		cmd = CmdMoveToLevelOnOff
	}
	payload := []byte{level}
	payload = binary.LittleEndian.AppendUint16(payload, transitionTenths)
	return c.SendCommand(ctx, nwk, ep, ClusterLevelControl, cmd, payload)
}

// DecodeReport turns a Report Attributes ZCL frame into typed AttributeReports.
func DecodeReport(contents []byte) (Frame, []AttributeReport, error) {
	f, err := Parse(contents)
	if err != nil {
		return Frame{}, nil, err
	}
	if f.Command != CmdReportAttributes {
		return f, nil, fmt.Errorf("zcl: not a report (cmd 0x%02x)", f.Command)
	}
	reps, err := ParseReportAttributes(f.Payload)
	return f, reps, err
}

// BasicIdentity reads manufacturer and model from the Basic cluster.
func (c *Client) BasicIdentity(ctx context.Context, nwk uint16, ep byte) (mfr, model string, err error) {
	reps, err := c.ReadAttributes(ctx, nwk, ep, ClusterBasic, AttrManufacturerName, AttrModelIdentifier)
	if err != nil {
		return "", "", err
	}
	for _, r := range reps {
		s, ok := r.String()
		if !ok {
			continue
		}
		switch r.ID {
		case AttrManufacturerName:
			mfr = s
		case AttrModelIdentifier:
			model = s
		}
	}
	return mfr, model, nil
}
