package ash

import "fmt"

// Type is an ASH frame type.
type Type int

const (
	TypeDATA Type = iota
	TypeACK
	TypeNAK
	TypeRST
	TypeRSTACK
	TypeERROR
)

func (t Type) String() string {
	switch t {
	case TypeDATA:
		return "DATA"
	case TypeACK:
		return "ACK"
	case TypeNAK:
		return "NAK"
	case TypeRST:
		return "RST"
	case TypeRSTACK:
		return "RSTACK"
	case TypeERROR:
		return "ERROR"
	default:
		return fmt.Sprintf("Type(%d)", int(t))
	}
}

// Frame is a decoded ASH frame. DATA.Data is the derandomized EZSP payload.
type Frame struct {
	Type     Type
	FrmNum   uint8
	AckNum   uint8
	ReTx     bool
	NotReady bool
	Data     []byte
}

// Encode marshals f, randomizes DATA, appends CRC, byte-stuffs, and ends with Flag.
func Encode(f Frame) ([]byte, error) {
	body, err := marshal(f)
	if err != nil {
		return nil, err
	}
	crc := CRC(body)
	body = append(body, byte(crc>>8), byte(crc))
	out := Stuff(body)
	return append(out, Flag), nil
}

// EncodeRST returns Cancel bytes followed by a RST frame, as UG101 requires
// so the NCP can flush link-startup noise.
func EncodeRST() []byte {
	wire, err := Encode(Frame{Type: TypeRST})
	if err != nil {
		panic("ash: encode RST: " + err.Error())
	}
	out := make([]byte, 0, RSTCancels+len(wire))
	for i := 0; i < RSTCancels; i++ {
		out = append(out, Cancel)
	}
	return append(out, wire...)
}

func marshal(f Frame) ([]byte, error) {
	switch f.Type {
	case TypeDATA:
		if len(f.Data) < MinDataLen || len(f.Data) > MaxDataLen {
			return nil, ErrDataLen
		}
		ctrl := ((f.FrmNum & frmNumMask) << frmNumShift) | (f.AckNum & ackNumMask)
		if f.ReTx {
			ctrl |= reTxMask
		}
		return append([]byte{ctrl}, Randomize(f.Data)...), nil
	case TypeACK:
		ctrl := ctrlACK | (f.AckNum & ackNumMask)
		if f.NotReady {
			ctrl |= nRdyMask
		}
		return []byte{ctrl}, nil
	case TypeNAK:
		ctrl := ctrlNAK | (f.AckNum & ackNumMask)
		if f.NotReady {
			ctrl |= nRdyMask
		}
		return []byte{ctrl}, nil
	case TypeRST:
		return []byte{ctrlRST}, nil
	case TypeRSTACK:
		if len(f.Data) != 2 {
			return nil, ErrLength
		}
		return []byte{ctrlRSTACK, f.Data[0], f.Data[1]}, nil
	case TypeERROR:
		if len(f.Data) != 2 {
			return nil, ErrLength
		}
		return []byte{ctrlERROR, f.Data[0], f.Data[1]}, nil
	default:
		return nil, ErrControl
	}
}

// Parse validates CRC and control/length of an unstuffed frame without the Flag.
// DATA payloads are derandomized.
func Parse(unstuffed []byte) (Frame, error) {
	if len(unstuffed) < 3 {
		return Frame{}, ErrShort
	}
	if len(unstuffed) > MaxDataLen+1+2 {
		return Frame{}, ErrLong
	}
	body := unstuffed[:len(unstuffed)-2]
	got := uint16(unstuffed[len(unstuffed)-2])<<8 | uint16(unstuffed[len(unstuffed)-1])
	if CRC(body) != got {
		return Frame{}, ErrCRC
	}
	return parseBody(body)
}

func parseBody(body []byte) (Frame, error) {
	ctrl := body[0]
	data := body[1:]
	switch {
	case ctrl&ctrlDATAMask == 0:
		if len(data) < MinDataLen || len(data) > MaxDataLen {
			return Frame{}, ErrLength
		}
		return Frame{
			Type:   TypeDATA,
			FrmNum: (ctrl >> frmNumShift) & frmNumMask,
			AckNum: ctrl & ackNumMask,
			ReTx:   ctrl&reTxMask != 0,
			Data:   Randomize(data),
		}, nil
	case ctrl&ctrlShortMask == ctrlACK:
		if len(data) != 0 {
			return Frame{}, ErrLength
		}
		return Frame{Type: TypeACK, AckNum: ctrl & ackNumMask, NotReady: ctrl&nRdyMask != 0}, nil
	case ctrl&ctrlShortMask == ctrlNAK:
		if len(data) != 0 {
			return Frame{}, ErrLength
		}
		return Frame{Type: TypeNAK, AckNum: ctrl & ackNumMask, NotReady: ctrl&nRdyMask != 0}, nil
	case ctrl == ctrlRST:
		if len(data) != 0 {
			return Frame{}, ErrLength
		}
		return Frame{Type: TypeRST}, nil
	case ctrl == ctrlRSTACK:
		if len(data) != 2 {
			return Frame{}, ErrLength
		}
		return Frame{Type: TypeRSTACK, Data: []byte{data[0], data[1]}}, nil
	case ctrl == ctrlERROR:
		if len(data) != 2 {
			return Frame{}, ErrLength
		}
		return Frame{Type: TypeERROR, Data: []byte{data[0], data[1]}}, nil
	default:
		return Frame{}, ErrControl
	}
}
