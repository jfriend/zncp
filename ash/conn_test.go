package ash

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func testOpts() Options {
	return Options{
		Window:         1,
		RSTAttempts:    3,
		RSTACKTimeout:  200 * time.Millisecond,
		AckTimeout:     80 * time.Millisecond,
		AckTimeoutMin:  20 * time.Millisecond,
		AckTimeoutMax:  200 * time.Millisecond,
		MaxAckTimeouts: 2,
	}
}

func rstackWire(code ResetCode) []byte {
	wire, err := Encode(Frame{Type: TypeRSTACK, Data: []byte{Version, byte(code)}})
	if err != nil {
		panic(err)
	}
	return append([]byte{Cancel}, wire...)
}

func ackWire(ack uint8) []byte {
	wire, err := Encode(Frame{Type: TypeACK, AckNum: ack})
	if err != nil {
		panic(err)
	}
	return wire
}

func dataWire(frm, ack uint8, retx bool, payload []byte) []byte {
	wire, err := Encode(Frame{Type: TypeDATA, FrmNum: frm, AckNum: ack, ReTx: retx, Data: payload})
	if err != nil {
		panic(err)
	}
	return wire
}

// servePeer reads ASH frames from conn and replies using handle. It always
// reads so net.Pipe writes from the host cannot deadlock.
func servePeer(t *testing.T, conn net.Conn, handle func(Frame) []byte) {
	t.Helper()
	go func() {
		defer conn.Close()
		sc := NewScanner(conn)
		for {
			f, err := sc.Next()
			if err != nil {
				return
			}
			if reply := handle(f); len(reply) > 0 {
				if _, err := conn.Write(reply); err != nil {
					return
				}
			}
		}
	}()
}

func openWithPeer(t *testing.T, handle func(Frame) []byte) (*Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	servePeer(t, b, handle)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	c, err := Open(ctx, a, testOpts())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, b
}

func TestConnHandshake(t *testing.T) {
	c, _ := openWithPeer(t, func(f Frame) []byte {
		if f.Type == TypeRST {
			return rstackWire(ResetSoftware)
		}
		if f.Type == TypeDATA {
			return ackWire(inc3(f.FrmNum))
		}
		return nil
	})
	if c.LastResetCode() != ResetSoftware {
		t.Fatalf("reset code %s", c.LastResetCode())
	}
}

func TestConnRSTACKTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go io.Copy(io.Discard, b) // drain RST so Write does not block
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := Open(ctx, a, testOpts())
	if !errors.Is(err, ErrRSTACKTimeout) {
		t.Fatalf("err=%v", err)
	}
}

func TestConnSendRecv(t *testing.T) {
	payload := []byte{0x00, 0x00, 0x00, 0x02}
	fromNCP := []byte{0x00, 0x80, 0x00, 0x02, 0x02, 0x11, 0x30}
	c, _ := openWithPeer(t, func(f Frame) []byte {
		switch f.Type {
		case TypeRST:
			return rstackWire(ResetPowerOn)
		case TypeDATA:
			var out []byte
			out = append(out, ackWire(inc3(f.FrmNum))...)
			out = append(out, dataWire(0, inc3(f.FrmNum), false, fromNCP)...)
			return out
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.Send(ctx, payload); err != nil {
		t.Fatal(err)
	}
	got, err := c.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fromNCP) {
		t.Fatalf("recv %x", got)
	}
}

func TestConnRetransmitOnNAK(t *testing.T) {
	payload := []byte{0x11, 0x22, 0x33}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	var seen []Frame
	var seenMu sync.Mutex
	servePeer(t, b, func(f Frame) []byte {
		switch f.Type {
		case TypeRST:
			return rstackWire(ResetSoftware)
		case TypeDATA:
			seenMu.Lock()
			seen = append(seen, f)
			n := len(seen)
			seenMu.Unlock()
			if n == 1 {
				wire, _ := Encode(Frame{Type: TypeNAK, AckNum: 0})
				return wire
			}
			return ackWire(inc3(f.FrmNum))
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := Open(ctx, a, testOpts())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.Send(ctx, payload); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		seenMu.Lock()
		n := len(seen)
		copySeen := append([]Frame(nil), seen...)
		seenMu.Unlock()
		if n >= 2 {
			if !copySeen[1].ReTx {
				t.Fatalf("second DATA should be retransmit: %+v", copySeen[1])
			}
			if copySeen[1].FrmNum != 0 {
				t.Fatalf("frmNum %d", copySeen[1].FrmNum)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for retransmit")
}

func TestConnOutOfSequenceNAK(t *testing.T) {
	hostReads := make(chan Frame, 8)
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	go func() {
		defer b.Close()
		sc := NewScanner(b)
		for {
			f, err := sc.Next()
			if err != nil {
				return
			}
			select {
			case hostReads <- f:
			default:
			}
			if f.Type == TypeRST {
				if _, err := b.Write(rstackWire(ResetSoftware)); err != nil {
					return
				}
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := Open(ctx, a, testOpts())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	// Drain handshake RST from hostReads.
	deadline := time.After(time.Second)
	for {
		select {
		case f := <-hostReads:
			if f.Type == TypeRST {
				goto sent
			}
		case <-deadline:
			t.Fatal("no RST")
		}
	}
sent:
	if _, err := b.Write(dataWire(1, 0, false, []byte{0x01, 0x02, 0x03})); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-hostReads:
		if f.Type != TypeNAK || f.AckNum != 0 {
			t.Fatalf("want NAK(0), got %+v", f)
		}
	case <-time.After(time.Second):
		t.Fatal("no NAK")
	}
}

func TestConnWindowBlocksUntilAck(t *testing.T) {
	firstDATA := make(chan struct{})
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	servePeer(t, b, func(f Frame) []byte {
		switch f.Type {
		case TypeRST:
			return rstackWire(ResetSoftware)
		case TypeDATA:
			select {
			case <-firstDATA:
			default:
				close(firstDATA)
			}
			return nil // no ACK yet
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := Open(ctx, a, Options{
		Window:        1,
		RSTACKTimeout: 200 * time.Millisecond,
		AckTimeout:    time.Second,
		RSTAttempts:   3,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	if err := c.Send(ctx, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatal(err)
	}
	<-firstDATA

	second := make(chan error, 1)
	go func() {
		sctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		second <- c.Send(sctx, []byte{0x04, 0x05, 0x06})
	}()
	select {
	case err := <-second:
		if err == nil {
			t.Fatal("second Send should wait for window")
		}
	case <-time.After(time.Second):
		t.Fatal("second Send did not return")
	}
}
