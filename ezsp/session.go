package ezsp

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/jfriend/zncp/ash"
)

// Options configures an EZSP session. Zero values mean defaults.
type Options struct {
	Ash            ash.Options
	CommandTimeout time.Duration
	DesiredVersion uint8
}

func (o Options) withDefaults() Options {
	if o.CommandTimeout <= 0 {
		o.CommandTimeout = 5 * time.Second
	}
	if o.DesiredVersion == 0 {
		o.DesiredVersion = DesiredProtocolVersion
	}
	return o
}

const callbackBuf = 32

// Conn is an EZSP session on top of an ASH link.
type Conn struct {
	ash *ash.Conn
	opt Options

	mu           sync.Mutex
	seq          uint8
	apsSeq       uint8
	ver          VersionInfo
	pending      map[uint8]chan Frame
	cbs          chan Frame
	stackWaiters []*stackWaiter
	closed       bool
}

// Open performs ASH RST/RSTACK, then EZSP version negotiation.
func Open(ctx context.Context, rw io.ReadWriteCloser, opt Options) (*Conn, error) {
	opt = opt.withDefaults()
	ac, err := ash.Open(ctx, rw, opt.Ash)
	if err != nil {
		return nil, err
	}
	c := &Conn{
		ash:     ac,
		opt:     opt,
		pending: make(map[uint8]chan Frame),
		cbs:     make(chan Frame, callbackBuf),
	}
	go c.pump()
	if err := c.negotiate(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// Version is the negotiated NCP protocol info.
func (c *Conn) Version() VersionInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ver
}

// Nop sends ezspNop and waits for the matching response.
func (c *Conn) Nop(ctx context.Context) error {
	f, err := c.call(ctx, IDNop, nil, true)
	if err != nil {
		return err
	}
	if f.ID != IDNop {
		return fmt.Errorf("%w: got 0x%04x", ErrUnexpectedID, f.ID)
	}
	return nil
}

// Close tears down EZSP and the ASH link.
func (c *Conn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.ash.Close()
}

func (c *Conn) negotiate(ctx context.Context) error {
	info, err := c.versionCmd(ctx, c.opt.DesiredVersion)
	if err != nil {
		return err
	}
	if info.Protocol < MinProtocolVersion {
		return fmt.Errorf("%w (got %d)", ErrProtocolVersion, info.Protocol)
	}
	if info.Protocol != c.opt.DesiredVersion {
		info, err = c.versionCmd(ctx, info.Protocol)
		if err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.ver = info
	c.mu.Unlock()
	return nil
}

func (c *Conn) versionCmd(ctx context.Context, desired uint8) (VersionInfo, error) {
	f, err := c.call(ctx, IDVersion, []byte{desired}, false)
	if err != nil {
		return VersionInfo{}, err
	}
	if f.ID != IDVersion {
		return VersionInfo{}, fmt.Errorf("%w: got 0x%04x", ErrUnexpectedID, f.ID)
	}
	return parseVersionParams(f.Params)
}

func (c *Conn) call(ctx context.Context, id uint16, params []byte, extended bool) (Frame, error) {
	ch := make(chan Frame, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Frame{}, ErrClosed
	}
	seq := c.seq
	c.seq++
	c.pending[seq] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, seq)
		c.mu.Unlock()
	}()

	wire, err := Encode(Frame{Seq: seq, ID: id, Params: params}, extended)
	if err != nil {
		return Frame{}, err
	}
	if err := c.ash.Send(ctx, wire); err != nil {
		return Frame{}, err
	}

	timeout := c.opt.CommandTimeout
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case f := <-ch:
		if !f.Response {
			return Frame{}, ErrDirection
		}
		if f.Truncated {
			return f, ErrTruncated
		}
		return f, nil
	case <-tctx.Done():
		return Frame{}, tctx.Err()
	}
}

func (c *Conn) pump() {
	ctx := context.Background()
	for {
		payload, err := c.ash.Recv(ctx)
		if err != nil {
			return
		}
		c.mu.Lock()
		extended := c.ver.Protocol >= 8
		c.mu.Unlock()
		f, err := Parse(payload, extended)
		if err != nil {
			continue
		}
		if f.AsyncCallback {
			c.dispatchCB(f)
			continue
		}
		c.mu.Lock()
		ch, ok := c.pending[f.Seq]
		c.mu.Unlock()
		if ok {
			select {
			case ch <- f:
			default:
			}
		}
	}
}

func (c *Conn) dispatchCB(f Frame) {
	if f.ID == IDStackStatusHandler && len(f.Params) > 0 {
		c.notifyStackWaiters(f.Params[0])
	}
	select {
	case c.cbs <- f:
	default:
		// drop if the host is not draining callbacks
	}
}

// Callbacks is the stream of async EZSP frames (stack status, incoming ZCL, …).
func (c *Conn) Callbacks() <-chan Frame {
	return c.cbs
}

// WaitStackStatus waits for stackStatusHandler with the given EmberStatus.
// Matching callbacks are still delivered on Callbacks().
func (c *Conn) WaitStackStatus(ctx context.Context, want byte, d time.Duration) error {
	w := c.addStackWaiter(want)
	defer c.removeStackWaiter(w)
	return c.waitRegistered(ctx, w, d)
}

func (c *Conn) waitRegistered(ctx context.Context, w *stackWaiter, d time.Duration) error {
	if d <= 0 {
		d = defaultStackWait
	}
	tctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	select {
	case <-w.ch:
		return nil
	case <-tctx.Done():
		return fmt.Errorf("ezsp: waiting for stack status 0x%02x: %w", w.want, tctx.Err())
	}
}
