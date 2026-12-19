package ash

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Options configures an ASH host link. Zero values mean defaults.
type Options struct {
	// Window is TX_K, the maximum unacknowledged DATA frames (1–7). Default 1.
	Window int
	// RSTAttempts is how many RST frames to send while waiting for RSTACK. Default 5.
	RSTAttempts int
	// RSTACKTimeout is the wait per RST attempt. Default 5s.
	RSTACKTimeout time.Duration
	// AckTimeout is the initial t_rx_ack. Default 1.6s.
	AckTimeout    time.Duration
	AckTimeoutMin time.Duration
	AckTimeoutMax time.Duration
	// MaxAckTimeouts is consecutive ACK timeouts before the link fails. Default 4.
	MaxAckTimeouts int
}

func (o Options) withDefaults() Options {
	if o.Window <= 0 {
		o.Window = DefaultWindow
	}
	if o.Window > MaxWindow {
		o.Window = MaxWindow
	}
	if o.RSTAttempts <= 0 {
		o.RSTAttempts = RSTAttempts
	}
	if o.RSTACKTimeout <= 0 {
		o.RSTACKTimeout = defaultRSTACKTimeout
	}
	if o.AckTimeout <= 0 {
		o.AckTimeout = defaultAckTimeout
	}
	if o.AckTimeoutMin <= 0 {
		o.AckTimeoutMin = defaultAckTimeoutMin
	}
	if o.AckTimeoutMax <= 0 {
		o.AckTimeoutMax = defaultAckTimeoutMax
	}
	if o.MaxAckTimeouts <= 0 {
		o.MaxAckTimeouts = defaultMaxAckTimeouts
	}
	return o
}

type sendReq struct {
	data []byte
	errc chan error
}

type resetReq struct {
	errc chan error
}

type rxItem struct {
	f   Frame
	err error
}

type txItem struct {
	frmNum uint8
	data   []byte
	sentAt time.Time
}

type storedErr struct {
	err error
}

// Conn is an ASH link over an io.ReadWriteCloser.
type Conn struct {
	rw  io.ReadWriteCloser
	opt Options

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	frames  chan rxItem
	sendReq chan sendReq
	resetCh chan resetReq
	recvCh  chan []byte
	ackFire chan struct{}
	rstFire chan struct{}

	closeOnce sync.Once
	lastErr   atomic.Pointer[storedErr]

	// event-loop state
	frmTx, ackRx, frmRx uint8
	txQ                 []txItem
	reject              bool
	connected           bool
	resetting           bool
	reset               *resetReq
	rstLeft             int
	ackTimer            *time.Timer
	rstackTimer         *time.Timer
	ackTO               time.Duration
	timeouts            int
	resetCode           atomic.Uint32
}

// Open starts the ASH link, sends RST, and waits for a valid RSTACK.
func Open(ctx context.Context, rw io.ReadWriteCloser, opt Options) (*Conn, error) {
	c := newConn(rw, opt)
	if err := c.Reset(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func newConn(rw io.ReadWriteCloser, opt Options) *Conn {
	opt = opt.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	c := &Conn{
		rw:      rw,
		opt:     opt,
		ctx:     ctx,
		cancel:  cancel,
		frames:  make(chan rxItem, 16),
		sendReq: make(chan sendReq),
		resetCh: make(chan resetReq),
		recvCh:  make(chan []byte, 16),
		ackFire: make(chan struct{}, 1),
		rstFire: make(chan struct{}, 1),
		ackTO:   opt.AckTimeout,
	}
	c.lastErr.Store(&storedErr{})
	c.wg.Add(2)
	go c.readLoop()
	go c.eventLoop()
	return c
}

// Reset sends RST (with leading Cancel bytes) until RSTACK or attempts are exhausted.
func (c *Conn) Reset(ctx context.Context) error {
	req := resetReq{errc: make(chan error, 1)}
	select {
	case c.resetCh <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return c.err()
	}
	select {
	case err := <-req.errc:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return c.err()
	}
}

// Send transmits an EZSP payload as a DATA frame. It returns once the frame is
// on the wire (in the ACK window), not when the NCP acknowledges it.
func (c *Conn) Send(ctx context.Context, ezsp []byte) error {
	req := sendReq{data: ezsp, errc: make(chan error, 1)}
	select {
	case c.sendReq <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return c.err()
	}
	select {
	case err := <-req.errc:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return c.err()
	}
}

// Recv returns the next in-sequence EZSP payload from the NCP.
func (c *Conn) Recv(ctx context.Context) ([]byte, error) {
	select {
	case p := <-c.recvCh:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, c.err()
	}
}

// LastResetCode is the reset reason from the most recent RSTACK.
func (c *Conn) LastResetCode() ResetCode {
	return ResetCode(c.resetCode.Load())
}

// Close tears down the link and the underlying stream.
func (c *Conn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.setErrOnce(ErrClosed)
		c.cancel()
		closeErr = c.rw.Close()
		c.wg.Wait()
	})
	return closeErr
}

func (c *Conn) err() error {
	if v := c.lastErr.Load(); v != nil && v.err != nil {
		return v.err
	}
	return ErrClosed
}

func (c *Conn) fail(err error) {
	c.setErrOnce(err)
	c.connected = false
	if c.reset != nil {
		c.finishReset(err)
	}
	c.cancel()
}

func (c *Conn) setErrOnce(err error) {
	for {
		cur := c.lastErr.Load()
		if cur == nil {
			if c.lastErr.CompareAndSwap(nil, &storedErr{err: err}) {
				return
			}
			continue
		}
		if cur.err != nil {
			return
		}
		if c.lastErr.CompareAndSwap(cur, &storedErr{err: err}) {
			return
		}
	}
}

func (c *Conn) readLoop() {
	defer c.wg.Done()
	sc := NewScanner(c.rw)
	for {
		f, err := sc.Next()
		select {
		case c.frames <- rxItem{f: f, err: err}:
		case <-c.ctx.Done():
			return
		}
		if err != nil && fatalRead(err) {
			return
		}
	}
}

func fatalRead(err error) bool {
	return !errors.Is(err, ErrCRC) &&
		!errors.Is(err, ErrShort) &&
		!errors.Is(err, ErrLong) &&
		!errors.Is(err, ErrControl) &&
		!errors.Is(err, ErrLength) &&
		!errors.Is(err, ErrDanglingEscape)
}

func (c *Conn) eventLoop() {
	defer c.wg.Done()
	defer c.stopTimers()
	for {
		var sendCh <-chan sendReq
		if c.connected && !c.resetting && len(c.txQ) < c.opt.Window {
			sendCh = c.sendReq
		}
		select {
		case <-c.ctx.Done():
			if c.reset != nil {
				c.finishReset(c.err())
			}
			return
		case req := <-c.resetCh:
			c.startReset(req)
		case req := <-sendCh:
			c.doSend(req)
		case item := <-c.frames:
			c.handleRX(item)
		case <-c.ackFire:
			c.onAckTimeout()
		case <-c.rstFire:
			c.onRSTACKTimeout()
		}
	}
}

func (c *Conn) startReset(req resetReq) {
	if c.reset != nil {
		req.errc <- errors.New("ash: reset already in progress")
		return
	}
	c.connected = false
	c.resetting = true
	c.reset = &req
	c.rstLeft = c.opt.RSTAttempts
	c.frmTx, c.ackRx, c.frmRx = 0, 0, 0
	c.txQ = nil
	c.reject = false
	c.timeouts = 0
	c.ackTO = c.opt.AckTimeout
	c.stopAckTimer()
	c.sendRSTAttempt()
}

func (c *Conn) sendRSTAttempt() {
	if err := c.writeRaw(EncodeRST()); err != nil {
		c.finishReset(err)
		return
	}
	c.armRSTACK()
}

func (c *Conn) onRSTACKTimeout() {
	if !c.resetting {
		return
	}
	c.rstLeft--
	if c.rstLeft <= 0 {
		c.finishReset(ErrRSTACKTimeout)
		return
	}
	c.sendRSTAttempt()
}

func (c *Conn) finishReset(err error) {
	c.stopRSTACKTimer()
	c.resetting = false
	req := c.reset
	c.reset = nil
	if err == nil {
		c.connected = true
	}
	if req != nil {
		req.errc <- err
	}
}

func (c *Conn) handleRX(item rxItem) {
	if c.resetting {
		if item.err != nil {
			if fatalRead(item.err) {
				c.finishReset(item.err)
			}
			return
		}
		switch item.f.Type {
		case TypeRSTACK:
			if len(item.f.Data) != 2 || item.f.Data[0] != Version {
				c.finishReset(ErrRSTACKVersion)
				return
			}
			c.resetCode.Store(uint32(item.f.Data[1]))
			c.finishReset(nil)
		case TypeERROR:
			c.finishReset(&NCPError{Version: item.f.Data[0], Code: ResetCode(item.f.Data[1])})
		}
		return
	}
	if !c.connected {
		return
	}
	if item.err != nil {
		if fatalRead(item.err) {
			c.fail(item.err)
			return
		}
		if !c.reject {
			c.reject = true
			c.writeNAK()
		}
		return
	}
	switch item.f.Type {
	case TypeDATA:
		if !c.applyAck(item.f.AckNum) {
			if !c.reject {
				c.reject = true
				c.writeNAK()
			}
			return
		}
		c.handleDATA(item.f)
	case TypeACK:
		c.applyAck(item.f.AckNum)
	case TypeNAK:
		if c.applyAck(item.f.AckNum) {
			c.retransmit()
		}
	case TypeRSTACK:
		c.fail(ErrUnexpectedReset)
	case TypeERROR:
		c.fail(&NCPError{Version: item.f.Data[0], Code: ResetCode(item.f.Data[1])})
	}
}

func (c *Conn) applyAck(ackNum uint8) bool {
	if !within3(c.ackRx, ackNum, c.frmTx) {
		return false
	}
	if ackNum == c.ackRx {
		return true
	}
	now := time.Now()
	var measured time.Duration
	for c.ackRx != ackNum && len(c.txQ) > 0 {
		if measured == 0 {
			measured = now.Sub(c.txQ[0].sentAt)
		}
		c.txQ = c.txQ[1:]
		c.ackRx = inc3(c.ackRx)
	}
	c.timeouts = 0
	if measured > 0 {
		c.ackTO = time.Duration(float64(c.ackTO)*7/8 + float64(measured)/2)
		if c.ackTO < c.opt.AckTimeoutMin {
			c.ackTO = c.opt.AckTimeoutMin
		}
		if c.ackTO > c.opt.AckTimeoutMax {
			c.ackTO = c.opt.AckTimeoutMax
		}
	}
	c.armAck()
	return true
}

func (c *Conn) handleDATA(f Frame) {
	if f.FrmNum == c.frmRx {
		select {
		case c.recvCh <- f.Data:
			c.reject = false
			c.frmRx = inc3(c.frmRx)
			c.writeACK()
		default:
			if !c.reject {
				c.reject = true
				c.writeNAK()
			}
		}
		return
	}
	if f.ReTx {
		c.writeACK()
		return
	}
	if !c.reject {
		c.reject = true
		c.writeNAK()
	}
}

func (c *Conn) doSend(req sendReq) {
	if len(req.data) < MinDataLen || len(req.data) > MaxDataLen {
		req.errc <- ErrDataLen
		return
	}
	item := txItem{
		frmNum: c.frmTx,
		data:   append([]byte(nil), req.data...),
		sentAt: time.Now(),
	}
	if err := c.writeDATA(item, false); err != nil {
		req.errc <- err
		return
	}
	c.txQ = append(c.txQ, item)
	c.frmTx = inc3(c.frmTx)
	c.armAck()
	req.errc <- nil
}

func (c *Conn) retransmit() {
	now := time.Now()
	for i := range c.txQ {
		c.txQ[i].sentAt = now
		if err := c.writeDATA(c.txQ[i], true); err != nil {
			c.fail(err)
			return
		}
	}
	c.armAck()
}

func (c *Conn) onAckTimeout() {
	if len(c.txQ) == 0 || !c.connected {
		return
	}
	c.timeouts++
	if c.timeouts > c.opt.MaxAckTimeouts {
		c.fail(ErrAckTimeouts)
		return
	}
	c.ackTO *= 2
	if c.ackTO > c.opt.AckTimeoutMax {
		c.ackTO = c.opt.AckTimeoutMax
	}
	c.retransmit()
}

func (c *Conn) writeDATA(item txItem, retx bool) error {
	wire, err := Encode(Frame{
		Type:   TypeDATA,
		FrmNum: item.frmNum,
		AckNum: c.frmRx,
		ReTx:   retx,
		Data:   item.data,
	})
	if err != nil {
		return err
	}
	return c.writeRaw(wire)
}

func (c *Conn) writeACK() {
	wire, err := Encode(Frame{Type: TypeACK, AckNum: c.frmRx})
	if err != nil {
		c.fail(err)
		return
	}
	if err := c.writeRaw(wire); err != nil {
		c.fail(err)
	}
}

func (c *Conn) writeNAK() {
	wire, err := Encode(Frame{Type: TypeNAK, AckNum: c.frmRx})
	if err != nil {
		c.fail(err)
		return
	}
	if err := c.writeRaw(wire); err != nil {
		c.fail(err)
	}
}

func (c *Conn) writeRaw(p []byte) error {
	for len(p) > 0 {
		n, err := c.rw.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (c *Conn) armAck() {
	c.stopAckTimer()
	if len(c.txQ) == 0 {
		return
	}
	c.ackTimer = time.AfterFunc(c.ackTO, func() {
		select {
		case c.ackFire <- struct{}{}:
		case <-c.ctx.Done():
		}
	})
}

func (c *Conn) armRSTACK() {
	c.stopRSTACKTimer()
	c.rstackTimer = time.AfterFunc(c.opt.RSTACKTimeout, func() {
		select {
		case c.rstFire <- struct{}{}:
		case <-c.ctx.Done():
		}
	})
}

func (c *Conn) stopAckTimer() {
	if c.ackTimer != nil {
		c.ackTimer.Stop()
		c.ackTimer = nil
	}
}

func (c *Conn) stopRSTACKTimer() {
	if c.rstackTimer != nil {
		c.rstackTimer.Stop()
		c.rstackTimer = nil
	}
}

func (c *Conn) stopTimers() {
	c.stopAckTimer()
	c.stopRSTACKTimer()
}
