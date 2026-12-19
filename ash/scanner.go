package ash

import "io"

const maxAccum = 512

type scanResult struct {
	f   Frame
	err error
}

// Scanner extracts ASH frames from a byte stream (Flag-delimited, with
// Cancel / Substitute / XON / XOFF handling per UG101 §4.4).
type Scanner struct {
	r       io.Reader
	buf     []byte
	skip    bool // discard until Flag after Substitute
	tmp     []byte
	pending []scanResult
}

// NewScanner returns a Scanner that reads from r.
func NewScanner(r io.Reader) *Scanner {
	return &Scanner{r: r, tmp: make([]byte, 256)}
}

// Next blocks until a frame is parsed or a read/protocol error occurs.
// CRC and control errors are returned without closing the stream; the
// caller should NAK if connected. io.EOF and other read errors are fatal.
func (s *Scanner) Next() (Frame, error) {
	for {
		if len(s.pending) > 0 {
			r := s.pending[0]
			s.pending = s.pending[1:]
			return r.f, r.err
		}
		n, err := s.r.Read(s.tmp)
		for i := 0; i < n; i++ {
			f, ok, perr := s.push(s.tmp[i])
			if perr != nil {
				s.pending = append(s.pending, scanResult{err: perr})
			} else if ok {
				s.pending = append(s.pending, scanResult{f: f})
			}
		}
		if len(s.pending) > 0 {
			continue
		}
		if err != nil {
			return Frame{}, err
		}
	}
}

func (s *Scanner) push(b byte) (Frame, bool, error) {
	switch b {
	case XON, XOFF:
		return Frame{}, false, nil
	case Wake:
		if len(s.buf) == 0 {
			return Frame{}, false, nil
		}
	case Cancel:
		s.buf = s.buf[:0]
		s.skip = false
		return Frame{}, false, nil
	case Substitute:
		s.buf = s.buf[:0]
		s.skip = true
		return Frame{}, false, nil
	case Flag:
		if s.skip {
			s.skip = false
			s.buf = s.buf[:0]
			return Frame{}, false, nil
		}
		if len(s.buf) == 0 {
			return Frame{}, false, nil
		}
		raw := s.buf
		s.buf = nil
		unstuffed, err := Unstuff(raw)
		if err != nil {
			return Frame{}, false, err
		}
		f, err := Parse(unstuffed)
		if err != nil {
			return Frame{}, false, err
		}
		return f, true, nil
	}
	if s.skip {
		return Frame{}, false, nil
	}
	if len(s.buf) >= maxAccum {
		s.buf = s.buf[:0]
		return Frame{}, false, ErrLong
	}
	s.buf = append(s.buf, b)
	return Frame{}, false, nil
}
