package ash

// CRC returns the UG101 CRC-CCITT of p (poly 0x1021, init 0xFFFF, no xorout).
func CRC(p []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range p {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Stuff byte-stuffs reserved values in p (Escape followed by b^0x20).
func Stuff(p []byte) []byte {
	out := make([]byte, 0, len(p)+8)
	for _, b := range p {
		if reserved(b) {
			out = append(out, Escape, b^EscapeXOR)
		} else {
			out = append(out, b)
		}
	}
	return out
}

// Unstuff reverses byte stuffing. Flag bytes are not present in p — the
// scanner splits on Flag before calling this.
func Unstuff(p []byte) ([]byte, error) {
	out := make([]byte, 0, len(p))
	esc := false
	for _, b := range p {
		if esc {
			if !reserved(b) {
				b ^= EscapeXOR
			}
			out = append(out, b)
			esc = false
			continue
		}
		if b == Escape {
			esc = true
			continue
		}
		out = append(out, b)
	}
	if esc {
		return nil, ErrDanglingEscape
	}
	return out, nil
}

// Randomize XORs p with the ASH LFSR (seed 0x42, poly 0xB8). The transform is
// an involution: applying it twice restores the original bytes.
func Randomize(p []byte) []byte {
	out := make([]byte, len(p))
	seed := byte(lfsrSeed)
	for i, b := range p {
		out[i] = b ^ seed
		if seed&1 == 0 {
			seed >>= 1
		} else {
			seed = (seed >> 1) ^ lfsrPoly
		}
	}
	return out
}
