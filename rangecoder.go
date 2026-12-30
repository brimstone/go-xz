package xz

// LZMA range encoder.

const (
	probBits     = 11
	probInit     = 1 << (probBits - 1)
	probMoveBits = 5
	rcTopValue   = 1 << 24
)

type prob uint16

type rangeEncoder struct {
	low       uint64
	rng       uint32
	cache     byte
	cacheSize int
	out       []byte
}

func (rc *rangeEncoder) reset(out []byte) {
	rc.low = 0
	rc.rng = 0xFFFFFFFF
	rc.cache = 0
	rc.cacheSize = 1
	rc.out = out
}

// pending returns the number of bytes the encoder will have produced once
// flushed.
func (rc *rangeEncoder) pending() int {
	return len(rc.out) + rc.cacheSize + 4
}

func (rc *rangeEncoder) shiftLow() {
	if uint32(rc.low) < 0xFF000000 || rc.low>>32 != 0 {
		carry := byte(rc.low >> 32)
		temp := rc.cache
		for {
			rc.out = append(rc.out, temp+carry)
			temp = 0xFF
			rc.cacheSize--
			if rc.cacheSize == 0 {
				break
			}
		}
		rc.cache = byte(rc.low >> 24)
	}
	rc.cacheSize++
	rc.low = (rc.low & 0x00FFFFFF) << 8
}

func (rc *rangeEncoder) flush() {
	for i := 0; i < 5; i++ {
		rc.shiftLow()
	}
}

func (rc *rangeEncoder) encodeBit(p *prob, bit uint32) {
	bound := (rc.rng >> probBits) * uint32(*p)
	if bit == 0 {
		rc.rng = bound
		*p += ((1 << probBits) - *p) >> probMoveBits
	} else {
		rc.low += uint64(bound)
		rc.rng -= bound
		*p -= *p >> probMoveBits
	}
	for rc.rng < rcTopValue {
		rc.rng <<= 8
		rc.shiftLow()
	}
}

func (rc *rangeEncoder) encodeDirect(v uint32, n uint32) {
	for n > 0 {
		n--
		rc.rng >>= 1
		if (v>>n)&1 != 0 {
			rc.low += uint64(rc.rng)
		}
		for rc.rng < rcTopValue {
			rc.rng <<= 8
			rc.shiftLow()
		}
	}
}

// encodeTree encodes sym as numBits bits, most significant first, using a
// bit tree rooted at probs[1].
func (rc *rangeEncoder) encodeTree(probs []prob, numBits uint32, sym uint32) {
	m := uint32(1)
	for i := numBits; i > 0; {
		i--
		bit := (sym >> i) & 1
		rc.encodeBit(&probs[m], bit)
		m = m<<1 | bit
	}
}

// encodeReverseTree encodes sym as numBits bits, least significant first,
// using a bit tree rooted at probs[1].
func (rc *rangeEncoder) encodeReverseTree(probs []prob, numBits uint32, sym uint32) {
	m := uint32(1)
	for i := uint32(0); i < numBits; i++ {
		bit := sym & 1
		rc.encodeBit(&probs[m], bit)
		m = m<<1 | bit
		sym >>= 1
	}
}

func initProbs(p []prob) {
	for i := range p {
		p[i] = probInit
	}
}
