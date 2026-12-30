package xz

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// LZMA2 decoder. Unlike the encoder it supports every valid lc/lp/pb.

const (
	maxPosStates = 1 << 4
	minWindow    = 64 << 10
	windowSlack  = 4 << 20 // must be at least lzma2MaxUnc
)

// rangeDecoder decodes from a complete LZMA2 chunk held in memory. Reading
// past the end yields zeros and is detected afterwards by finished.
type rangeDecoder struct {
	rng  uint32
	code uint32
	in   []byte
	pos  int
}

func (rd *rangeDecoder) init(in []byte) bool {
	if len(in) < 5 || in[0] != 0 {
		return false
	}
	rd.rng = 0xFFFFFFFF
	rd.code = binary.BigEndian.Uint32(in[1:])
	rd.in = in
	rd.pos = 5
	return true
}

func (rd *rangeDecoder) normalize() {
	if rd.rng < rcTopValue {
		rd.rng <<= 8
		rd.code <<= 8
		if rd.pos < len(rd.in) {
			rd.code |= uint32(rd.in[rd.pos])
		}
		rd.pos++
	}
}

// finished reports whether exactly the whole chunk was consumed.
func (rd *rangeDecoder) finished() bool {
	rd.normalize()
	return rd.pos == len(rd.in) && rd.code == 0
}

func (rd *rangeDecoder) bit(p *prob) uint32 {
	if rd.rng < rcTopValue {
		rd.normalize()
	}
	v := *p
	bound := (rd.rng >> probBits) * uint32(v)
	if rd.code < bound {
		rd.rng = bound
		*p = v + ((1<<probBits)-v)>>probMoveBits
		return 0
	}
	rd.rng -= bound
	rd.code -= bound
	*p = v - v>>probMoveBits
	return 1
}

func (rd *rangeDecoder) direct(n uint32) uint32 {
	var v uint32
	for ; n > 0; n-- {
		rd.normalize()
		rd.rng >>= 1
		v <<= 1
		if rd.code >= rd.rng {
			rd.code -= rd.rng
			v |= 1
		}
	}
	return v
}

func (rd *rangeDecoder) tree(probs []prob, numBits uint32) uint32 {
	m := uint32(1)
	for i := numBits; i > 0; i-- {
		m = m<<1 | rd.bit(&probs[m])
	}
	return m - 1<<numBits
}

func (rd *rangeDecoder) reverseTree(probs []prob, numBits uint32) uint32 {
	m, v := uint32(1), uint32(0)
	for i := uint32(0); i < numBits; i++ {
		b := rd.bit(&probs[m])
		m = m<<1 | b
		v |= b << i
	}
	return v
}

type lenDecoder struct {
	choice  prob
	choice2 prob
	low     [maxPosStates][1 << 3]prob
	mid     [maxPosStates][1 << 3]prob
	high    [1 << 8]prob
}

func (ld *lenDecoder) reset() {
	ld.choice, ld.choice2 = probInit, probInit
	for i := range ld.low {
		initProbs(ld.low[i][:])
		initProbs(ld.mid[i][:])
	}
	initProbs(ld.high[:])
}

// decode returns the match length, including matchLenMin.
func (ld *lenDecoder) decode(rd *rangeDecoder, posState uint32) int {
	if rd.bit(&ld.choice) == 0 {
		return matchLenMin + int(rd.tree(ld.low[posState][:], 3))
	}
	if rd.bit(&ld.choice2) == 0 {
		return matchLenMin + 8 + int(rd.tree(ld.mid[posState][:], 3))
	}
	return matchLenMin + 16 + int(rd.tree(ld.high[:], 8))
}

// lzma2Decoder decodes the LZMA2 stream of one block at a time.
type lzma2Decoder struct {
	rd rangeDecoder

	// win holds the dictionary followed by the newest output. Everything
	// from out on has not been handed to the caller yet.
	win       []byte
	out       int
	dictStart int    // index in win of the last dictionary reset, if still there
	dictSize  int    // from the block header
	pos       uint32 // bytes since the last dictionary reset (mod 2^32)

	needDict  bool
	needProps bool

	lc         uint32
	lpMask     uint32
	pbMask     uint32
	state      uint32
	reps       [numReps]uint32
	isMatch    [numStates][maxPosStates]prob
	isRep      [numStates]prob
	isRepG0    [numStates]prob
	isRepG1    [numStates]prob
	isRepG2    [numStates]prob
	isRep0Long [numStates][maxPosStates]prob
	literal    []prob
	posSlot    [4][1 << 6]prob
	posDec     [numFullDistances - endPosModelIndex + 1]prob // laid out like posEnc
	align      [1 << numAlignBits]prob
	lenDec     lenDecoder
	repLenDec  lenDecoder

	chunk [lzma2MaxComp]byte
}

// startBlock prepares for a new block.
func (d *lzma2Decoder) startBlock(dictSize uint64) error {
	if windowLimit(dictSize) > math.MaxInt {
		return fmt.Errorf("%w: %d byte dictionary on this platform", ErrUnsupported, dictSize)
	}
	d.dictSize = int(dictSize)
	d.win = d.win[:0]
	d.out, d.dictStart, d.pos = 0, 0, 0
	d.needDict, d.needProps = true, true
	return nil
}

func windowLimit(dictSize uint64) uint64 {
	return dictSize + max(dictSize/2, windowSlack)
}

// reserve makes room for n more bytes in win while keeping the dictionary.
// All earlier output must have been consumed. The window grows only as data
// arrives, so a header claiming a huge dictionary costs nothing by itself.
func (d *lzma2Decoder) reserve(n int) {
	if n <= cap(d.win)-len(d.win) {
		return
	}
	drop := len(d.win) - min(len(d.win), d.dictSize)
	keep := d.win[drop:]
	dst := d.win[:cap(d.win)]
	if limit := windowLimit(uint64(d.dictSize)); uint64(cap(d.win)) < limit {
		size := max(2*uint64(cap(d.win)), uint64(len(keep)+n), minWindow)
		dst = make([]byte, min(size, limit))
	}
	d.win = dst[:copy(dst, keep)]
	d.out = len(d.win)
	d.dictStart = max(0, d.dictStart-drop)
}

func (d *lzma2Decoder) setProps(b byte) bool {
	if b >= 9*5*5 {
		return false
	}
	lc, lp, pb := uint32(b%9), uint32(b/9%5), uint32(b/45)
	if lc+lp > 4 {
		return false
	}
	d.lc, d.lpMask, d.pbMask = lc, 1<<lp-1, 1<<pb-1
	n := 0x300 << (lc + lp)
	if cap(d.literal) < n {
		d.literal = make([]prob, n)
	}
	d.literal = d.literal[:n]
	return true
}

func (d *lzma2Decoder) resetState() {
	d.state = 0
	d.reps = [numReps]uint32{}
	for i := range d.isMatch {
		initProbs(d.isMatch[i][:])
		initProbs(d.isRep0Long[i][:])
	}
	initProbs(d.isRep[:])
	initProbs(d.isRepG0[:])
	initProbs(d.isRepG1[:])
	initProbs(d.isRepG2[:])
	initProbs(d.literal)
	for i := range d.posSlot {
		initProbs(d.posSlot[i][:])
	}
	initProbs(d.posDec[:])
	initProbs(d.align[:])
	d.lenDec.reset()
	d.repLenDec.reset()
}

// next decodes one chunk from r into win. done is true at the end marker.
// maxUnc is the most output the block may still produce.
func (d *lzma2Decoder) next(r io.Reader, maxUnc uint64) (done bool, err error) {
	var hdr [6]byte
	if err := readFull(r, hdr[:1]); err != nil {
		return false, err
	}
	ctrl := hdr[0]
	if ctrl == 0 {
		return true, nil
	}
	if ctrl > 2 && ctrl < 0x80 {
		return false, corrupt("invalid LZMA2 control byte")
	}
	if ctrl == 1 || ctrl >= 0xE0 {
		d.needDict, d.needProps = false, true
		d.dictStart, d.pos = len(d.win), 0
	} else if d.needDict {
		return false, corrupt("missing LZMA2 dictionary reset")
	}

	if ctrl < 0x80 {
		if err := readFull(r, hdr[1:3]); err != nil {
			return false, err
		}
		n := int(binary.BigEndian.Uint16(hdr[1:])) + 1
		if uint64(n) > maxUnc {
			return false, corrupt("block larger than its header says")
		}
		d.reserve(n)
		start := len(d.win)
		if err := readFull(r, d.win[start:start+n]); err != nil {
			return false, err
		}
		d.win = d.win[:start+n]
		d.pos += uint32(n)
		return false, nil
	}

	h := hdr[1:5]
	reset := ctrl >> 5 & 3
	if reset >= 2 {
		h = hdr[1:6]
	}
	if err := readFull(r, h); err != nil {
		return false, err
	}
	unc := int(ctrl&0x1F)<<16 + int(binary.BigEndian.Uint16(h)) + 1
	comp := int(binary.BigEndian.Uint16(h[2:])) + 1
	if uint64(unc) > maxUnc {
		return false, corrupt("block larger than its header says")
	}
	if reset >= 2 {
		if !d.setProps(h[4]) {
			return false, corrupt("invalid LZMA properties")
		}
		d.needProps = false
	} else if d.needProps {
		return false, corrupt("missing LZMA properties")
	}
	if reset >= 1 {
		d.resetState()
	}
	if err := readFull(r, d.chunk[:comp]); err != nil {
		return false, err
	}
	if !d.rd.init(d.chunk[:comp]) {
		return false, corrupt("invalid LZMA chunk")
	}
	d.reserve(unc)
	if !d.decode(unc) || !d.rd.finished() {
		return false, corrupt("invalid LZMA data")
	}
	return false, nil
}

// decode appends exactly n bytes to win, which must have room for them. It
// returns false if the data is invalid.
func (d *lzma2Decoder) decode(n int) bool {
	rd := &d.rd
	cur := len(d.win)
	end := cur + n
	win := d.win[:end]
	posBase := d.pos - uint32(cur)
	state := d.state
	rep0 := d.reps[0]

	for cur < end {
		pos := posBase + uint32(cur)
		posState := pos & d.pbMask

		if rd.bit(&d.isMatch[state][posState]) == 0 {
			var prev uint32
			if cur > d.dictStart {
				prev = uint32(win[cur-1])
			}
			lit := (pos&d.lpMask)<<d.lc + prev>>(8-d.lc)
			probs := (*[0x300]prob)(d.literal[lit*0x300:])
			sym := uint32(1)
			if state >= 7 {
				// rep0 was validated by the match that led to this state.
				matchByte := uint32(win[cur-int(rep0)-1])
				for sym < 0x100 {
					matchByte <<= 1
					mb := matchByte & 0x100
					b := rd.bit(&probs[(0x100+mb+sym)&0x3FF])
					sym = sym<<1 | b
					if mb != b<<8 {
						break
					}
				}
			}
			// Same as rd.bit, with the decoder state kept in registers.
			rng, code := rd.rng, rd.code
			for sym < 0x100 {
				if rng < rcTopValue {
					rng <<= 8
					code <<= 8
					if rd.pos < len(rd.in) {
						code |= uint32(rd.in[rd.pos])
					}
					rd.pos++
				}
				p := &probs[sym]
				v := *p
				bound := (rng >> probBits) * uint32(v)
				if code < bound {
					rng = bound
					*p = v + ((1<<probBits)-v)>>probMoveBits
					sym <<= 1
				} else {
					rng -= bound
					code -= bound
					*p = v - v>>probMoveBits
					sym = sym<<1 | 1
				}
			}
			rd.rng, rd.code = rng, code
			win[cur] = byte(sym)
			cur++
			state = stateLiteral(state)
			continue
		}

		var length int
		if rd.bit(&d.isRep[state]) == 0 {
			d.reps[3], d.reps[2], d.reps[1] = d.reps[2], d.reps[1], rep0
			length = d.lenDec.decode(rd, posState)
			slot := rd.tree(d.posSlot[min(length-matchLenMin, 3)][:], 6)
			rep0 = slot
			if slot >= 4 {
				footer := slot>>1 - 1
				rep0 = (2 | slot&1) << footer
				if slot < endPosModelIndex {
					rep0 += rd.reverseTree(d.posDec[rep0-slot:], footer)
				} else {
					rep0 += rd.direct(footer-numAlignBits) << numAlignBits
					rep0 += rd.reverseTree(d.align[:], numAlignBits)
				}
			}
			state = stateMatch(state)
		} else if rd.bit(&d.isRepG0[state]) == 0 {
			if rd.bit(&d.isRep0Long[state][posState]) == 0 {
				length = 1
				state = stateShortRep(state)
			} else {
				length = d.repLenDec.decode(rd, posState)
				state = stateRep(state)
			}
		} else {
			var dist uint32
			if rd.bit(&d.isRepG1[state]) == 0 {
				dist = d.reps[1]
			} else {
				if rd.bit(&d.isRepG2[state]) == 0 {
					dist = d.reps[2]
				} else {
					dist = d.reps[3]
					d.reps[3] = d.reps[2]
				}
				d.reps[2] = d.reps[1]
			}
			d.reps[1] = rep0
			rep0 = dist
			length = d.repLenDec.decode(rd, posState)
			state = stateRep(state)
		}

		// This also rejects the LZMA end marker, which LZMA2 forbids.
		if uint64(rep0) >= uint64(min(cur-d.dictStart, d.dictSize)) || length > end-cur {
			return false
		}
		from := cur - int(rep0) - 1
		if from+length <= cur {
			copy(win[cur:cur+length], win[from:])
			cur += length
		} else {
			for ; length > 0; length-- {
				win[cur] = win[from]
				cur++
				from++
			}
		}
	}

	d.win = win
	d.pos += uint32(n)
	d.state = state
	d.reps[0] = rep0
	return true
}
