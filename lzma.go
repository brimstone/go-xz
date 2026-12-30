package xz

import "bytes"

// LZMA encoder with fixed lc=3, lp=0, pb=2, emitting LZMA2 chunks.

const (
	lc          = 3
	lp          = 0
	pb          = 2
	posMask     = 1<<pb - 1
	propsByte   = (pb*5+lp)*9 + lc // 0x5D
	numStates   = 12
	numReps     = 4
	literalBack = ^uint32(0)

	endPosModelIndex = 14
	numFullDistances = 1 << (endPosModelIndex >> 1)
	numAlignBits     = 4

	lzma2MaxUnc  = 1 << 21
	lzma2MaxComp = 1 << 16
	lzma2MaxCopy = 1 << 16
	chunkMargin  = 64 // worst-case bytes one symbol can add
)

type lenEncoder struct {
	choice  prob
	choice2 prob
	low     [1 << pb][1 << 3]prob
	mid     [1 << pb][1 << 3]prob
	high    [1 << 8]prob
}

func (le *lenEncoder) reset() {
	le.choice, le.choice2 = probInit, probInit
	for i := range le.low {
		initProbs(le.low[i][:])
		initProbs(le.mid[i][:])
	}
	initProbs(le.high[:])
}

// encode encodes l = length - matchLenMin.
func (le *lenEncoder) encode(rc *rangeEncoder, l, posState uint32) {
	switch {
	case l < 8:
		rc.encodeBit(&le.choice, 0)
		rc.encodeTree(le.low[posState][:], 3, l)
	case l < 16:
		rc.encodeBit(&le.choice, 1)
		rc.encodeBit(&le.choice2, 0)
		rc.encodeTree(le.mid[posState][:], 3, l-8)
	default:
		rc.encodeBit(&le.choice, 1)
		rc.encodeBit(&le.choice2, 1)
		rc.encodeTree(le.high[:], 8, l-16)
	}
}

type lzmaEncoder struct {
	rc rangeEncoder
	mf *matchFinder

	state uint32
	reps  [numReps]uint32

	isMatch    [numStates][1 << pb]prob
	isRep      [numStates]prob
	isRepG0    [numStates]prob
	isRepG1    [numStates]prob
	isRepG2    [numStates]prob
	isRep0Long [numStates][1 << pb]prob
	literal    [(1 << (lc + lp)) * 0x300]prob
	posSlot    [4][1 << 6]prob
	// posEnc is offset by one compared to the reference implementation so
	// that the reverse bit tree for slot 4 can start at index zero.
	posEnc    [numFullDistances - endPosModelIndex + 1]prob
	align     [1 << numAlignBits]prob
	lenEnc    lenEncoder
	repLenEnc lenEncoder

	matches    [matchLenMax + 1]match
	matchCount int
	longestLen int
	readAhead  bool
	niceLen    int

	chunk []byte
}

func newLZMAEncoder(p params) *lzmaEncoder {
	return &lzmaEncoder{
		mf:      newMatchFinder(p.dictSize, p.depth, p.niceLen),
		niceLen: p.niceLen,
		chunk:   make([]byte, 0, lzma2MaxComp+chunkMargin),
	}
}

func (e *lzmaEncoder) resetState() {
	e.state = 0
	e.reps = [numReps]uint32{}
	for i := range e.isMatch {
		initProbs(e.isMatch[i][:])
		initProbs(e.isRep0Long[i][:])
	}
	initProbs(e.isRep[:])
	initProbs(e.isRepG0[:])
	initProbs(e.isRepG1[:])
	initProbs(e.isRepG2[:])
	initProbs(e.literal[:])
	for i := range e.posSlot {
		initProbs(e.posSlot[i][:])
	}
	initProbs(e.posEnc[:])
	initProbs(e.align[:])
	e.lenEnc.reset()
	e.repLenEnc.reset()
}

func stateLiteral(s uint32) uint32 {
	switch {
	case s < 4:
		return 0
	case s < 10:
		return s - 3
	default:
		return s - 6
	}
}

func stateMatch(s uint32) uint32 {
	if s < 7 {
		return 7
	}
	return 10
}

func stateRep(s uint32) uint32 {
	if s < 7 {
		return 8
	}
	return 11
}

func stateShortRep(s uint32) uint32 {
	if s < 7 {
		return 9
	}
	return 11
}

func getPosSlot(d uint32) uint32 {
	if d < 4 {
		return d
	}
	n := uint32(31)
	for d>>n == 0 {
		n--
	}
	return 2*n + (d>>(n-1))&1
}

func changePair(small, big uint32) bool { return big>>7 > small }

// optimumFast chooses the next symbol using the same heuristics as the
// "fast" mode of liblzma. It returns back (literalBack for a literal, 0-3
// for a repeated match, dist+4 for a normal match) and the length.
func (e *lzmaEncoder) optimumFast() (uint32, int) {
	var lenMain, count int
	if e.readAhead {
		lenMain, count = e.longestLen, e.matchCount
		e.readAhead = false
	} else {
		lenMain, count = e.mf.find(e.matches[:])
	}
	buf := e.mf.buf
	cur := e.mf.pos - 1
	avail := min(len(buf)-cur, matchLenMax)
	if avail < 2 {
		return literalBack, 1
	}

	repLen, repIndex := 0, 0
	for i := 0; i < numReps; i++ {
		r := int(e.reps[i]) + 1
		if r > cur {
			continue
		}
		b := cur - r
		if buf[cur] != buf[b] || buf[cur+1] != buf[b+1] {
			continue
		}
		l := matchLen(buf, b, cur, 2, avail)
		if l >= e.niceLen {
			e.mf.skip(l - 1)
			return uint32(i), l
		}
		if l > repLen {
			repIndex, repLen = i, l
		}
	}

	if lenMain >= e.niceLen {
		e.mf.skip(lenMain - 1)
		return e.matches[count-1].dist + numReps, lenMain
	}

	var backMain uint32
	if lenMain >= 2 {
		backMain = e.matches[count-1].dist
		for count > 1 && lenMain == e.matches[count-2].len+1 {
			if !changePair(e.matches[count-2].dist, backMain) {
				break
			}
			count--
			lenMain = e.matches[count-1].len
			backMain = e.matches[count-1].dist
		}
		if lenMain == 2 && backMain >= 0x80 {
			lenMain = 1
		}
	}

	if repLen >= 2 {
		if repLen+1 >= lenMain ||
			(repLen+2 >= lenMain && backMain > 1<<9) ||
			(repLen+3 >= lenMain && backMain > 1<<15) {
			e.mf.skip(repLen - 1)
			return uint32(repIndex), repLen
		}
	}

	if lenMain < 2 || avail <= 2 {
		return literalBack, 1
	}

	// Look one byte ahead: if a better match starts there, emit a literal.
	e.longestLen, e.matchCount = e.mf.find(e.matches[:])
	if e.longestLen >= 2 {
		newDist := e.matches[e.matchCount-1].dist
		if (e.longestLen >= lenMain && newDist < backMain) ||
			(e.longestLen == lenMain+1 && !changePair(backMain, newDist)) ||
			e.longestLen > lenMain+1 ||
			(e.longestLen+1 >= lenMain && lenMain >= 3 && changePair(newDist, backMain)) {
			e.readAhead = true
			return literalBack, 1
		}
	}

	next := cur + 1
	limit := max(2, lenMain-1)
	for i := 0; i < numReps; i++ {
		r := int(e.reps[i]) + 1
		if r > next {
			continue
		}
		if bytes.Equal(buf[next:next+limit], buf[next-r:next-r+limit]) {
			e.readAhead = true
			return literalBack, 1
		}
	}

	e.mf.skip(lenMain - 2)
	return backMain + numReps, lenMain
}

func (e *lzmaEncoder) encodeSymbol(cur int, back uint32, length int) {
	rc := &e.rc
	buf := e.mf.buf
	posState := uint32(cur) & posMask
	s := e.state

	if back == literalBack {
		rc.encodeBit(&e.isMatch[s][posState], 0)
		var prev byte
		if cur > 0 {
			prev = buf[cur-1]
		}
		litState := ((uint32(cur) & (1<<lp - 1)) << lc) + uint32(prev>>(8-lc))
		probs := e.literal[litState*0x300 : (litState+1)*0x300]
		sym := uint32(buf[cur]) | 0x100
		if s < 7 {
			for sym < 0x10000 {
				rc.encodeBit(&probs[sym>>8], (sym>>7)&1)
				sym <<= 1
			}
		} else {
			matchByte := uint32(buf[cur-int(e.reps[0])-1])
			offs := uint32(0x100)
			for sym < 0x10000 {
				matchByte <<= 1
				rc.encodeBit(&probs[offs+(matchByte&offs)+(sym>>8)], (sym>>7)&1)
				sym <<= 1
				offs &^= matchByte ^ sym
			}
		}
		e.state = stateLiteral(s)
		return
	}

	rc.encodeBit(&e.isMatch[s][posState], 1)

	if back < numReps {
		rc.encodeBit(&e.isRep[s], 1)
		if back == 0 {
			rc.encodeBit(&e.isRepG0[s], 0)
			if length == 1 {
				rc.encodeBit(&e.isRep0Long[s][posState], 0)
				e.state = stateShortRep(s)
				return
			}
			rc.encodeBit(&e.isRep0Long[s][posState], 1)
		} else {
			rc.encodeBit(&e.isRepG0[s], 1)
			d := e.reps[back]
			if back == 1 {
				rc.encodeBit(&e.isRepG1[s], 0)
			} else {
				rc.encodeBit(&e.isRepG1[s], 1)
				rc.encodeBit(&e.isRepG2[s], back-2)
				if back == 3 {
					e.reps[3] = e.reps[2]
				}
				e.reps[2] = e.reps[1]
			}
			e.reps[1] = e.reps[0]
			e.reps[0] = d
		}
		e.repLenEnc.encode(rc, uint32(length-matchLenMin), posState)
		e.state = stateRep(s)
		return
	}

	dist := back - numReps
	rc.encodeBit(&e.isRep[s], 0)
	e.lenEnc.encode(rc, uint32(length-matchLenMin), posState)
	lenState := min(length-matchLenMin, 3)
	slot := getPosSlot(dist)
	rc.encodeTree(e.posSlot[lenState][:], 6, slot)
	if slot >= 4 {
		footer := (slot >> 1) - 1
		base := (2 | slot&1) << footer
		reduced := dist - base
		if slot < endPosModelIndex {
			rc.encodeReverseTree(e.posEnc[base-slot:], footer, reduced)
		} else {
			rc.encodeDirect(reduced>>numAlignBits, footer-numAlignBits)
			rc.encodeReverseTree(e.align[:], numAlignBits, reduced&(1<<numAlignBits-1))
		}
	}
	e.reps[3], e.reps[2], e.reps[1], e.reps[0] = e.reps[2], e.reps[1], e.reps[0], dist
	e.state = stateMatch(s)
}

// encodeLZMA2 compresses data as a complete LZMA2 stream (starting with a
// dictionary reset and ending with the end marker) and appends it to out.
func (e *lzmaEncoder) encodeLZMA2(data []byte, out []byte) []byte {
	e.mf.reset(data)
	e.resetState()
	e.readAhead = false

	needDict, needProps, needState := true, true, true
	pos := 0
	for pos < len(data) {
		start := pos
		e.rc.reset(e.chunk[:0])
		for pos < len(data) && pos-start <= lzma2MaxUnc-matchLenMax &&
			e.rc.pending() <= lzma2MaxComp-chunkMargin {
			back, l := e.optimumFast()
			e.encodeSymbol(pos, back, l)
			pos += l
		}
		e.rc.flush()
		e.chunk = e.rc.out[:0]

		unc := pos - start
		comp := len(e.rc.out)
		hdr := 5
		if needProps {
			hdr = 6
		}
		if comp+hdr >= unc+3*((unc+lzma2MaxCopy-1)/lzma2MaxCopy) {
			// Incompressible: store it. The encoder state has moved on
			// past what the decoder will see, so reset it.
			for p := start; p < pos; {
				n := min(pos-p, lzma2MaxCopy)
				ctrl := byte(2)
				if needDict {
					ctrl = 1
					needDict = false
				}
				out = append(out, ctrl, byte((n-1)>>8), byte(n-1))
				out = append(out, data[p:p+n]...)
				p += n
			}
			e.resetState()
			needState = true
			continue
		}

		var reset byte
		switch {
		case needDict:
			reset = 3
		case needProps:
			reset = 2
		case needState:
			reset = 1
		}
		out = append(out,
			0x80|reset<<5|byte((unc-1)>>16),
			byte((unc-1)>>8), byte(unc-1),
			byte((comp-1)>>8), byte(comp-1))
		if reset >= 2 {
			out = append(out, propsByte)
		}
		out = append(out, e.rc.out...)
		needDict, needProps, needState = false, false, false
	}
	return append(out, 0x00)
}
