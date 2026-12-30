package xz

import (
	"encoding/binary"
	"math/bits"
)

const (
	matchLenMin = 2
	matchLenMax = 273

	hash2Size = 1 << 16
	hash3Bits = 16
	hash3Size = 1 << hash3Bits
)

type match struct {
	len  int
	dist uint32 // zero based: actual distance - 1
}

// matchFinder is a hash-chain match finder (2-, 3- and 4-byte hashes) that
// works on a whole block held in memory. Positions are stored as pos+1 so
// that zero means "empty".
type matchFinder struct {
	buf      []byte
	pos      int // next position to insert
	dictSize int
	depth    int
	niceLen  int

	hash2      []uint32
	hash3      []uint32
	hash4      []uint32
	hash4Shift uint32
	chain      []uint32
}

func newMatchFinder(dictSize, depth, niceLen int) *matchFinder {
	h4bits := bits.Len(uint(dictSize-1)) - 1
	h4bits = max(16, min(h4bits, 20))
	return &matchFinder{
		dictSize:   dictSize,
		depth:      depth,
		niceLen:    niceLen,
		hash2:      make([]uint32, hash2Size),
		hash3:      make([]uint32, hash3Size),
		hash4:      make([]uint32, 1<<h4bits),
		hash4Shift: uint32(32 - h4bits),
	}
}

func (mf *matchFinder) reset(buf []byte) {
	mf.buf = buf
	mf.pos = 0
	clear(mf.hash2)
	clear(mf.hash3)
	clear(mf.hash4)
	// The chain does not need clearing: it is only reached through the
	// hash heads, and every entry reachable from them is written while
	// encoding this block.
	if cap(mf.chain) < len(buf) {
		mf.chain = make([]uint32, len(buf))
	}
	mf.chain = mf.chain[:len(buf)]
}

func (mf *matchFinder) hashes(v uint32) (h2, h3, h4 uint32) {
	h2 = v & 0xFFFF
	h3 = ((v & 0xFFFFFF) * 2654435761) >> (32 - hash3Bits)
	h4 = (v * 2654435761) >> mf.hash4Shift
	return
}

// find inserts the current position, advances by one and stores the matches
// found there in m, in order of strictly increasing length. It returns the
// length of the longest match and the number of matches.
func (mf *matchFinder) find(m []match) (longest, count int) {
	cur := mf.pos
	buf := mf.buf
	mf.pos++
	avail := len(buf) - cur
	if avail < 4 {
		return 0, 0
	}
	limit := min(avail, matchLenMax)
	nice := min(mf.niceLen, limit)

	v := binary.LittleEndian.Uint32(buf[cur:])
	h2, h3, h4 := mf.hashes(v)
	c2 := int(mf.hash2[h2]) - 1
	c3 := int(mf.hash3[h3]) - 1
	c4 := mf.hash4[h4]
	mf.hash2[h2] = uint32(cur + 1)
	mf.hash3[h3] = uint32(cur + 1)
	mf.hash4[h4] = uint32(cur + 1)
	mf.chain[cur] = c4

	best := 1
	if c2 >= 0 && cur-c2 <= mf.dictSize {
		l := matchLen(buf, c2, cur, 2, limit)
		best = l
		m[count] = match{l, uint32(cur - c2 - 1)}
		count++
	}
	if c3 >= 0 && c3 != c2 && cur-c3 <= mf.dictSize &&
		buf[c3] == buf[cur] && buf[c3+1] == buf[cur+1] && buf[c3+2] == buf[cur+2] {
		if l := matchLen(buf, c3, cur, 3, limit); l > best {
			best = l
			m[count] = match{l, uint32(cur - c3 - 1)}
			count++
		}
	}
	if best >= nice {
		return best, count
	}

	cand := c4
	for d := mf.depth; cand != 0 && d > 0; d-- {
		p := int(cand) - 1
		if cur-p > mf.dictSize {
			break
		}
		if buf[p+best] == buf[cur+best] && buf[p] == buf[cur] {
			if l := matchLen(buf, p, cur, 0, limit); l > best {
				best = l
				m[count] = match{l, uint32(cur - p - 1)}
				count++
				if l >= nice {
					break
				}
			}
		}
		cand = mf.chain[p]
	}
	return best, count
}

// skip inserts n positions without searching for matches.
func (mf *matchFinder) skip(n int) {
	buf := mf.buf
	for ; n > 0; n-- {
		cur := mf.pos
		mf.pos++
		if len(buf)-cur < 4 {
			continue
		}
		h2, h3, h4 := mf.hashes(binary.LittleEndian.Uint32(buf[cur:]))
		mf.hash2[h2] = uint32(cur + 1)
		mf.hash3[h3] = uint32(cur + 1)
		mf.chain[cur] = mf.hash4[h4]
		mf.hash4[h4] = uint32(cur + 1)
	}
}

// matchLen returns the length of the common prefix of buf[a:] and buf[b:],
// a < b, given that the first l bytes are known to match, capped at limit.
func matchLen(buf []byte, a, b, l, limit int) int {
	for l+8 <= limit {
		x := binary.LittleEndian.Uint64(buf[a+l:]) ^ binary.LittleEndian.Uint64(buf[b+l:])
		if x != 0 {
			return l + bits.TrailingZeros64(x)>>3
		}
		l += 8
	}
	for l < limit && buf[a+l] == buf[b+l] {
		l++
	}
	return l
}
