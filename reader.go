package xz

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
)

var (
	// ErrFormat is returned when the input is not an xz file.
	ErrFormat = errors.New("xz: not an xz file")
	// ErrCorrupt is returned when the input is damaged.
	ErrCorrupt = errors.New("xz: corrupt input")
	// ErrChecksum is returned when decompressed data does not match its
	// integrity check.
	ErrChecksum = errors.New("xz: checksum mismatch")
	// ErrUnsupported is returned for valid xz features this package does
	// not implement, such as filters other than LZMA2.
	ErrUnsupported = errors.New("xz: unsupported feature")
	// ErrDictSize is returned when a block needs a larger dictionary than
	// WithMaxDictSize allows.
	ErrDictSize = errors.New("xz: dictionary size exceeds limit")
)

func corrupt(msg string) error { return fmt.Errorf("%w: %s", ErrCorrupt, msg) }

// readFull is io.ReadFull, except that running out of input is always
// io.ErrUnexpectedEOF.
func readFull(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// ReaderOption configures a Reader.
type ReaderOption func(*Reader) error

// WithMaxDictSize makes the Reader fail with ErrDictSize on blocks whose
// dictionary is larger than n bytes. This bounds memory use, which is at most
// about 1.5 times the dictionary size, or the dictionary size plus a few MiB
// for small dictionaries, and briefly up to twice that while the buffer
// grows. By default there is no limit. The xz command's largest preset uses 64 MiB.
func WithMaxDictSize(n int) ReaderOption {
	return func(r *Reader) error {
		if n < 4096 {
			return fmt.Errorf("xz: invalid maximum dictionary size %d", n)
		}
		r.maxDict = uint64(n)
		return nil
	}
}

// countReader counts the bytes read through it.
type countReader struct {
	r *bufio.Reader
	n uint64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

// Reader decompresses an xz file. Concatenated streams are read as one, like
// the xz command does, so input is consumed until the underlying reader
// returns io.EOF. It is not safe for concurrent use by multiple goroutines.
//
// Data is returned before the integrity check of its block has been seen;
// only an io.EOF from Read means that everything was verified.
type Reader struct {
	in      countReader
	dec     lzma2Decoder
	maxDict uint64
	err     error

	check Check // of the current stream
	index indexHash

	inBlock   bool
	sum       hash.Hash // nil for CheckNone
	hdrSize   uint64
	compStart uint64 // in.n at the start of the compressed data
	wantComp  uint64 // from the block header, or sizeUnknown
	wantUnc   uint64
	unc       uint64
}

const (
	sizeUnknown = math.MaxUint64
	maxVLI      = math.MaxInt64
)

// NewReader returns a Reader that decompresses r. It reads the stream header
// and fails if r does not contain xz data. It may read more from r than
// needed.
func NewReader(r io.Reader, opts ...ReaderOption) (*Reader, error) {
	x := &Reader{in: countReader{r: bufio.NewReader(r)}, maxDict: math.MaxUint64}
	for _, o := range opts {
		if err := o(x); err != nil {
			return nil, err
		}
	}
	var h [12]byte
	n, err := io.ReadFull(&x.in, h[:])
	if m := min(n, len(headerMagic)); !bytes.Equal(h[:m], headerMagic[:m]) {
		return nil, ErrFormat
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, err
	}
	if err := x.startStream(h[:]); err != nil {
		return nil, err
	}
	return x, nil
}

// Read decompresses into p.
func (x *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	d := &x.dec
	for d.out == len(d.win) {
		if x.err != nil {
			return 0, x.err
		}
		x.err = x.advance()
	}
	n := copy(p, d.win[d.out:])
	d.out += n
	return n, nil
}

// advance processes the next piece of input: one LZMA2 chunk or one part of
// the container.
func (x *Reader) advance() error {
	if !x.inBlock {
		return x.nextBlock()
	}
	d := &x.dec
	maxUnc := uint64(maxVLI)
	if x.wantUnc != sizeUnknown {
		maxUnc = x.wantUnc
	}
	done, err := d.next(&x.in, maxUnc-x.unc)
	if err != nil {
		return err
	}
	if x.wantComp != sizeUnknown && x.in.n-x.compStart > x.wantComp {
		// Do not hand out data that lies outside the block.
		d.out = len(d.win)
		return corrupt("block larger than its header says")
	}
	if done {
		return x.endBlock()
	}
	x.unc += uint64(len(d.win) - d.out)
	if x.sum != nil {
		x.sum.Write(d.win[d.out:])
	}
	return nil
}

func (x *Reader) startStream(h []byte) error {
	if !bytes.Equal(h[:6], headerMagic) {
		return corrupt("invalid stream header")
	}
	if crc32.ChecksumIEEE(h[6:8]) != binary.LittleEndian.Uint32(h[8:]) {
		return corrupt("stream header CRC mismatch")
	}
	x.check = Check(h[7])
	if h[6] != 0 || !x.check.valid() {
		return fmt.Errorf("%w: stream flags %#x", ErrUnsupported, h[6:8])
	}
	x.sum = x.check.newHash()
	x.index = newIndexHash()
	return nil
}

// nextBlock reads a block header, or the rest of the stream if there are no
// more blocks.
func (x *Reader) nextBlock() error {
	var buf [1024]byte
	if err := readFull(&x.in, buf[:1]); err != nil {
		return err
	}
	if buf[0] == 0 {
		return x.endStream()
	}
	h := buf[:(int(buf[0])+1)*4]
	if err := readFull(&x.in, h[1:]); err != nil {
		return err
	}
	body := h[:len(h)-4]
	if crc32.ChecksumIEEE(body) != binary.LittleEndian.Uint32(h[len(body):]) {
		return corrupt("block header CRC mismatch")
	}
	flags := body[1]
	if flags&0x3C != 0 {
		return fmt.Errorf("%w: block flags %#x", ErrUnsupported, flags)
	}
	br := bytes.NewReader(body[2:])
	x.wantComp, x.wantUnc = sizeUnknown, sizeUnknown
	var err error
	if flags&0x40 != 0 {
		if x.wantComp, err = readVLI(br); err != nil || x.wantComp == 0 {
			return corrupt("invalid block header")
		}
	}
	if flags&0x80 != 0 {
		if x.wantUnc, err = readVLI(br); err != nil {
			return corrupt("invalid block header")
		}
	}
	id, err := readVLI(br)
	if err != nil {
		return corrupt("invalid block header")
	}
	if flags&3 != 0 || id != filterLZMA2 {
		return fmt.Errorf("%w: filter other than LZMA2", ErrUnsupported)
	}
	propSize, err := readVLI(br)
	if err != nil || propSize != 1 {
		return corrupt("invalid LZMA2 filter properties")
	}
	dictByte, err := br.ReadByte()
	if err != nil || dictByte > 40 {
		return corrupt("invalid LZMA2 filter properties")
	}
	for br.Len() > 0 {
		if b, _ := br.ReadByte(); b != 0 {
			return fmt.Errorf("%w: block header padding", ErrUnsupported)
		}
	}

	dictSize := dictSizeFromByte(dictByte)
	if dictSize > x.maxDict {
		return fmt.Errorf("%w: block needs %d bytes", ErrDictSize, dictSize)
	}
	if err := x.dec.startBlock(dictSize); err != nil {
		return err
	}
	if x.sum != nil {
		x.sum.Reset()
	}
	x.hdrSize = uint64(len(h))
	x.compStart = x.in.n
	x.unc = 0
	x.inBlock = true
	return nil
}

func (x *Reader) endBlock() error {
	comp := x.in.n - x.compStart
	if x.wantComp != sizeUnknown && x.wantComp != comp ||
		x.wantUnc != sizeUnknown && x.wantUnc != x.unc {
		return corrupt("block size does not match its header")
	}
	if err := x.padding(comp); err != nil {
		return err
	}
	if x.sum != nil {
		var want [sha256.Size]byte
		w := want[:x.check.size()]
		if err := readFull(&x.in, w); err != nil {
			return err
		}
		got := x.sum.Sum(nil)
		if x.check != CheckSHA256 {
			reverse(got) // CRCs are stored little endian
		}
		if !bytes.Equal(got, w) {
			return ErrChecksum
		}
	}
	x.index.add(x.hdrSize+comp+uint64(x.check.size()), x.unc)
	x.inBlock = false
	return nil
}

// padding reads the zero bytes that pad n to a multiple of four.
func (x *Reader) padding(n uint64) error {
	var pad [3]byte
	p := pad[:-n&3]
	if err := readFull(&x.in, p); err != nil {
		return err
	}
	if pad != [3]byte{} {
		return corrupt("nonzero padding")
	}
	return nil
}

// crcByteReader reads single bytes and keeps their CRC32.
type crcByteReader struct {
	in  *countReader
	crc uint32
	b   [1]byte
}

func (c *crcByteReader) ReadByte() (byte, error) {
	if err := readFull(c.in, c.b[:]); err != nil {
		return 0, err
	}
	c.crc = crc32.Update(c.crc, crc32.IEEETable, c.b[:])
	return c.b[0], nil
}

// endStream checks the index, whose first byte has been read already, and the
// footer. Then it looks for another stream.
func (x *Reader) endStream() error {
	start := x.in.n - 1
	cr := &crcByteReader{in: &x.in, crc: crc32.ChecksumIEEE([]byte{0})}
	count, err := readVLI(cr)
	if err != nil {
		return err
	}
	if count != x.index.count {
		return corrupt("index does not match the blocks")
	}
	got := newIndexHash()
	for range count {
		unpadded, err := readVLI(cr)
		if err != nil {
			return err
		}
		unc, err := readVLI(cr)
		if err != nil {
			return err
		}
		got.add(unpadded, unc)
	}
	if !got.equal(x.index) {
		return corrupt("index does not match the blocks")
	}
	for (x.in.n-start)%4 != 0 {
		b, err := cr.ReadByte()
		if err != nil {
			return err
		}
		if b != 0 {
			return corrupt("nonzero padding")
		}
	}
	var buf [16]byte // index CRC32 and stream footer
	if err := readFull(&x.in, buf[:4]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(buf[:]) != cr.crc {
		return corrupt("index CRC mismatch")
	}
	indexSize := x.in.n - start

	f := buf[4:]
	if err := readFull(&x.in, f); err != nil {
		return err
	}
	if !bytes.Equal(f[10:], footerMagic) ||
		crc32.ChecksumIEEE(f[4:10]) != binary.LittleEndian.Uint32(f) ||
		(uint64(binary.LittleEndian.Uint32(f[4:]))+1)*4 != indexSize ||
		f[8] != 0 || f[9] != byte(x.check) {
		return corrupt("invalid stream footer")
	}
	return x.nextStream()
}

// nextStream skips stream padding and starts the following stream. It returns
// io.EOF if there is none.
func (x *Reader) nextStream() error {
	var h [12]byte
	for {
		n, err := io.ReadFull(&x.in, h[:4])
		if n == 0 && err == io.EOF {
			return io.EOF
		}
		if err != nil {
			return err
		}
		if h != [12]byte{} {
			break
		}
	}
	// Recognize trailing garbage before asking for more input.
	if !bytes.Equal(h[:4], headerMagic[:4]) {
		return corrupt("trailing data after stream")
	}
	if err := readFull(&x.in, h[4:]); err != nil {
		return err
	}
	return x.startStream(h[:])
}

// readVLI reads a variable-length integer. Errors from r are returned as is.
func readVLI(r io.ByteReader) (uint64, error) {
	var v uint64
	for i := uint(0); i < 9; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b&0x7F) << (7 * i)
		if b < 0x80 {
			if b == 0 && i > 0 {
				break // not the shortest encoding
			}
			return v, nil
		}
	}
	return 0, corrupt("invalid variable-length integer")
}

func reverse(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

// indexHash summarizes a list of index records in constant space, so that
// the blocks can be compared to the index without storing them all.
type indexHash struct {
	count uint64
	h     hash.Hash
}

func newIndexHash() indexHash { return indexHash{h: sha256.New()} }

func (ih *indexHash) add(unpadded, uncompressed uint64) {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:], unpadded)
	binary.LittleEndian.PutUint64(b[8:], uncompressed)
	ih.h.Write(b[:])
	ih.count++
}

func (ih indexHash) equal(o indexHash) bool {
	return ih.count == o.count && bytes.Equal(ih.h.Sum(nil), o.h.Sum(nil))
}
