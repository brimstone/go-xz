// Package xz implements a pure Go, multi-threaded xz compressor and a
// streaming decompressor.
//
// The Writer splits its input into fixed-size chunks and compresses each
// chunk as one independent xz block (LZMA2) on its own goroutine, so up to
// Workers blocks are compressed at once. Blocks are written to the
// underlying io.Writer in input order. Every block header records its
// compressed and uncompressed size, so the output can also be decompressed
// in parallel by tools that support it (for example xz -T0).
package xz

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
)

const (
	// DefaultBlockSize is the default amount of uncompressed data per block.
	DefaultBlockSize = 4 << 20
	// DefaultLevel is the default compression level.
	DefaultLevel = 6
	// MinBlockSize is the smallest allowed block size.
	MinBlockSize = 4 << 10
)

// ErrClosed is returned when writing to a closed Writer.
var ErrClosed = errors.New("xz: writer is closed")

type params struct {
	dictSize int
	niceLen  int
	depth    int
}

var levels = [10]params{
	0: {256 << 10, 16, 4},
	1: {1 << 20, 32, 8},
	2: {2 << 20, 48, 16},
	3: {4 << 20, 64, 24},
	4: {4 << 20, 64, 48},
	5: {8 << 20, 96, 64},
	6: {8 << 20, 128, 96},
	7: {16 << 20, 192, 128},
	8: {32 << 20, 273, 256},
	9: {64 << 20, 273, 512},
}

type config struct {
	level     int
	dictSize  int
	blockSize int
	workers   int
	check     Check
}

// Option configures a Writer.
type Option func(*config) error

// WithLevel sets the compression level, 0 (fastest) to 9 (best).
func WithLevel(level int) Option {
	return func(c *config) error {
		if level < 0 || level > 9 {
			return fmt.Errorf("xz: invalid level %d", level)
		}
		c.level = level
		return nil
	}
}

// WithBlockSize sets the amount of uncompressed data put in each block.
// Larger blocks compress better; smaller blocks give more parallelism and
// use less memory.
func WithBlockSize(n int) Option {
	return func(c *config) error {
		if n < MinBlockSize {
			return fmt.Errorf("xz: block size %d below minimum %d", n, MinBlockSize)
		}
		c.blockSize = n
		return nil
	}
}

// WithDictSize overrides the dictionary size implied by the level. The
// dictionary is never larger than the block size.
func WithDictSize(n int) Option {
	return func(c *config) error {
		if n < 4096 || n > 1<<30 {
			return fmt.Errorf("xz: invalid dictionary size %d", n)
		}
		c.dictSize = n
		return nil
	}
}

// WithWorkers sets how many blocks are compressed concurrently. The default
// is runtime.NumCPU().
func WithWorkers(n int) Option {
	return func(c *config) error {
		if n < 1 {
			return fmt.Errorf("xz: invalid worker count %d", n)
		}
		c.workers = n
		return nil
	}
}

// WithCheck sets the integrity check. The default is CheckCRC64.
func WithCheck(check Check) Option {
	return func(c *config) error {
		if !check.valid() {
			return fmt.Errorf("xz: unsupported check type %#x", byte(check))
		}
		c.check = check
		return nil
	}
}

type blockResult struct {
	buf    *[]byte // backing buffer, returned to the pool after writing
	data   []byte  // the encoded block
	record indexRecord
}

type job struct {
	res   chan blockResult
	flush chan struct{} // non-nil for a flush marker
}

// Writer compresses data written to it and writes the xz stream to an
// underlying io.Writer. It is not safe for concurrent use by multiple
// goroutines. Close must be called to finish the stream.
type Writer struct {
	w     io.Writer
	cfg   config
	p     params
	dictB byte

	buf     *[]byte // current block being filled
	queue   chan *job
	done    chan struct{}
	free    chan *lzmaEncoder
	nEnc    int
	inPool  sync.Pool
	outPool sync.Pool

	errMu   sync.Mutex
	err     error
	records []indexRecord // owned by the output goroutine until done
	closed  bool
}

// NewWriter returns a Writer that writes an xz stream to w.
func NewWriter(w io.Writer, opts ...Option) (*Writer, error) {
	cfg := config{
		level:     DefaultLevel,
		blockSize: DefaultBlockSize,
		workers:   runtime.NumCPU(),
		check:     CheckCRC64,
	}
	for _, o := range opts {
		if err := o(&cfg); err != nil {
			return nil, err
		}
	}
	p := levels[cfg.level]
	if cfg.dictSize != 0 {
		p.dictSize = cfg.dictSize
	}
	p.dictSize = max(4096, min(p.dictSize, cfg.blockSize))

	xw := &Writer{
		w:     w,
		cfg:   cfg,
		p:     p,
		dictB: dictSizeByte(p.dictSize),
		queue: make(chan *job, cfg.workers),
		done:  make(chan struct{}),
		free:  make(chan *lzmaEncoder, cfg.workers),
	}
	bs := cfg.blockSize
	xw.inPool.New = func() any { b := make([]byte, 0, bs); return &b }
	xw.outPool.New = func() any { b := make([]byte, 0, bs+bs/16+1024); return &b }
	go xw.output()
	return xw, nil
}

func (w *Writer) setErr(err error) {
	w.errMu.Lock()
	if w.err == nil {
		w.err = err
	}
	w.errMu.Unlock()
}

func (w *Writer) getErr() error {
	w.errMu.Lock()
	defer w.errMu.Unlock()
	return w.err
}

// Write compresses p. Data is buffered until a full block is available, at
// which point the block is handed to a worker.
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, ErrClosed
	}
	if err := w.getErr(); err != nil {
		return 0, err
	}
	n := 0
	for len(p) > 0 {
		if w.buf == nil {
			w.buf = w.inPool.Get().(*[]byte)
			*w.buf = (*w.buf)[:0]
		}
		b := *w.buf
		k := min(len(p), w.cfg.blockSize-len(b))
		*w.buf = append(b, p[:k]...)
		p = p[k:]
		n += k
		if len(*w.buf) == w.cfg.blockSize {
			w.submit()
			if err := w.getErr(); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// submit hands the current block to a worker.
func (w *Writer) submit() {
	in := w.buf
	w.buf = nil
	if in == nil || len(*in) == 0 {
		if in != nil {
			w.inPool.Put(in)
		}
		return
	}
	var enc *lzmaEncoder
	select {
	case enc = <-w.free:
	default:
		if w.nEnc < w.cfg.workers {
			w.nEnc++
			enc = newLZMAEncoder(w.p)
		} else {
			enc = <-w.free
		}
	}
	j := &job{res: make(chan blockResult, 1)}
	w.queue <- j
	go func() {
		out := w.outPool.Get().(*[]byte)
		full, start, rec := w.compressBlock(enc, *in, (*out)[:0])
		w.free <- enc
		*out = full[:0]
		w.inPool.Put(in)
		j.res <- blockResult{buf: out, data: full[start:], record: rec}
	}()
}

// compressBlock encodes data as one complete xz block appended to out. The
// block is full[start:].
func (w *Writer) compressBlock(enc *lzmaEncoder, data, out []byte) (full []byte, start int, rec indexRecord) {
	// Leave room in front for the header, which needs the compressed size.
	out = append(out, make([]byte, maxBlockHeader)...)
	out = enc.encodeLZMA2(data, out)
	comp := len(out) - maxBlockHeader

	var hdr [maxBlockHeader]byte
	h := appendBlockHeader(hdr[:0], comp, len(data), w.dictB)
	start = maxBlockHeader - len(h)
	copy(out[start:], h)
	for (len(out)-start)%4 != 0 {
		out = append(out, 0)
	}
	out = w.cfg.check.appendSum(out, data)
	rec = indexRecord{
		unpadded:     int64(len(h) + comp + w.cfg.check.size()),
		uncompressed: int64(len(data)),
	}
	return out, start, rec
}

// writeOut writes b to the underlying writer, reporting a short write as an
// error even if the writer does not.
func (w *Writer) writeOut(b []byte) error {
	n, err := w.w.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}

// output writes the stream header and then each block in order.
func (w *Writer) output() {
	defer close(w.done)
	if err := w.writeOut(streamHeader(w.cfg.check)); err != nil {
		w.setErr(err)
	}
	for j := range w.queue {
		if j.flush != nil {
			close(j.flush)
			continue
		}
		r := <-j.res
		if w.getErr() == nil {
			if err := w.writeOut(r.data); err != nil {
				w.setErr(err)
			} else {
				w.records = append(w.records, r.record)
			}
		}
		w.outPool.Put(r.buf)
	}
}

// Flush compresses any buffered data as a (possibly short) block and waits
// until everything written so far has been passed to the underlying writer.
// Flushing often hurts compression, since each flush ends a block.
func (w *Writer) Flush() error {
	if w.closed {
		return ErrClosed
	}
	w.submit()
	j := &job{flush: make(chan struct{})}
	w.queue <- j
	<-j.flush
	return w.getErr()
}

// Close compresses any remaining data, waits for all blocks and writes the
// stream index and footer. It does not close the underlying writer.
func (w *Writer) Close() error {
	if w.closed {
		return w.getErr()
	}
	w.closed = true
	w.submit()
	close(w.queue)
	<-w.done
	if err := w.getErr(); err != nil {
		return err
	}
	if err := w.writeOut(streamTail(w.cfg.check, w.records)); err != nil {
		w.setErr(err)
		return err
	}
	return nil
}
