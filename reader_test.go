package xz

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"os/exec"
	"testing"
	"testing/iotest"
)

func decompress(comp []byte, opts ...ReaderOption) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(comp), opts...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func xzCompress(t testing.TB, data []byte, args ...string) []byte {
	t.Helper()
	p, err := exec.LookPath("xz")
	if err != nil {
		t.Skip("xz binary not found")
	}
	cmd := exec.Command(p, append([]string{"-c"}, args...)...)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("xz %v: %v", args, err)
	}
	return out
}

func checkReader(t *testing.T, comp, want []byte) {
	t.Helper()
	got, err := decompress(comp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("mismatch: got %d bytes, want %d", len(got), len(want))
	}
}

func TestReaderOwnOutput(t *testing.T) {
	for name, d := range testData() {
		for _, c := range []Check{CheckNone, CheckCRC32, CheckCRC64, CheckSHA256} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				checkReader(t, compress(t, d, 0, WithCheck(c), WithBlockSize(1<<20)), d)
			})
		}
	}
}

func TestReaderXZOutput(t *testing.T) {
	data := testData()
	for _, args := range [][]string{
		{"-0", "-T1"},
		{"-6", "-T1"},
		{"-6", "-T4", "--block-size=1MiB", "--check=sha256"},
		{"-1", "--check=crc32", "--block-list=1000,70000,0"},
		{"--check=none", "--lzma2=preset=1,dict=4KiB"}, // slides the window
		{"--lzma2=preset=3,lc=0,lp=4,pb=0"},
		{"--lzma2=preset=3,lc=4,lp=0,pb=4"},
		{"--lzma2=preset=3,lc=1,lp=2,pb=1"},
	} {
		for name, d := range data {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				checkReader(t, xzCompress(t, d, args...), d)
			})
		}
	}
}

func TestReaderInterface(t *testing.T) {
	d := testData()["mixed"][:100000]
	comp := compress(t, d, 0, WithBlockSize(30000))
	r, err := NewReader(iotest.OneByteReader(bytes.NewReader(comp)))
	if err != nil {
		t.Fatal(err)
	}
	if err := iotest.TestReader(r, d); err != nil {
		t.Fatal(err)
	}
}

func TestReaderConcatenated(t *testing.T) {
	a := compress(t, []byte("hello "), 0)
	b := compress(t, []byte("world"), 0, WithCheck(CheckSHA256))
	empty := compress(t, nil, 0)
	pad := make([]byte, 8)
	checkReader(t, bytes.Join([][]byte{a, pad, empty, b, pad}, nil), []byte("hello world"))

	for name, tail := range map[string][]byte{
		"bad padding": {0, 0, 0},
		"garbage":     []byte("garbage!"),
		"cut header":  a[:7],
	} {
		if got, err := decompress(append(a[:len(a):len(a)], tail...)); err == nil || string(got) != "hello " {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

// Data must be returned as soon as it is available, not when the next block
// or the end of the file has arrived.
func TestReaderStreaming(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	step := make(chan struct{})
	go func() {
		w, _ := NewWriter(pw)
		for range 3 {
			w.Write([]byte("ping"))
			w.Flush()
			<-step
		}
		w.Close()
		pw.Close()
	}()
	r, err := NewReader(pr)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	for range 3 {
		if _, err := io.ReadFull(r, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("got %q, %v", buf, err)
		}
		step <- struct{}{}
	}
	if n, err := r.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("got %d, %v, want EOF", n, err)
	}
}

func TestReaderDamaged(t *testing.T) {
	d := append(bytes.Repeat([]byte("damaged data "), 30), testData()["random"][:300]...)
	for _, c := range []Check{CheckCRC32, CheckCRC64, CheckSHA256} {
		comp := compress(t, d, 0, WithCheck(c))
		for i := range comp {
			for bit := range 8 {
				bad := bytes.Clone(comp)
				bad[i] ^= 1 << bit
				if _, err := decompress(bad); err == nil {
					t.Fatalf("check %d: flipping bit %d of byte %d went unnoticed", c, bit, i)
				}
			}
			if _, err := decompress(comp[:i]); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated to %d bytes: %v", i, err)
			}
		}
	}
}

func TestReaderErrors(t *testing.T) {
	d := []byte("hello, hello, hello")
	if _, err := decompress([]byte("plain text, not xz")); err != ErrFormat {
		t.Errorf("not xz: %v", err)
	}
	boom := errors.New("boom")
	comp := compress(t, d, 0)
	r, err := NewReader(io.MultiReader(bytes.NewReader(comp[:30]), iotest.ErrReader(boom)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); err != boom {
		t.Errorf("source error: %v", err)
	}

	big := compress(t, d, 0, WithBlockSize(1<<20))
	if _, err := decompress(big, WithMaxDictSize(1<<20-1)); !errors.Is(err, ErrDictSize) {
		t.Errorf("dictionary limit: %v", err)
	}
	if _, err := decompress(big, WithMaxDictSize(1<<20)); err != nil {
		t.Errorf("dictionary at limit: %v", err)
	}
	if _, err := decompress(xzCompress(t, d, "--delta", "--lzma2")); !errors.Is(err, ErrUnsupported) {
		t.Errorf("delta filter: %v", err)
	}
}

// FuzzLZMA2 feeds raw LZMA2 data to the decoder, since mutations of a whole
// file would rarely get past the header checksums.
func FuzzLZMA2(f *testing.F) {
	mixed := testData()["mixed"][:20000]
	for _, d := range [][]byte{nil, []byte("hello, hello"), mixed, make([]byte, 5000)} {
		e := newLZMAEncoder(params{dictSize: 4096, niceLen: 32, depth: 8})
		f.Add(e.encodeLZMA2(d, nil))
	}
	var d lzma2Decoder // reused, as Reader does between blocks
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := d.startBlock(4096); err != nil {
			t.Fatal(err)
		}
		r := bytes.NewReader(data)
		const maxOut = 64 << 10 // keeps each run fast
		for total := uint64(0); total < maxOut; {
			done, err := d.next(r, maxOut-total)
			if done || err != nil {
				return
			}
			total += uint64(len(d.win) - d.out)
			d.out = len(d.win)
		}
	})
}

func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte("hello, hello, hello"), 3)
	f.Fuzz(func(t *testing.T, d []byte, level int) {
		comp := compress(t, d, 0, WithLevel(int(uint(level)%10)), WithBlockSize(MinBlockSize), WithWorkers(2))
		checkReader(t, comp, d)
	})
}

func BenchmarkReader(b *testing.B) {
	text := testData()["text"]
	random := make([]byte, 1<<20)
	rand.New(rand.NewSource(3)).Read(random)
	for name, d := range map[string][]byte{"text": text, "random": random} {
		var buf bytes.Buffer
		w, _ := NewWriter(&buf)
		w.Write(d)
		w.Close()
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(d)))
			for range b.N {
				r, err := NewReader(bytes.NewReader(buf.Bytes()))
				if err != nil {
					b.Fatal(err)
				}
				if _, err := io.Copy(discard{}, r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
