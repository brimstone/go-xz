package xz

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func needXZ(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("xz")
	if err != nil {
		t.Skip("xz binary not found")
	}
	return p
}

func compress(t *testing.T, data []byte, chunk int, opts ...Option) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := NewWriter(&out, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if chunk <= 0 {
		chunk = len(data) + 1
	}
	for p := data; len(p) > 0; {
		n := min(chunk, len(p))
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func xzDecompress(t *testing.T, xzPath string, comp []byte) []byte {
	t.Helper()
	cmd := exec.Command(xzPath, "-dc", "-T1")
	cmd.Stdin = bytes.NewReader(comp)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("xz -d failed: %v: %s", err, stderr.String())
	}
	return out.Bytes()
}

func testData() map[string][]byte {
	r := rand.New(rand.NewSource(1))
	random := make([]byte, 3<<20)
	r.Read(random)

	var text bytes.Buffer
	words := strings.Fields("the quick brown fox jumps over the lazy dog lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore magna aliqua")
	for text.Len() < 5<<20 {
		text.WriteString(words[r.Intn(len(words))])
		if r.Intn(12) == 0 {
			text.WriteString(".\n")
		} else {
			text.WriteByte(' ')
		}
	}

	mixed := make([]byte, 0, 4<<20)
	for len(mixed) < 4<<20 {
		switch r.Intn(4) {
		case 0:
			b := make([]byte, r.Intn(5000))
			r.Read(b)
			mixed = append(mixed, b...)
		case 1:
			mixed = append(mixed, bytes.Repeat([]byte{byte(r.Intn(256))}, r.Intn(3000))...)
		default:
			if len(mixed) > 0 {
				start := r.Intn(len(mixed))
				n := min(r.Intn(400), len(mixed)-start)
				mixed = append(mixed, mixed[start:start+n]...)
			}
		}
	}

	return map[string][]byte{
		"empty":  {},
		"one":    {'x'},
		"short":  []byte("hello, hello, hello world"),
		"zeros":  make([]byte, 5<<20),
		"random": random,
		"text":   text.Bytes(),
		"mixed":  mixed,
	}
}

func TestRoundTrip(t *testing.T) {
	xzPath := needXZ(t)
	data := testData()
	configs := []struct {
		name  string
		chunk int
		opts  []Option
	}{
		{"default", 0, nil},
		{"small-blocks", 7777, []Option{WithBlockSize(64 << 10)}},
		{"level0-crc32", 0, []Option{WithLevel(0), WithCheck(CheckCRC32), WithBlockSize(1 << 20)}},
		{"level9-sha256", 0, []Option{WithLevel(9), WithCheck(CheckSHA256), WithBlockSize(3 << 20)}},
		{"nocheck-1worker", 1 << 16, []Option{WithCheck(CheckNone), WithWorkers(1), WithBlockSize(256 << 10)}},
	}
	for _, c := range configs {
		for name, d := range data {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				comp := compress(t, d, c.chunk, c.opts...)
				got := xzDecompress(t, xzPath, comp)
				if !bytes.Equal(got, d) {
					t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(d))
				}
				if len(d) > 0 {
					t.Logf("%d -> %d (%.2f%%)", len(d), len(comp), 100*float64(len(comp))/float64(len(d)))
				}
			})
		}
	}
}

func TestBlocksListed(t *testing.T) {
	xzPath := needXZ(t)
	d := testData()["text"]
	bs := 1 << 20
	comp := compress(t, d, 0, WithBlockSize(bs))
	f := filepath.Join(t.TempDir(), "test.xz")
	if err := os.WriteFile(f, comp, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(xzPath, "--robot", "--list", "-vv", f).CombinedOutput()
	if err != nil {
		t.Fatalf("xz --list: %v: %s", err, out)
	}
	var blocks int
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "block\t") {
			blocks++
		}
	}
	want := (len(d) + bs - 1) / bs
	if blocks != want {
		t.Fatalf("got %d blocks, want %d\n%s", blocks, want, out)
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("boom")
	}
	f.n--
	return len(p), nil
}

func TestWriterError(t *testing.T) {
	w, err := NewWriter(&failWriter{n: 2}, WithBlockSize(MinBlockSize))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1<<20)
	rand.New(rand.NewSource(2)).Read(buf)
	_, werr := w.Write(buf)
	cerr := w.Close()
	if werr == nil && cerr == nil {
		t.Fatal("expected an error")
	}
}

// shortWriter accepts at most max bytes per call without reporting an error.
type shortWriter struct{ max int }

func (s shortWriter) Write(p []byte) (int, error) { return min(len(p), s.max), nil }

func TestShortWrite(t *testing.T) {
	// 5 truncates the stream header, 20 only the block that follows it.
	for _, limit := range []int{5, 20} {
		w, err := NewWriter(shortWriter{limit})
		if err != nil {
			t.Fatal(err)
		}
		// Write may or may not see the error yet; Close must report it.
		w.Write([]byte("hello, short writer"))
		if err := w.Close(); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("limit %d: Close = %v, want io.ErrShortWrite", limit, err)
		}
	}
}

func TestFlush(t *testing.T) {
	xzPath := needXZ(t)
	var out bytes.Buffer
	w, err := NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	for i := 0; i < 5; i++ {
		s := fmt.Sprintf("line %d\n", i)
		want.WriteString(s)
		w.Write([]byte(s))
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err != ErrClosed {
		t.Fatalf("write after close: %v", err)
	}
	if got := xzDecompress(t, xzPath, out.Bytes()); !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("got %q want %q", got, want.Bytes())
	}
}

func BenchmarkWriter(b *testing.B) {
	d := testData()["mixed"]
	b.SetBytes(int64(len(d)))
	for i := 0; i < b.N; i++ {
		w, _ := NewWriter(discard{}, WithBlockSize(1<<20))
		w.Write(d)
		w.Close()
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
