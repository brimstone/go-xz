// Command goxz compresses stdin to stdout in xz format using all CPUs. With
// -d it decompresses instead.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	xz "github.com/brimstone/go-xz"
)

func decompress(dst io.Writer, src io.Reader) error {
	r, err := xz.NewReader(src)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, r)
	return err
}

func main() {
	dec := flag.Bool("d", false, "decompress (ignores -l, -b and -T)")
	level := flag.Int("l", xz.DefaultLevel, "compression level 0-9")
	block := flag.Int("b", xz.DefaultBlockSize, "block size in bytes")
	workers := flag.Int("T", runtime.NumCPU(), "number of worker goroutines")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "goxz: unexpected argument %q (reads stdin, writes stdout)\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}

	if *dec {
		if err := decompress(os.Stdout, os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	w, err := xz.NewWriter(os.Stdout,
		xz.WithLevel(*level), xz.WithBlockSize(*block), xz.WithWorkers(*workers))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if _, err := io.Copy(w, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := w.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
