# go-xz

Pure Go (standard library only) multi-threaded xz compressor and
streaming decompressor.

- `*xz.Writer` is an `io.WriteCloser` that wraps any `io.Writer`.
- Input is cut into fixed-size chunks; **each chunk becomes one independent
  xz block** (LZMA2), compressed on its own goroutine. Blocks are written in
  order.
- Block headers carry compressed/uncompressed sizes, so `xz -T0` can
  decompress the output in parallel.
- Checks: CRC32, CRC64 (default), SHA-256, none.

```go
w, err := xz.NewWriter(dst,
    xz.WithLevel(6),             // 0-9
    xz.WithBlockSize(4<<20),     // uncompressed bytes per block
    xz.WithWorkers(runtime.NumCPU()),
    xz.WithCheck(xz.CheckCRC64),
)
if err != nil { ... }
io.Copy(w, src)
err = w.Close() // writes index + footer; does not close dst
```

To decompress:

```go
r, err := xz.NewReader(src) // optionally xz.WithMaxDictSize(64<<20)
if err != nil { ... }
io.Copy(dst, r)
```

`*xz.Reader` is an `io.Reader` that handles any LZMA2 `.xz` file, including
concatenated streams, and verifies all checks. For untrusted input, use
`WithMaxDictSize` to bound memory and `io.LimitReader` to bound output.

`Flush()` ends the current block early and waits until all data so far has
reached `dst`.

Memory is roughly `workers × (2×blockSize + 4×blockSize + ~5 MiB)` plus
queued output blocks.

`cmd/goxz` is a small stdin→stdout CLI: `goxz -l 6 -T 8 < in > out.xz` to
compress (`-b` sets the block size in bytes), `goxz -d < in.xz > out` to
decompress.

## Benchmark

Compared with `xz` 5.8.1 on an Intel Core i9-13900HK (20 threads), Linux under
WSL2, Go 1.26.7. The input is the uncompressed Go 1.26.7 source tarball
(157.4 MB). Both tools use 20 threads and 4 MiB blocks.

| Level | goxz time | xz time | goxz speed | xz speed | goxz size | xz size |
|------:|----------:|--------:|-----------:|---------:|----------:|--------:|
| 0 |  0.80 s | 0.58 s | 198 MB/s | 270 MB/s | 29.8 MB (19.0%) | 30.4 MB (19.3%) |
| 3 |  1.71 s | 2.59 s |  92 MB/s |  61 MB/s | 26.9 MB (17.1%) | 26.6 MB (16.9%) |
| 6 |  4.02 s | 6.37 s |  39 MB/s |  25 MB/s | 26.4 MB (16.8%) | 24.2 MB (15.4%) |
| 9 | 11.23 s | 7.01 s |  14 MB/s |  22 MB/s | 26.2 MB (16.6%) | 24.2 MB (15.4%) |

Times are the median of 4 runs, alternating which tool goes first. Individual
runs varied by up to about 25% from the median, so treat small differences as
noise. Level 9 gains little here because the dictionary cannot exceed the
4 MiB block size.

To reproduce (needs `xz`, e.g. `apt install xz-utils`):

```sh
curl -fsSL https://dl.google.com/go/go1.26.7.src.tar.gz | gzip -dc > go.tar
go build ./cmd/goxz
time ./goxz -l 6 -T 20 < go.tar > goxz.xz
time xz -c -6 -T20 --block-size=4MiB < go.tar > xz.xz
```

## Notes

- The encoder uses liblzma's "fast" parser (greedy + one-byte lookahead) with
  a hash-chain match finder, with lc=3 lp=0 pb=2. Output is valid xz, but
  somewhat larger than `xz -6`, which uses the slower optimal parser.
- The dictionary is never larger than the block size.
- The reader runs on a single goroutine. It does not support the BCJ and delta
  filters or the legacy `.lzma` format.
