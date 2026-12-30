package xz

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"hash/crc64"
)

// xz container format (https://tukaani.org/xz/xz-file-format.txt).

var (
	headerMagic = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
	footerMagic = []byte{'Y', 'Z'}
	crc64Table  = crc64.MakeTable(crc64.ECMA)
)

const (
	filterLZMA2 = 0x21
	// maxBlockHeader is an upper bound on the block header size we write.
	maxBlockHeader = 32
)

// Check is the integrity check stored after each block.
type Check byte

const (
	CheckNone   Check = 0x00
	CheckCRC32  Check = 0x01
	CheckCRC64  Check = 0x04
	CheckSHA256 Check = 0x0A
)

func (c Check) size() int {
	switch c {
	case CheckCRC32:
		return 4
	case CheckCRC64:
		return 8
	case CheckSHA256:
		return 32
	}
	return 0
}

func (c Check) valid() bool {
	switch c {
	case CheckNone, CheckCRC32, CheckCRC64, CheckSHA256:
		return true
	}
	return false
}

func (c Check) appendSum(out, data []byte) []byte {
	switch c {
	case CheckCRC32:
		return binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(data))
	case CheckCRC64:
		return binary.LittleEndian.AppendUint64(out, crc64.Checksum(data, crc64Table))
	case CheckSHA256:
		var h hash.Hash = sha256.New()
		h.Write(data)
		return h.Sum(out)
	}
	return out
}

// newHash returns a hash computing the check, or nil for CheckNone.
func (c Check) newHash() hash.Hash {
	switch c {
	case CheckCRC32:
		return crc32.NewIEEE()
	case CheckCRC64:
		return crc64.New(crc64Table)
	case CheckSHA256:
		return sha256.New()
	}
	return nil
}

func appendVLI(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendCRC32(b []byte, from int) []byte {
	return binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(b[from:]))
}

func streamHeader(c Check) []byte {
	b := append([]byte{}, headerMagic...)
	b = append(b, 0x00, byte(c))
	return appendCRC32(b, len(headerMagic))
}

// dictSizeByte returns the LZMA2 dictionary size property for the smallest
// encodable size that is >= size.
func dictSizeByte(size int) byte {
	for b := 0; b < 40; b++ {
		if dictSizeFromByte(byte(b)) >= uint64(size) {
			return byte(b)
		}
	}
	return 40
}

func dictSizeFromByte(b byte) uint64 {
	if b >= 40 {
		return 0xFFFFFFFF
	}
	return (2 | uint64(b&1)) << (b/2 + 11)
}

func appendBlockHeader(b []byte, compSize, uncSize int, dictByte byte) []byte {
	start := len(b)
	b = append(b, 0, 0xC0) // size placeholder; flags: 1 filter, both sizes present
	b = appendVLI(b, uint64(compSize))
	b = appendVLI(b, uint64(uncSize))
	b = append(b, filterLZMA2, 1, dictByte)
	for (len(b)-start)%4 != 0 {
		b = append(b, 0)
	}
	b[start] = byte((len(b)-start+4)/4 - 1)
	return appendCRC32(b, start)
}

type indexRecord struct {
	unpadded     int64
	uncompressed int64
}

func streamTail(c Check, records []indexRecord) []byte {
	b := []byte{0x00}
	b = appendVLI(b, uint64(len(records)))
	for _, r := range records {
		b = appendVLI(b, uint64(r.unpadded))
		b = appendVLI(b, uint64(r.uncompressed))
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = appendCRC32(b, 0)
	indexSize := len(b)

	footer := len(b)
	b = append(b, 0, 0, 0, 0) // CRC32 placeholder
	b = binary.LittleEndian.AppendUint32(b, uint32(indexSize/4-1))
	b = append(b, 0x00, byte(c))
	binary.LittleEndian.PutUint32(b[footer:], crc32.ChecksumIEEE(b[footer+4:]))
	return append(b, footerMagic...)
}
