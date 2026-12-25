package pasivnix

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const (
	resultNonceSize   = 16
	resultNonceOffset = block - resultNonceSize
	maxResultSlots    = 16
	// Measured crossover: O_DIRECT PMEM-to-PMEM copy beats Weirwall + Pasiv
	// clone_range for outputs up to 2 MiB (~0.01-0.88 ms vs ~0.55 ms + weir RPC).
	copyThreshold = int64(2 << 20)
)

func stampResultNonce(f *os.File, nonce []byte) {
	if len(nonce) == 0 {
		return
	}
	require(len(nonce) == resultNonceSize, "invalid result nonce")
	put(f, resultNonceOffset, nonce)
}

func alignedBuf(n int) ([]byte, func()) {
	size := int(align(int64(n)))
	buf, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	check(err)
	return buf, func() { check(unix.Munmap(buf)) }
}

// Open a PMEM device with O_DIRECT so cross-VM reads and writes bypass the
// guest page cache. Fall back to buffered I/O on tmpfs in unit tests.
func openDirect(path string, flags int) (*os.File, bool) {
	f, err := os.OpenFile(path, flags|unix.O_DIRECT, 0)
	if err == nil {
		return f, true
	}
	if errors.Is(err, unix.EINVAL) {
		return must(os.OpenFile(path, flags, 0)), false
	}
	panic(err)
}

func directReadAt(f *os.File, off, n int64) []byte {
	require(off%block == 0 && n > 0 && n%block == 0, "unaligned direct read")
	buf, free := alignedBuf(int(n))
	defer free()
	for pos := int64(0); pos < n; {
		k, err := f.ReadAt(buf[pos:n], off+pos)
		check(err)
		pos += int64(k)
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out
}

func copyResultDirect(src *os.File, dstPath string, dstOffset, length int64) {
	dst, direct := openDirect(dstPath, os.O_RDWR)
	defer dst.Close()
	chunk := int(min(length, 1<<20))
	buf, free := alignedBuf(chunk)
	defer free()
	for pos := int64(0); pos < length; {
		n := int(min(int64(chunk), length-pos))
		for read := 0; read < n; {
			k, err := src.ReadAt(buf[read:n], pos+int64(read))
			check(err)
			read += k
		}
		for wrote := 0; wrote < n; {
			k, err := dst.WriteAt(buf[wrote:n], dstOffset+pos+int64(wrote))
			check(err)
			wrote += k
		}
		pos += int64(n)
	}
	if !direct {
		check(dst.Sync())
	}
}
