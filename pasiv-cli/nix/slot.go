package pasivnix

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	slotStep       = int64(2 << 20)
	controlBytes   = int64(2 << 20)
	maxResultSlots = 16
	// Measured crossover: O_DIRECT PMEM-to-PMEM copy beats Weirwall + Pasiv
	// clone_range for outputs up to 2 MiB (~0.01-0.88 ms vs ~0.55 ms + weir RPC).
	copyThreshold = int64(2 << 20)

	statusMagic = "PNSTAT01"
	jobMagic    = "PNJOB001"

	statusPending uint64 = 0
	statusDone    uint64 = 1
	statusError   uint64 = 2

	statusOff  = int64(0)
	jobOff     = int64(block)
	maxJobArea = int64(128 * block) // 512 KiB
	logHdrOff  = int64(129 * block)
	logBufOff  = int64(130 * block)
	logCap     = int64(1 << 20) // 1 MiB

	gateSize   = int64(2 << 20)
	gateTarget = gateSize - 2*block
)

func slotSize(base int64, slot int) int64 {
	return base + int64(slot)*slotStep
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

func directWriteAt(f *os.File, off int64, data []byte) {
	require(off%block == 0 && len(data) > 0 && int64(len(data))%block == 0, "unaligned direct write")
	buf, free := alignedBuf(len(data))
	defer free()
	copy(buf, data)
	for pos := 0; pos < len(data); {
		k, err := f.WriteAt(buf[pos:len(data)], off+int64(pos))
		check(err)
		pos += k
	}
}

func controlBase(f *os.File) int64 {
	size := must(f.Seek(0, io.SeekEnd))
	require(size >= controlBytes+2*block && size%block == 0, "result PMEM too small")
	return size - controlBytes
}

func writeJobSlot(f *os.File, ctrlBase int64, seq uint64, job Job) {
	payload := jsonBytes(job)
	require(int64(24+len(payload)) <= maxJobArea, "encoded job too large")
	jobPages := make([]byte, align(int64(24+len(payload))))
	copy(jobPages[0:8], jobMagic)
	le.PutUint64(jobPages[8:16], seq)
	le.PutUint64(jobPages[16:24], uint64(len(payload)))
	copy(jobPages[24:], payload)
	directWriteAt(f, ctrlBase+jobOff, jobPages)

	logHdr := make([]byte, block)
	le.PutUint64(logHdr[0:8], seq)
	directWriteAt(f, ctrlBase+logHdrOff, logHdr)

	stat := make([]byte, block)
	copy(stat[0:8], statusMagic)
	le.PutUint64(stat[8:16], seq)
	le.PutUint64(stat[16:24], statusPending)
	directWriteAt(f, ctrlBase+statusOff, stat)
}

func readJobSlot(f *os.File, ctrlBase int64) (uint64, Job) {
	head := directReadAt(f, ctrlBase+jobOff, block)
	require(string(head[0:8]) == jobMagic, "missing job magic")
	seq := le.Uint64(head[8:16])
	n := int64(le.Uint64(head[16:24]))
	require(seq != 0 && n > 0 && 24+n <= maxJobArea, "invalid job length")
	var raw []byte
	if 24+n <= block {
		raw = head[24 : 24+n]
	} else {
		all := directReadAt(f, ctrlBase+jobOff, align(24+n))
		raw = all[24 : 24+n]
	}
	var job Job
	check(json.Unmarshal(raw, &job))
	return seq, job
}

func writeStatusSlot(f *os.File, ctrlBase int64, seq, state, length uint64, errMsg string) {
	stat := make([]byte, block)
	copy(stat[0:8], statusMagic)
	le.PutUint64(stat[8:16], seq)
	le.PutUint64(stat[16:24], state)
	if state == statusError {
		if len(errMsg) > block-32 {
			errMsg = errMsg[:block-32]
		}
		le.PutUint64(stat[24:32], uint64(len(errMsg)))
		copy(stat[32:], errMsg)
	} else {
		le.PutUint64(stat[24:32], length)
	}
	directWriteAt(f, ctrlBase+statusOff, stat)
}

type slotStatus struct {
	seq    uint64
	state  uint64
	length uint64
	errMsg string
}

func readStatusSlot(f *os.File, ctrlBase int64) slotStatus {
	stat := directReadAt(f, ctrlBase+statusOff, block)
	if string(stat[0:8]) != statusMagic {
		return slotStatus{}
	}
	s := slotStatus{
		seq:    le.Uint64(stat[8:16]),
		state:  le.Uint64(stat[16:24]),
		length: le.Uint64(stat[24:32]),
	}
	if s.state == statusError {
		n := min(int(s.length), block-32)
		s.errMsg = string(stat[32 : 32+n])
	}
	return s
}

// Append build logs into the control region's 1 MiB log buffer so the
// coordinator can stream them while polling PMEM without a vsock channel.
type pmemLogWriter struct {
	mu       sync.Mutex
	f        *os.File
	ctrlBase int64
	seq      uint64
	written  int64
	page     [block]byte
}

func (w *pmemLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := len(p)
	for len(p) > 0 && w.written < logCap {
		pageIdx := w.written / block
		offInPage := int(w.written % block)
		take := min(len(p), block-offInPage, int(logCap-w.written))
		copy(w.page[offInPage:], p[:take])
		directWriteAt(w.f, w.ctrlBase+logBufOff+pageIdx*block, w.page[:])
		w.written += int64(take)
		if w.written%block == 0 {
			clear(w.page[:])
		}
		p = p[take:]
	}
	hdr := make([]byte, block)
	le.PutUint64(hdr[0:8], w.seq)
	le.PutUint64(hdr[8:16], uint64(w.written))
	directWriteAt(w.f, w.ctrlBase+logHdrOff, hdr)
	return total, nil
}

func readSlotLogs(f *os.File, ctrlBase int64, seq uint64, cursor *int64, carry *[]byte, emit func(string)) {
	hdr := directReadAt(f, ctrlBase+logHdrOff, block)
	if le.Uint64(hdr[0:8]) != seq {
		return
	}
	written := min(int64(le.Uint64(hdr[8:16])), logCap)
	if written <= *cursor {
		return
	}
	startPage := (*cursor / block) * block
	endPage := align(written)
	raw := directReadAt(f, ctrlBase+logBufOff+startPage, endPage-startPage)
	chunk := raw[*cursor-startPage : written-startPage]
	*cursor = written
	*carry = append(*carry, chunk...)
	for {
		i := bytes.IndexByte(*carry, '\n')
		if i < 0 {
			break
		}
		line := cleanLog((*carry)[:i])
		if line != "" {
			emit(line)
		}
		*carry = (*carry)[i+1:]
	}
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

// Trigger Pasiv's 2 MiB FUSE checkpoint gate. Returns false in the original
// VM after the checkpoint is captured ('A'), and true in the restored VM ('B').
func triggerCheckpointGate() bool {
	gate, _ := openDirect(device(gateSize), os.O_RDONLY)
	defer gate.Close()
	buf, free := alignedBuf(block)
	defer free()
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		n, err := gate.ReadAt(buf[:block], gateTarget)
		check(err)
		require(n == block, "short checkpoint gate read")
		switch buf[0] {
		case 0:
			time.Sleep(5 * time.Millisecond)
		case 'A':
			return false
		case 'B':
			return true
		default:
			panic(fmt.Errorf("checkpoint gate returned 0x%02x", buf[0]))
		}
	}
	panic("timed out waiting for checkpoint gate")
}
