package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// _IOWR(0xb7, 3, struct pasiv_dax_query). Offsets are relative to the raw
// volume, never to the EROFS device with its prepended metadata.
const storePinsIOCTL = 0xc210b703

type daxQuery struct {
	FD     int32
	Count  uint32
	Offset uint64
	Busy   [64]uint64
}

func (c Config) storePins(root int, candidates, held []Extent) []Extent {
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	return scanPins(candidates, held, func(q *daxQuery) {
		q.FD = int32(volume.Fd())
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(root), storePinsIOCTL, uintptr(unsafe.Pointer(q)))
		if errno != 0 {
			panic(os.NewSyscallError("StoreFS pin query", errno))
		}
	})
}

// StoreFS combines surviving retired references (including unfaulted files) and DAX
// page references that can outlive the last route, for example vmsplice.
func scanPins(candidates, held []Extent, query func(*daxQuery)) []Extent {
	end := int64(2 * block)
	for _, e := range candidates {
		require(e.Offset >= end && e.Offset%block == 0 && e.Length > 0 && e.Length%block == 0 && e.Offset <= 1<<44-e.Length, "invalid retired range")
		end = e.Offset + e.Length
	}
	// Intersect userspace holds with the last acknowledged ceiling.
	scan := subtract(candidates, held)
	pins := subtract(candidates, scan)
	for _, e := range scan {
		for off, end := e.Offset, e.Offset+e.Length; off < end; {
			count := min((end-off)/block, 4096)
			q := daxQuery{Offset: uint64(off), Count: uint32(count)}
			query(&q)
			for i := range count {
				if q.Busy[i/64]&(1<<(i%64)) != 0 {
					if n := len(pins); n > 0 && pins[n-1].Offset+pins[n-1].Length == off {
						pins[n-1].Length += block
					} else {
						pins = append(pins, Extent{off, block})
					}
				}
				off += block
			}
		}
	}
	return ranges(pins)
}
