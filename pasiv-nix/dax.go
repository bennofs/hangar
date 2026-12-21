package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// _IOWR(0xb7, 1, struct pasiv_dax_query). Offsets are relative to the raw
// volume, never to the EROFS device with its prepended metadata.
const daxQueryIOCTL = 0xc210b701

type daxQuery struct {
	FD     int32
	Count  uint32
	Offset uint64
	Busy   [64]uint64
}

func (c Config) daxPins(candidates, leases []Extent) []Extent {
	var dev, volume *os.File
	defer func() {
		if dev != nil {
			dev.Close()
		}
		if volume != nil {
			volume.Close()
		}
	}()
	return scanPins(candidates, leases, func(q *daxQuery) {
		if dev == nil {
			dev = must(os.Open("/dev/pasiv-dax"))
			volume = must(os.Open(c.Volume))
		}
		q.FD = int32(volume.Fd())
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, dev.Fd(), daxQueryIOCTL, uintptr(unsafe.Pointer(q)))
		if errno != 0 {
			panic(os.NewSyscallError("pasiv-dax query", errno))
		}
	})
}

// Once a device disappears, no new references can originate from it,
// but a pipe can still hold pages after the last file and mmap are gone.
// Only release unleased pages positively observed idle by the kernel.
func scanPins(candidates, leases []Extent, query func(*daxQuery)) []Extent {
	end := int64(2 * block)
	for _, e := range candidates {
		require(e.Offset >= end && e.Offset%block == 0 && e.Length > 0 && e.Length%block == 0 && e.Offset <= 1<<44-e.Length, "invalid retired range")
		end = e.Offset + e.Length
	}
	scan := subtract(candidates, leases)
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
