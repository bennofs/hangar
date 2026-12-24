package pasivnix

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	dmVersionMajor = 4

	dmReadonlyFlag   = 1 << 0
	dmBufferFullFlag = 1 << 8
	dmDeferredRemove = 1 << 17

	dmIoctlSize      = 312
	dmTargetSpecSize = 40
	dmNameListName   = 12

	dmListDevices = 0xc138fd02
	dmDevCreate   = 0xc138fd03
	dmDevRemove   = 0xc138fd04
	dmDevSuspend  = 0xc138fd06
	dmTableLoad   = 0xc138fd09
)

type dmIoctl struct {
	Version     [3]uint32
	DataSize    uint32
	DataStart   uint32
	TargetCount uint32
	OpenCount   int32
	Flags       uint32
	EventNr     uint32
	Padding     uint32
	Dev         uint64
	Name        [128]byte
	UUID        [129]byte
	Data        [7]byte
}

type dmTargetSpec struct {
	SectorStart uint64
	Length      uint64
	Status      int32
	Next        uint32
	TargetType  [16]byte
}

func init() {
	if unsafe.Sizeof(dmIoctl{}) != dmIoctlSize {
		panic("unexpected dmIoctl size")
	}
	if unsafe.Sizeof(dmTargetSpec{}) != dmTargetSpecSize {
		panic("unexpected dmTargetSpec size")
	}
}

func dmHeader(buf []byte, name string, flags uint32) *dmIoctl {
	clear(buf[:dmIoctlSize])
	h := (*dmIoctl)(unsafe.Pointer(&buf[0]))
	h.Version[0] = dmVersionMajor
	h.DataSize = uint32(len(buf))
	h.DataStart = dmIoctlSize
	h.Flags = flags
	require(len(name) < len(h.Name), "dm device name too long")
	copy(h.Name[:], name)
	return h
}

func dmCall(fd int, req uintptr, buf []byte) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

func blockMajorMinor(path string) (uint32, uint32) {
	var st unix.Stat_t
	check(unix.Stat(path, &st))
	require(st.Mode&unix.S_IFMT == unix.S_IFBLK, "expected block device: "+path)
	return unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev))
}

func appendLinearTarget(buf []byte, off int, sectorStart, length uint64, major, minor uint32, devOffset uint64) int {
	params := fmt.Sprintf("%d:%d %d", major, minor, devOffset)
	next := (dmTargetSpecSize + len(params) + 1 + 7) &^ 7
	require(off+next <= len(buf), "dm table buffer overflow")
	clear(buf[off : off+next])
	t := (*dmTargetSpec)(unsafe.Pointer(&buf[off]))
	t.SectorStart = sectorStart
	t.Length = length
	t.Next = uint32(next)
	copy(t.TargetType[:], "linear")
	copy(buf[off+dmTargetSpecSize:], params)
	return off + next
}

// Assemble a read-only dm-linear device directly through /dev/mapper/control
// without spawning dmsetup subprocesses.
func dmCreateLinear(name, metaDev string, metaOffsetSectors, metaSectors uint64, dataDev string, dataSectors uint64) uint64 {
	metaMaj, metaMin := blockMajorMinor(metaDev)
	dataMaj, dataMin := blockMajorMinor(dataDev)
	ctl := must(unix.Open("/dev/mapper/control", unix.O_RDWR|unix.O_CLOEXEC, 0))
	defer unix.Close(ctl)

	buf := make([]byte, 4096)
	h := dmHeader(buf, name, dmReadonlyFlag)
	check(dmCall(ctl, dmDevCreate, buf))
	dev := h.Dev
	ok := false
	defer func() {
		if !ok {
			dmHeader(buf, name, 0)
			_ = dmCall(ctl, dmDevRemove, buf)
		}
	}()

	h = dmHeader(buf, name, dmReadonlyFlag)
	h.TargetCount = 2
	off := appendLinearTarget(buf, dmIoctlSize, 0, metaSectors, metaMaj, metaMin, metaOffsetSectors)
	appendLinearTarget(buf, off, metaSectors, dataSectors, dataMaj, dataMin, 0)
	check(dmCall(ctl, dmTableLoad, buf))

	dmHeader(buf, name, dmReadonlyFlag)
	check(dmCall(ctl, dmDevSuspend, buf))
	ok = true
	return dev
}

func dmRemoveDeferred(name string) {
	ctl := must(unix.Open("/dev/mapper/control", unix.O_RDWR|unix.O_CLOEXEC, 0))
	defer unix.Close(ctl)
	buf := make([]byte, dmIoctlSize)
	dmHeader(buf, name, dmDeferredRemove)
	check(dmCall(ctl, dmDevRemove, buf))
}

func dmDevicePath(dev uint64) (string, func()) {
	minor := unix.Minor(dev)
	path := fmt.Sprintf("/dev/dm-%d", minor)
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err == nil && st.Mode&unix.S_IFMT == unix.S_IFBLK && uint64(st.Rdev) == dev {
		return path, func() {}
	}
	tmp := fmt.Sprintf("/run/pasiv-dm-%d-%d", os.Getpid(), minor)
	_ = os.Remove(tmp)
	check(unix.Mknod(tmp, unix.S_IFBLK|0600, int(dev)))
	return tmp, func() { _ = os.Remove(tmp) }
}

func dmListDeviceNames() []string {
	ctl, err := unix.Open("/dev/mapper/control", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	check(err)
	defer unix.Close(ctl)

	for size := 16384; size <= 4<<20; size *= 2 {
		buf := make([]byte, size)
		h := dmHeader(buf, "", 0)
		check(dmCall(ctl, dmListDevices, buf))
		if h.Flags&dmBufferFullFlag != 0 {
			continue
		}
		if h.DataSize <= h.DataStart {
			return nil
		}
		data := buf[h.DataStart:h.DataSize]
		var names []string
		for off := 0; off+dmNameListName < len(data); {
			dev := binary.LittleEndian.Uint64(data[off : off+8])
			next := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
			if dev == 0 {
				break
			}
			rest := data[off+dmNameListName:]
			end := bytes.IndexByte(rest, 0)
			if end < 0 {
				break
			}
			names = append(names, string(rest[:end]))
			if next == 0 {
				break
			}
			off += next
		}
		return names
	}
	panic("dm device list too large")
}
