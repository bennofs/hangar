package pasivnix

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

const (
	taskHeaderMagic    = "PNTASK01"
	taskStatusMagic    = "PNSTAT01"
	slotTagPrefix      = "PNSLOT01:"
	taskStatusOffset   = int64(block)
	taskFlagNetwork    = uint64(1 << 0)
	taskFlagTimings    = uint64(1 << 1)
	taskStatePending   = uint64(0)
	taskStateRunning   = uint64(1)
	taskStateDone      = uint64(2)
	taskMaxPathLen     = 512
	taskMaxViewLen     = 3072
	defaultLogRingSize = int64(64 << 20)
	minLogRingSize     = int64(64 << 10)
	maxTaskInput       = int64(64 << 20)
)

// Task describes a generic executable store path run inside a disposable
// checkpointed VM with arbitrary user data on pmem1.
type Task struct {
	Path    string
	Input   []byte
	View    View
	Network bool
	Timings bool
	Timeout time.Duration
	Label   string
	// Optional observers. OnLog returns true to consume a log line.
	OnRestore  func()
	OnRestored func()
	OnStopped  func(time.Time)
	OnLog      func(string) bool
}

// TaskOutput exposes the task's output region on pmem1 after the VM has stopped.
type TaskOutput struct {
	File   *os.File
	Offset int64
	Limit  int64
	Store  *Store
	clone  func(dstOffset, length int64)
}

// CopyToStore copies or reflinks [Offset, Offset+length) from pmem1 into the
// coordinator's store PMEM and returns the allocated extent.
func (o *TaskOutput) CopyToStore(length int64) Extent {
	require(length > 0 && length <= o.Limit && length%block == 0, "invalid task output length")
	dstOffset := o.Store.reserve(length)
	if length <= copyThreshold {
		copyResultDirectAt(o.File, o.Offset, o.Store.Volume, dstOffset, length)
		check(unix.Fadvise(int(o.Store.f.Fd()), dstOffset, length, unix.FADV_DONTNEED))
	} else {
		o.clone(dstOffset, length)
		check(unix.Fadvise(int(o.Store.f.Fd()), dstOffset, length, unix.FADV_DONTNEED))
	}
	return Extent{dstOffset, length}
}

type taskHeader struct {
	Ready        uint64
	Flags        uint64
	InputOffset  int64
	InputLen     int64
	LogOffset    int64
	LogSize      int64
	OutputOffset int64
	OutputLimit  int64
	Nonce        []byte
	TaskPath     string
	View         []byte
}

type taskStatus struct {
	Magic       string
	State       uint64
	ExitCode    int64
	LogWritePos int64
	Nonce       []byte
}

func logRingSize(resultBytes int64) int64 {
	if resultBytes >= 256<<20 {
		return defaultLogRingSize
	}
	size := (resultBytes / 4) &^ (block - 1)
	if size < minLogRingSize {
		size = minLogRingSize
	}
	if size > defaultLogRingSize {
		size = defaultLogRingSize
	}
	return size
}

func buildTaskHeader(resultBytes int64, task Task, nonce []byte) taskHeader {
	require(len(nonce) == resultNonceSize, "invalid task nonce")
	require(len(task.Path) > 0 && len(task.Path) <= taskMaxPathLen, "invalid task path")
	require(int64(len(task.Input)) <= maxTaskInput, "task input too large")
	var viewBytes []byte
	if task.View.Generation > 0 || len(task.View.Layers) > 0 || task.View.Database != nil {
		viewBytes = must(cbor.Marshal(task.View))
		require(len(viewBytes) <= taskMaxViewLen, "task view exceeds header limit")
	}
	var flags uint64
	if task.Network {
		flags |= taskFlagNetwork
	}
	if task.Timings {
		flags |= taskFlagTimings
	}
	inputLen := int64(len(task.Input))
	inputOffset := int64(0)
	logOffset := int64(2 * block)
	if inputLen > 0 {
		inputOffset = 2 * block
		logOffset = inputOffset + align(inputLen)
	}
	logSize := logRingSize(resultBytes)
	outputOffset := logOffset + logSize
	// Reserve the last 4 KiB page for the persistent slot tag.
	outputLimit := resultBytes - outputOffset - block
	require(outputLimit >= 2*block, "task input exceeds result PMEM capacity")
	return taskHeader{
		Ready:        1,
		Flags:        flags,
		InputOffset:  inputOffset,
		InputLen:     inputLen,
		LogOffset:    logOffset,
		LogSize:      logSize,
		OutputOffset: outputOffset,
		OutputLimit:  outputLimit,
		Nonce:        nonce,
		TaskPath:     task.Path,
		View:         viewBytes,
	}
}

func encodeTaskHeader(h taskHeader) []byte {
	buf := make([]byte, block)
	copy(buf[0:8], taskHeaderMagic)
	le.PutUint64(buf[8:16], h.Ready)
	le.PutUint64(buf[16:24], h.Flags)
	le.PutUint64(buf[24:32], uint64(h.InputOffset))
	le.PutUint64(buf[32:40], uint64(h.InputLen))
	le.PutUint64(buf[40:48], uint64(h.LogOffset))
	le.PutUint64(buf[48:56], uint64(h.LogSize))
	le.PutUint64(buf[56:64], uint64(h.OutputOffset))
	le.PutUint64(buf[64:72], uint64(h.OutputLimit))
	copy(buf[72:88], h.Nonce)
	le.PutUint32(buf[88:92], uint32(len(h.TaskPath)))
	copy(buf[92:92+len(h.TaskPath)], h.TaskPath)
	le.PutUint32(buf[604:608], uint32(len(h.View)))
	copy(buf[608:608+len(h.View)], h.View)
	return buf
}

func decodeTaskHeader(buf []byte) (taskHeader, error) {
	if len(buf) < block || string(buf[0:8]) != taskHeaderMagic {
		return taskHeader{}, errors.New("invalid task header magic")
	}
	pathLen := int(le.Uint32(buf[88:92]))
	viewLen := int(le.Uint32(buf[604:608]))
	if pathLen == 0 || pathLen > taskMaxPathLen || viewLen > taskMaxViewLen {
		return taskHeader{}, errors.New("invalid task header lengths")
	}
	nonce := make([]byte, resultNonceSize)
	copy(nonce, buf[72:88])
	var view []byte
	if viewLen > 0 {
		view = make([]byte, viewLen)
		copy(view, buf[608:608+viewLen])
	}
	h := taskHeader{
		Ready:        le.Uint64(buf[8:16]),
		Flags:        le.Uint64(buf[16:24]),
		InputOffset:  int64(le.Uint64(buf[24:32])),
		InputLen:     int64(le.Uint64(buf[32:40])),
		LogOffset:    int64(le.Uint64(buf[40:48])),
		LogSize:      int64(le.Uint64(buf[48:56])),
		OutputOffset: int64(le.Uint64(buf[56:64])),
		OutputLimit:  int64(le.Uint64(buf[64:72])),
		Nonce:        nonce,
		TaskPath:     string(buf[92 : 92+pathLen]),
		View:         view,
	}
	if h.LogOffset < 2*block || h.LogOffset%block != 0 || h.LogSize < block || h.LogSize%block != 0 ||
		h.OutputOffset < h.LogOffset+h.LogSize || h.OutputOffset%block != 0 || h.OutputLimit < block {
		return taskHeader{}, errors.New("invalid task header layout")
	}
	if h.InputLen < 0 || (h.InputLen > 0 && (h.InputOffset < 2*block || h.InputOffset%block != 0 || h.InputOffset+align(h.InputLen) > h.LogOffset)) {
		return taskHeader{}, errors.New("invalid task input range")
	}
	return h, nil
}

func encodeTaskStatus(s taskStatus) []byte {
	buf := make([]byte, block)
	copy(buf[0:8], taskStatusMagic)
	le.PutUint64(buf[8:16], s.State)
	le.PutUint64(buf[16:24], uint64(s.ExitCode))
	le.PutUint64(buf[24:32], uint64(s.LogWritePos))
	copy(buf[32:48], s.Nonce)
	return buf
}

func decodeTaskStatus(buf []byte) taskStatus {
	if len(buf) < block {
		return taskStatus{}
	}
	nonce := make([]byte, resultNonceSize)
	copy(nonce, buf[32:48])
	return taskStatus{
		Magic:       string(buf[0:8]),
		State:       le.Uint64(buf[8:16]),
		ExitCode:    int64(le.Uint64(buf[16:24])),
		LogWritePos: int64(le.Uint64(buf[24:32])),
		Nonce:       nonce,
	}
}

func writeTaskSetup(f *os.File, direct bool, hdr taskHeader, input []byte) {
	if len(input) > 0 {
		padded := make([]byte, align(int64(len(input))))
		copy(padded, input)
		directWriteAt(f, direct, hdr.InputOffset, padded)
	}
	// Clear status page before marking the header ready.
	directWriteAt(f, direct, taskStatusOffset, make([]byte, block))
	directWriteAt(f, direct, 0, encodeTaskHeader(hdr))
}

func readTaskHeaderAndInput(path string) (taskHeader, []byte) {
	f, _ := openDirect(path, os.O_RDONLY)
	defer f.Close()
	hdr, err := decodeTaskHeader(directReadAt(f, 0, block))
	check(err)
	require(hdr.Ready == 1, "task header not ready")
	if hdr.InputLen == 0 {
		return hdr, nil
	}
	raw := directReadAt(f, hdr.InputOffset, align(hdr.InputLen))
	return hdr, raw[:hdr.InputLen]
}

// Guest supervisor ring-buffer writer: writes stdout/stderr into pmem1 with
// O_DIRECT page flushes and updates TaskStatus.LogWritePos on Page 1.
type taskRingWriter struct {
	f               *os.File
	direct          bool
	logOffset       int64
	logSize         int64
	nonce           []byte
	writePos        int64
	pageIdx         int64
	page            []byte
	freePage        func()
	statusBuf       []byte
	freeStatus      func()
	dirty           bool
}

func newTaskRingWriter(f *os.File, direct bool, hdr taskHeader) *taskRingWriter {
	page, freePage := alignedBuf(block)
	statusBuf, freeStatus := alignedBuf(block)
	return &taskRingWriter{
		f:          f,
		direct:     direct,
		logOffset:  hdr.LogOffset,
		logSize:    hdr.LogSize,
		nonce:      hdr.Nonce,
		pageIdx:    -1,
		page:       page,
		freePage:   freePage,
		statusBuf:  statusBuf,
		freeStatus: freeStatus,
	}
}

func (w *taskRingWriter) close() {
	w.freePage()
	w.freeStatus()
}

func (w *taskRingWriter) flushPage() {
	if !w.dirty || w.pageIdx < 0 {
		return
	}
	off := w.logOffset + w.pageIdx*block
	for pos := 0; pos < block; {
		k, err := w.f.WriteAt(w.page[pos:block], off+int64(pos))
		check(err)
		pos += k
	}
	w.dirty = false
}

func (w *taskRingWriter) writeStatus(state uint64, exitCode int64) {
	copy(w.statusBuf, encodeTaskStatus(taskStatus{
		State:       state,
		ExitCode:    exitCode,
		LogWritePos: w.writePos,
		Nonce:       w.nonce,
	}))
	for pos := 0; pos < block; {
		k, err := w.f.WriteAt(w.statusBuf[pos:block], taskStatusOffset+int64(pos))
		check(err)
		pos += k
	}
}

func (w *taskRingWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		ringOff := w.writePos % w.logSize
		pIdx := ringOff / block
		inPage := int(ringOff % block)
		if pIdx != w.pageIdx {
			w.flushPage()
			clear(w.page)
			w.pageIdx = pIdx
		}
		n := min(len(p), block-inPage)
		copy(w.page[inPage:inPage+n], p[:n])
		w.writePos += int64(n)
		w.dirty = true
		p = p[n:]
		written += n
		if inPage+n == block {
			w.flushPage()
		}
	}
	if w.dirty {
		w.flushPage()
	}
	// Publish every write: a quiet task must not hold back its last line.
	w.writeStatus(taskStateRunning, 0)
	if !w.direct {
		_ = w.f.Sync()
	}
	return written, nil
}

func (w *taskRingWriter) finish(exitCode int64) {
	w.flushPage()
	w.writeStatus(taskStateDone, exitCode)
	check(w.f.Sync())
}

// Coordinator live log drainer from pmem1's ring buffer.
type taskRingReader struct {
	f         *os.File
	logOffset int64
	logSize   int64
	nonce     []byte
	readPos   int64
	pending   []byte
	emit      func([]byte)
}

func (r *taskRingReader) drain(final bool) (taskStatus, bool) {
	st := decodeTaskStatus(directReadAt(r.f, taskStatusOffset, block))
	if st.Magic != taskStatusMagic || !bytes.Equal(st.Nonce, r.nonce) {
		return st, false
	}
	if st.LogWritePos > r.readPos {
		if st.LogWritePos-r.readPos > r.logSize {
			r.emit([]byte("Pasiv: task log ring buffer wrapped; older log bytes dropped"))
			r.readPos = st.LogWritePos - r.logSize
			r.pending = r.pending[:0]
		}
		for r.readPos < st.LogWritePos {
			ringOff := r.readPos % r.logSize
			n := min(st.LogWritePos-r.readPos, r.logSize-ringOff)
			if n > 1<<20 {
				n = 1 << 20
			}
			alignedStart := ringOff &^ (block - 1)
			alignedEnd := align(ringOff + n)
			raw := directReadAt(r.f, r.logOffset+alignedStart, alignedEnd-alignedStart)
			chunk := raw[ringOff-alignedStart : ringOff-alignedStart+n]
			r.consume(chunk)
			r.readPos += n
		}
	}
	if final && len(r.pending) > 0 {
		r.emit(r.pending)
		r.pending = r.pending[:0]
	}
	return st, true
}

func (r *taskRingReader) consume(chunk []byte) {
	r.pending = append(r.pending, chunk...)
	for {
		idx := bytes.IndexByte(r.pending, '\n')
		if idx < 0 {
			break
		}
		r.emit(r.pending[:idx])
		r.pending = r.pending[idx+1:]
	}
}

func slotTag(pool string, slot int) string {
	return fmt.Sprintf("%s%s:%d", slotTagPrefix, pool, slot)
}

func parseSlotTag(buf []byte, pool string) (int, bool) {
	wantPrefix := slotTagPrefix + pool + ":"
	if len(buf) < len(wantPrefix)+1 || string(buf[:len(wantPrefix)]) != wantPrefix {
		return 0, false
	}
	end := bytes.IndexByte(buf[len(wantPrefix):], 0)
	if end < 0 {
		end = len(buf) - len(wantPrefix)
	}
	slot, err := strconv.Atoi(string(buf[len(wantPrefix) : len(wantPrefix)+end]))
	if err != nil || slot < 0 || slot >= maxResultSlots {
		return 0, false
	}
	return slot, true
}

func (c Config) tryMatchSlotTag(path, pool string, wantSlot int) bool {
	f, _ := openDirect(path, os.O_RDONLY)
	defer f.Close()
	buf, free := alignedBuf(block)
	defer free()
	off := c.ResultBytes - block
	for pos := 0; pos < block; {
		k, err := f.ReadAt(buf[pos:block], off+int64(pos))
		if err != nil {
			return false
		}
		pos += k
	}
	slot, ok := parseSlotTag(buf, pool)
	return ok && slot == wantSlot
}

func (c Config) scanSlotDevices(pool string) {
	if c.poolSlots == nil {
		return
	}
	off := c.ResultBytes - block
	buf, free := alignedBuf(block)
	defer free()
	for _, path := range c.resultCandidates() {
		f, _ := openDirect(path, os.O_RDONLY)
		ok := true
		for pos := 0; pos < block; {
			k, err := f.ReadAt(buf[pos:block], off+int64(pos))
			if err != nil {
				ok = false
				break
			}
			pos += k
		}
		f.Close()
		if !ok {
			continue
		}
		if slot, matched := parseSlotTag(buf, pool); matched {
			c.poolSlots.cacheDevice(slot, path)
		}
	}
}

func (c Config) probeSlot(pool string, slot int, vm string) {
	conn := c.weirStream()
	defer conn.Close()
	timer := time.AfterFunc(2*time.Minute, func() { conn.Close() })
	defer timer.Stop()
	dec, enc := cbor.NewDecoder(conn), cbor.NewEncoder(conn)
	check(enc.Encode(map[string]any{
		"pool":  pool,
		"slot":  slot,
		"vm":    vm,
		"probe": slotTag(pool, slot),
	}))
	var event buildEvent
	check(dec.Decode(&event))
	require(event.Error == "", "slot probe failed: "+event.Error)
	require(event.Stopped, "expected probe stop acknowledgement")
}

// Open the coordinator's pmem device for the given result slot (O_RDWR, O_DIRECT).
func (c Config) openSlot(slot int, pool, vm string) (*os.File, bool) {
	if slot < len(c.ResultFiles) && c.ResultFiles[slot] != "" {
		return openDirect(c.ResultFiles[slot], os.O_RDWR)
	}
	if c.poolSlots != nil {
		if cached := c.poolSlots.cachedDevice(slot); cached != "" && c.tryMatchSlotTag(cached, pool, slot) {
			return openDirect(cached, os.O_RDWR)
		}
	}
	c.scanSlotDevices(pool)
	if c.poolSlots != nil {
		if cached := c.poolSlots.cachedDevice(slot); cached != "" {
			return openDirect(cached, os.O_RDWR)
		}
	}
	c.probeSlot(pool, slot, vm)
	c.scanSlotDevices(pool)
	require(c.poolSlots != nil, "missing worker pool")
	cached := c.poolSlots.cachedDevice(slot)
	require(cached != "", fmt.Sprintf("missing result PMEM for slot %d after probe", slot))
	return openDirect(cached, os.O_RDWR)
}

func (s *Store) builderTaskPath() string {
	if s.Current.Runtime != "" {
		return filepath.Join(s.Current.Runtime, "builder")
	}
	return "/nix/store/pasiv-nix-builder"
}

// Execute a generic store-path task in a disposable checkpointed VM.
// The coordinator writes the task header and user data to pmem1 before restore,
// drains logs live from pmem1's ring buffer while Weirwall watches VM exit,
// verifies completion status, and hands the output region to consume.
func (s *Store) runTask(task Task, consume func(*TaskOutput)) {
	label := task.Label
	if label == "" {
		label = task.Path
	}
	status(s.events, "Pasiv: restoring shared-seed task VM for "+label)
	preboot := ""
	if s.Current.ID != "" {
		preboot = s.Current.descriptor()
	}
	pool, vms := s.ensureResults()
	slot, lease := s.leaseResult(task.View)
	// Keep the lease on disk across disconnects or in-flight clone_range so
	// GC and slot reuse remain fenced until the host confirms release.
	canRelease := false
	defer func() {
		if canRelease {
			_ = os.Remove(lease)
		}
	}()
	vm := vms[slot]
	nonce := make([]byte, resultNonceSize)
	must(rand.Read(nonce))

	slotFile, direct := s.openSlot(slot, pool, vm)
	defer slotFile.Close()
	hdr := buildTaskHeader(s.ResultBytes, task, nonce)
	writeTaskSetup(slotFile, direct, hdr, task.Input)

	conn := s.weirStream()
	defer conn.Close()
	if task.Timeout > 0 {
		timer := time.AfterFunc(task.Timeout, func() { conn.Close() })
		defer timer.Stop()
	}
	dec, enc := cbor.NewDecoder(conn), cbor.NewEncoder(conn)
	if task.OnRestore != nil {
		task.OnRestore()
	}
	check(enc.Encode(map[string]any{
		"pool":    pool,
		"slot":    slot,
		"vm":      vm,
		"preboot": preboot,
		"network": task.Network,
	}))

	var restored buildEvent
	if err := dec.Decode(&restored); err != nil {
		panic(fmt.Errorf("task weir disconnected for %s: %w", label, err))
	}
	if restored.Error != "" {
		canRelease = restored.Released
		panic(fmt.Errorf("task weir failed for %s: %s", label, cleanLog([]byte(restored.Error))))
	}
	require(restored.Restored, "expected task VM restore acknowledgement")
	if task.OnRestored != nil {
		task.OnRestored()
	}

	type stopResult struct {
		event buildEvent
		err   error
	}
	stoppedCh := make(chan stopResult, 1)
	go func() {
		var ev buildEvent
		err := dec.Decode(&ev)
		stoppedCh <- stopResult{ev, err}
	}()

	reader := &taskRingReader{
		f:         slotFile,
		logOffset: hdr.LogOffset,
		logSize:   hdr.LogSize,
		nonce:     nonce,
		emit: func(line []byte) {
			if cleaned := cleanLog(line); cleaned != "" && (task.OnLog == nil || !task.OnLog(cleaned)) {
				status(s.events, cleaned)
			}
		},
	}

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var stopped stopResult
	var tStopped time.Time
loop:
	for {
		select {
		case stopped = <-stoppedCh:
			tStopped = time.Now()
			break loop
		case <-ticker.C:
			reader.drain(false)
		}
	}
	if stopped.err != nil {
		panic(fmt.Errorf("task weir disconnected for %s: %w", label, stopped.err))
	}
	if stopped.event.Error != "" {
		reader.drain(true)
		canRelease = stopped.event.Released
		panic(fmt.Errorf("task weir failed for %s: %s", label, cleanLog([]byte(stopped.event.Error))))
	}
	require(stopped.event.Stopped, "expected task VM stop acknowledgement")
	canRelease = true

	st, ok := reader.drain(true)
	if task.OnStopped != nil {
		task.OnStopped(tStopped)
	}
	require(ok && st.State == taskStateDone, fmt.Sprintf("task VM for %s stopped without completing", label))
	require(st.ExitCode == 0, fmt.Sprintf("task %s exited with status %d", label, st.ExitCode))

	cloned := false
	out := &TaskOutput{
		File:   slotFile,
		Offset: hdr.OutputOffset,
		Limit:  hdr.OutputLimit,
		Store:  s,
		clone: func(dstOffset, length int64) {
			canRelease = false
			cloned = true
			check(enc.Encode(map[string]int64{
				"source_offset": hdr.OutputOffset,
				"offset":        dstOffset,
				"length":        length,
			}))
			var done buildEvent
			if err := dec.Decode(&done); err != nil {
				panic(fmt.Errorf("task weir disconnected during clone for %s: %w", label, err))
			}
			if done.Error != "" {
				panic(fmt.Errorf("task weir clone failed for %s: %s", label, cleanLog([]byte(done.Error))))
			}
			require(done.Done, "unexpected clone acknowledgement")
		},
	}
	consume(out)
	if !cloned {
		check(enc.Encode(map[string]bool{"done": true}))
	}
	check(os.Remove(lease))
	canRelease = false
}

// Restore notifies us before pasiv-agent configures the uplink. A static host
// uplink only writes resolv.conf (after its routes), DHCP also pasiv-bound.
func waitNetworkBound() {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/run/pasiv-bound"); err == nil {
			return
		}
		if dns, err := os.ReadFile("/etc/resolv.conf"); err == nil && bytes.HasPrefix(dns, []byte("# Pasiv DHCP\n")) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	panic("timed out waiting for guest network readiness")
}

// Guest task supervisor: reads TaskHeader from pmem1, installs StoreFS View if
// provided, runs the task store path with stdout/stderr directed to pmem1's
// log ring buffer, records TaskStatus, and powers off the VM.
func (c Config) TaskSupervisor() {
	dev := c.builderResultDevice()
	f, direct := openDirect(dev, os.O_RDWR)
	defer f.Close()

	var hdr taskHeader
	deadline := time.Now().Add(5 * time.Second)
	for {
		var err error
		hdr, err = decodeTaskHeader(directReadAt(f, 0, block))
		if err == nil && hdr.Ready == 1 {
			break
		}
		if time.Now().After(deadline) {
			if err != nil {
				panic(err)
			}
			panic("timed out waiting for task ready flag")
		}
		time.Sleep(5 * time.Millisecond)
	}

	ring := newTaskRingWriter(f, direct, hdr)
	defer ring.close()
	ring.writeStatus(taskStateRunning, 0)
	if !direct {
		_ = f.Sync()
	}

	exitCode := int64(-1)
	finished := false
	defer func() {
		if r := recover(); r != nil {
			_, _ = fmt.Fprintf(ring, "pasiv-task-supervisor: %v\n", r)
			exitCode = -1
		}
		if !finished {
			ring.finish(exitCode)
		}
		_ = f.Close()
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}()

	if hdr.Flags&taskFlagNetwork != 0 {
		waitNetworkBound()
	}
	if len(hdr.View) > 0 {
		var view View
		check(cbor.Unmarshal(hdr.View, &view))
		timing := c.install(view)
		if hdr.Flags&taskFlagTimings != 0 {
			_, _ = fmt.Fprintf(ring, "PASIV_TIMING_EVENT view %s\n", timing)
		}
	}
	require(strings.HasPrefix(hdr.TaskPath, prefix), "task path must be in /nix/store")

	cmd := exec.Command(hdr.TaskPath)
	cmd.Stdout = ring
	cmd.Stderr = ring
	err := cmd.Run()
	if err == nil {
		exitCode = 0
	} else if exitErr, ok := err.(*exec.ExitError); ok {
		exitCode = int64(exitErr.ExitCode())
	} else {
		_, _ = fmt.Fprintf(ring, "pasiv-task-supervisor: executing %s: %v\n", hdr.TaskPath, err)
		exitCode = -1
	}
	ring.finish(exitCode)
	finished = true
}
