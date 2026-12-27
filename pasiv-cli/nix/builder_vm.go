package pasivnix

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// One run of a builder VM. Errors other than unreleasedError mean that the VM
// no longer runs and cannot write to its result slot.
type builderVM interface {
	// Returns once the guest runs and got the preboot descriptor.
	start(preboot string) error
	// Returns why the guest ended, if known.
	wait() (string, error)
	// Reflink part of the result slot into the store.
	clone(source, offset, length int64) error
	// Skip the clone.
	finish() error
	io.Closer
}

// The builder may still run. Its result slot must not be reused.
type unreleasedError struct{ error }

func (e unreleasedError) Unwrap() error { return e.error }

func released(err error) bool {
	var u unreleasedError
	return !errors.As(err, &u)
}

// Builds without network access reuse the VM's sandbox. Policies from before
// session support report no owner and still restore every build.
func (s *Store) builder(pool builderPoolState, slot int, network bool) builderVM {
	conn := s.weirStream()
	if network || pool.owner == "" {
		return &restoredVM{
			conn: conn, enc: cbor.NewEncoder(conn), dec: cbor.NewDecoder(conn),
			pool: pool.Pool, slot: slot, vm: pool.VMs[slot], network: network,
		}
	}
	return &resetVM{
		session: newSession(conn, pool.VMs[slot]),
		volume:  fmt.Sprintf("result-%s-%d", pool.Pool, slot),
		owner:   pool.owner,
		open:    func(vm string) *session { return newSession(s.weirStream(), vm) },
	}
}

// The weir restores the VM, changes its uplink and watches it.
type restoredVM struct {
	conn    io.ReadWriteCloser
	enc     *cbor.Encoder
	dec     *cbor.Decoder
	pool    string
	slot    int
	vm      string
	network bool
}

func (b *restoredVM) event() (buildEvent, error) {
	var ev buildEvent
	if err := b.dec.Decode(&ev); err != nil {
		return ev, unreleasedError{fmt.Errorf("task weir disconnected: %w", err)}
	}
	if ev.Error != "" {
		err := errors.New(cleanLog([]byte(ev.Error)))
		if !ev.Released {
			err = unreleasedError{err}
		}
		return ev, err
	}
	return ev, nil
}

func (b *restoredVM) start(preboot string) error {
	if err := b.enc.Encode(map[string]any{
		"pool":    b.pool,
		"slot":    b.slot,
		"vm":      b.vm,
		"preboot": preboot,
		"network": b.network,
	}); err != nil {
		return unreleasedError{err}
	}
	ev, err := b.event()
	if err == nil && !ev.Restored {
		return unreleasedError{errors.New("expected task VM restore acknowledgement")}
	}
	return err
}

func (b *restoredVM) wait() (string, error) {
	ev, err := b.event()
	if err == nil && !ev.Stopped {
		return "", unreleasedError{errors.New("expected task VM stop acknowledgement")}
	}
	return "", err
}

func (b *restoredVM) clone(source, offset, length int64) error {
	if err := b.enc.Encode(map[string]int64{
		"source_offset": source,
		"offset":        offset,
		"length":        length,
	}); err != nil {
		return err
	}
	ev, err := b.event()
	if err == nil && !ev.Done {
		return errors.New("unexpected clone acknowledgement")
	}
	return err
}

func (b *restoredVM) finish() error { return b.enc.Encode(map[string]bool{"done": true}) }
func (b *restoredVM) Close() error  { return b.conn.Close() }

// The coordinator talks to the VM's supervisor. The sandbox stays ready for
// the next build, so a reset skips most of a restore.
type resetVM struct {
	*session
	volume string
	owner  string
	open   func(vm string) *session
}

func (b *resetVM) start(preboot string) (err error) {
	defer func() {
		if err != nil && released(err) {
			b.detach()
		}
	}()
	// Until the reset is sent the VM is idle or was left behind by a run whose
	// lease is resolved.
	if err := b.attach(); err != nil {
		return err
	}
	err = b.call("reset", map[string]any{"reseed": true, "data": "run " + preboot})
	if err == nil || b.idle() || !released(err) {
		return err
	}
	if e := b.call("kill", nil); e != nil {
		return unreleasedError{fmt.Errorf("%w (kill: %v)", err, e)}
	}
	return err
}

func (b *resetVM) wait() (string, error) {
	// The reset reply follows the event that the guest runs.
	for !b.idle() {
		_, err := b.receive()
		if err == nil {
			continue
		}
		if e := b.reclaim(); e != nil {
			return "", unreleasedError{fmt.Errorf("%w (reclaiming the VM: %v)", err, e)}
		}
		return "", errors.Unwrap(err)
	}
	b.detach()
	return b.ended, nil
}

// The stream of a running guest is gone, for example because the supervisor
// or Weirwall restarted. The reset is done, so a kill leaves nothing behind.
func (b *resetVM) reclaim() (err error) {
	b.Close()
	for range 5 {
		if err = b.kill(); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func (b *resetVM) kill() (err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
		}
	}()
	s := b.open(b.vm)
	defer s.Close()
	timer := time.AfterFunc(15*time.Second, func() { s.Close() })
	defer timer.Stop()
	if err := s.attach(); err != nil {
		return err
	}
	err = s.call("kill", nil)
	s.detach()
	return err
}

func (b *resetVM) clone(source, offset, length int64) error {
	owner := b.open(b.owner)
	defer owner.detach()
	if err := owner.attach(); err != nil {
		return err
	}
	return owner.call("clone_range", map[string]any{
		"source":             map[string]string{"volume": b.volume},
		"destination":        map[string]string{"volume": "store"},
		"source_offset":      source,
		"destination_offset": offset,
		"length":             length,
	})
}

func (b *resetVM) finish() error { return nil }

// A connection to the supervisor of one VM. See `attach` in pasiv/DESIGN.md.
type session struct {
	conn  io.ReadWriteCloser
	enc   *cbor.Encoder
	dec   *cbor.Decoder
	vm    string
	id    uint64
	state string
	ended string
}

type sessionFrame struct {
	ID    *uint64 `cbor:"id"`
	Error string  `cbor:"error"`
	Event string  `cbor:"event"`
	State string  `cbor:"state"`
	Ended struct {
		Reason string `cbor:"reason"`
	} `cbor:"ended"`
}

func newSession(conn io.ReadWriteCloser, vm string) *session {
	return &session{conn: conn, enc: cbor.NewEncoder(conn), dec: cbor.NewDecoder(conn), vm: vm}
}

func (s *session) Close() error { return s.conn.Close() }

// End the session. Weirwall limits how many streams are open and can't tell a
// closed one from a half-closed one, so it would keep the stream until the VM's
// next event. Policies from before `detach` pass the item on, and the
// supervisor then disconnects.
func (s *session) detach() {
	_ = s.enc.Encode("detach")
	s.Close()
}

// Nothing runs in the VM, though its sandbox may be ready for a reset.
func (s *session) idle() bool { return s.state == "ready" || s.state == "stopped" }

// The supervisor starts with the current state.
func (s *session) attach() error {
	if err := s.enc.Encode(map[string]string{"attach": s.vm}); err != nil {
		return err
	}
	for s.state == "" {
		if _, err := s.receive(); err != nil {
			return errors.Unwrap(err)
		}
	}
	return nil
}

func (s *session) receive() (sessionFrame, error) {
	var f sessionFrame
	if err := s.dec.Decode(&f); err != nil {
		return f, unreleasedError{fmt.Errorf("supervisor disconnected: %w", err)}
	}
	if f.ID == nil && f.Error != "" {
		return f, unreleasedError{errors.New(cleanLog([]byte(f.Error)))}
	}
	if f.Event == "state" {
		s.state, s.ended = f.State, f.Ended.Reason
	}
	return f, nil
}

func (s *session) call(op string, args map[string]any) error {
	s.id++
	request := map[string]any{"id": s.id, "op": op}
	for k, v := range args {
		request[k] = v
	}
	if err := s.enc.Encode(request); err != nil {
		return unreleasedError{err}
	}
	for {
		f, err := s.receive()
		if err != nil {
			return err
		}
		if f.ID == nil || *f.ID != s.id {
			continue
		}
		if f.Error != "" {
			return errors.New(cleanLog([]byte(f.Error)))
		}
		return nil
	}
}
