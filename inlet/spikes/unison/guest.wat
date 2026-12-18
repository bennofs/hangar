  ;; Appended inside Warp's module. Only for the one-byte test fixture.
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 64))
  (func (export "malloc") (param $size i32) (result i32)
    global.get $next
    (global.set $next (i32.add (global.get $next) (local.get $size)))
    (if (i32.gt_u (global.get $next) (i32.const 65536)) (then unreachable)))
  (func (export "free") (param i32))
  (func (export "inlet_init") (param i32) (result i32) (i32.eqz (local.get 0)))

  ;; Little-endian length and CBOR [{"Respond": h'00'}]. Replace byte 19.
  (data (i32.const 4) "\0c\00\00\00\81\a1\67Respond\41\00")
  (func (export "inlet") (param i32 i32 i32) (result i32)
    ;; {"Request": h'XX'} has its payload at offset 10. Box it as a Warp Nat.
    i32.const 19
    i32.const 1
    local.get 2
    i64.load8_u offset=10
    struct.new $Nat
    call $PROBE
    ref.cast (ref $Nat)
    struct.get $Nat $value
    i64.store8
    i32.const 4)
