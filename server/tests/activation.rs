use std::process::Command;

#[test]
fn refuses_non_listening_descriptors_before_startup() {
    let result = Command::new("python3")
        .args([
            "-c",
            r#"
import os, socket, sys
s = socket.socket()
os.dup2(s.fileno(), 3)
os.set_inheritable(3, True)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS='1')
os.execl(sys.argv[1], sys.argv[1])
"#,
            env!("CARGO_BIN_EXE_pasivd"),
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("expected a listening TCP socket"));
}
