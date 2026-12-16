use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
};

#[test]
fn http_destination_and_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = format!("http://{}", listener.local_addr().unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_pasiv"))
        .env("PASIV_HOST", "https://invalid.invalid")
        .env("PASIV_TOKEN", "test-token")
        .args(["--host", &host, "--scope", "team", "inspect", "my-vm"])
        .spawn()
        .unwrap();
    let (mut socket, _) = listener.accept().unwrap();
    let mut lines = BufReader::new(&socket).lines().map(Result::unwrap);
    assert_eq!(lines.next().unwrap(), "GET /v1/instances/my-vm HTTP/1.1");
    let headers: Vec<_> = lines.take_while(|line| !line.is_empty()).collect();
    assert!(headers.contains(&"authorization: Bearer test-token".into()));
    assert!(headers.contains(&"x-pasiv-scope: team".into()));
    socket
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\nnull",
        )
        .unwrap();
    assert!(child.wait().unwrap().success());
}
