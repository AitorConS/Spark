// uapi <socket> <METHOD> <path> [json-body]: one HTTP request over a Unix socket.
use std::io::{Read, Write};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let body = a.get(4).cloned().unwrap_or_default();
    let mut s = match std::os::unix::net::UnixStream::connect(&a[1]) {
        Ok(s) => s,
        Err(e) => {
            println!("ERR connect {e}");
            std::process::exit(1)
        }
    };
    let req = format!("{} {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", a[2], a[3], body.len(), body);
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let status = out.split_whitespace().nth(1).unwrap_or("?");
    let body = out.split("\r\n\r\n").nth(1).unwrap_or("");
    println!("{status} {body}");
    if !status.starts_with('2') {
        std::process::exit(1)
    }
}
