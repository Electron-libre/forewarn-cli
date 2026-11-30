//! A loopback HTTP server standing for a Forewarn service, for the tests of `forewarn upload`: no test needs the
//! network.

// `expect` would fail in the test crates that use every helper.
#![allow(dead_code, reason = "each test crate uses a part of the helpers")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

/// A request the service received: its method, its path, its `Authorization` header and its body.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

/// A loopback HTTP server giving the same answer to every request, and recording each request.
pub struct Service {
    pub base: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Service {
    pub fn answering(status: u16, body: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let base = format!("http://{}", listener.local_addr().expect("an address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let reply = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).expect("a request line");
                let mut parts = line.split(' ');
                let method = parts.next().unwrap_or_default().to_owned();
                let path = parts.next().unwrap_or_default().to_owned();
                let (mut length, mut authorization, mut continues) = (0, None, false);
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).expect("a header");
                    let Some((name, value)) = header.trim_end().split_once(':') else {
                        break;
                    };
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().expect("a length"),
                        "authorization" => authorization = Some(value.trim().to_owned()),
                        "expect" => continues = value.trim() == "100-continue",
                        _ => {}
                    }
                }
                if continues {
                    let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("the body");
                seen.lock().expect("the requests").push(Request {
                    method,
                    path,
                    authorization,
                    body,
                });
                let _ = reader.into_inner().write_all(reply.as_bytes());
            }
        });
        Self { base, requests }
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("the requests").clone()
    }
}

/// A loopback endpoint that closes each connection without an answer, kept bound for the whole test so that no other
/// server of a test running alongside takes its port.
pub fn closing() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let base = format!("http://{}", listener.local_addr().expect("an address"));
    let accepting = listener.try_clone().expect("a listener");
    thread::spawn(move || {
        for stream in accepting.incoming() {
            drop(stream);
        }
    });
    (listener, base)
}
