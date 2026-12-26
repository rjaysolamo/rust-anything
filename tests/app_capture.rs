//! Exercise the CLI over real loopback sockets. No previous recording or second app.
mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::Duration;

fn scratch(name: &str) -> common::Scratch {
    common::Scratch::new(
        std::env::temp_dir().join(format!("capture-{name}-{}", std::process::id())),
    )
}

fn start(out: &Path, upstream: SocketAddr, count: usize, save: bool) -> (Child, SocketAddr) {
    let mut cmd = common::cli();
    cmd.args(["app", "capture", "--out"]).arg(out).args([
        "--upstream",
        &upstream.to_string(),
        "--requests",
        &count.to_string(),
        "--timeout",
        "5",
        "--json",
    ]);
    if save {
        cmd.arg("--save-cases");
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line
        .trim()
        .strip_prefix("Capturing on http://")
        .unwrap_or_else(|| panic!("{line}"))
        .parse()
        .unwrap();
    (child, addr)
}

fn request(addr: SocketAddr, msg: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(msg.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    text
}

fn upstream(responses: Vec<&'static str>) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        responses
            .into_iter()
            .map(|answer| {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(6)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut text = String::new();
                while !text.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut text).unwrap() > 0);
                }
                if let Some(n) = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                {
                    let mut bytes = vec![0; n.parse().unwrap()];
                    reader.read_exact(&mut bytes).unwrap();
                    text.push_str(std::str::from_utf8(&bytes).unwrap());
                }
                stream.write_all(answer.as_bytes()).unwrap();
                text
            })
            .collect()
    });
    (addr, t)
}

#[test]
fn unsupported_transfer_coding_returns_501_and_closes_only_that_request() {
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let root = scratch("unsupported-transfer-coding");
    let out = root.join("cases");
    let (original, server) = upstream(vec![OK]);
    let (child, addr) = start(&out, original, 1, false);

    let rejected = request(
        addr,
        "POST /upload HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
    );
    assert!(
        rejected.starts_with("HTTP/1.1 501 Not Implemented"),
        "{rejected:?}"
    );
    assert_eq!(request(addr, "GET / HTTP/1.1\r\n\r\n"), OK);

    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn default_forwards_once_and_keeps_no_paths_headers_or_bodies() {
    const REPLY: &str = "HTTP/1.1 200 OK\r\nSet-Cookie: private-cookie\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nprivate\r\n0\r\n\r\n";
    let root = scratch("private");
    let out = root.join("my run");
    let (original, server) = upstream(vec![REPLY]);
    let (child, addr) = start(&out, original, 1, false);
    let raw = "POST /private?url=https://private.example/ HTTP/1.1\r\nHost: private\r\nAuthorization: Bearer private\r\nContent-Length: 7\r\n\r\nprivate";
    assert_eq!(request(addr, raw), REPLY);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let calls = server.join().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].starts_with("POST /private?url=https://private.example/ "));
    assert!(calls[0].contains("Authorization: Bearer private"));
    assert!(calls[0].ends_with("private"));
    let trace = std::fs::read_to_string(out.join("trace.jsonl")).unwrap();
    assert!(!trace.contains("private"));
    let row: serde_json::Value = serde_json::from_str(&trace).unwrap();
    assert_eq!(row["request_bytes"], 7);
    assert_eq!(row["response_bytes"], 7);
    assert_eq!(row["status"], 200);
    assert_eq!(row["result"], "metadata");
    assert!(!out.join("rust").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(out).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}

#[test]
fn capture_preserves_targets_and_ordered_lists_and_strips_connection_fields() {
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let root = scratch("request-targets");
    let out = root.join("cases");
    let (original, server) = upstream(vec![OK, OK]);
    let (child, addr) = start(&out, original, 2, true);
    let raw = concat!(
        "GET http://127.0.0.1:3000?x=1&url=https://example.test/a HTTP/1.1\r\n",
        "X-Before: discard\r\nConnection: keep-alive, x-before\r\n",
        "Accept: text/plain\r\nAccept: application/json\r\n",
        "cOnNeCtIoN: X-After\r\nACCEPT: text/html\r\nx-after: discard\r\n\r\n",
    );
    assert_eq!(request(addr, raw), OK);
    assert!(request(addr, "GET * HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 400"));
    assert_eq!(request(addr, "OPTIONS * HTTP/1.1\r\n\r\n"), OK);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let calls = server.join().unwrap();
    assert!(calls[0].starts_with("GET /?x=1&url=https://example.test/a HTTP/1.1\r\n"));
    assert!(calls[0].contains("Accept: text/plain, application/json, text/html\r\n"));
    assert!(!calls[0].contains("discard"));
    assert!(calls[1].starts_with("OPTIONS * HTTP/1.1\r\n"));

    let fixture = |n: usize| {
        let file = out.join(format!("rust/app-cases/http/capture-{n:010}.toml"));
        std::fs::read_to_string(file)
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap()
    };
    let get = fixture(1);
    assert_eq!(
        get["request"]["path"].as_str(),
        Some("/?x=1&url=https://example.test/a")
    );
    let headers = get["request"]["headers"].as_table().unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(
        headers["Accept"].as_str(),
        Some("text/plain, application/json, text/html")
    );
    let options = fixture(2);
    assert_eq!(options["request"]["method"].as_str(), Some("OPTIONS"));
    assert_eq!(options["request"]["path"].as_str(), Some("*"));
}

#[test]
fn sensitive_exchanges_and_failed_upstreams_never_become_golden_cases() {
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let root = scratch("skips");
    let out = root.join("new");
    let (original, server) = upstream(vec![
        OK,
        OK,
        OK,
        OK,
        OK,
        "HTTP/1.1 200 OK\r\nSet-Cookie: secret\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"token\":\"hi\"}",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
        "",
    ]);
    let (child, addr) = start(&out, original, 9, true);
    for msg in [
        "GET /?%74oken=value HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nX-API-Key: value\r\n\r\n",
        "GET / HTTP/1.1\r\nConnection: X-Api-Key\r\nX-API-Key: value\r\n\r\n",
        "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 14\r\n\r\npassword=value",
        "GET /plain HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
    ] {
        assert!(request(addr, msg).starts_with("HTTP/1.1 200"));
    }
    assert!(request(addr, "GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 502"));
    let calls = server.join().unwrap();
    assert_eq!(calls.len(), 9);
    assert!(!calls[2].contains("value"));
    assert!(!calls[3].contains("websocket"));
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    let counts: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(counts["saved"], 0);
    assert_eq!(counts["skipped"], 8);
    assert_eq!(counts["upstream_errors"], 1);
    assert_eq!(
        std::fs::read_dir(out.join("rust/app-cases/http"))
            .unwrap()
            .count(),
        0
    );
    let trace = std::fs::read_to_string(out.join("trace.jsonl")).unwrap();
    assert!(!trace.contains("value") && !trace.contains("token"));
    assert_eq!(trace.lines().count(), 9);
}

#[test]
fn pem_private_key_bodies_are_not_saved_as_replay_fixtures() {
    const OK: &str = "HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok";
    const PEM_BODY: &str = "-----BEGIN PRIVATE KEY-----\\nnot-a-real-key\\n-----END PRIVATE KEY-----";
    const PEM_RESPONSE: &str = concat!(
        "HTTP/1.1 200 OK\\r\\nContent-Length: 68\\r\\n\\r\\n",
        "-----BEGIN PRIVATE KEY-----\\nnot-a-real-key\\n-----END PRIVATE KEY-----"
    );
    let root = scratch("pem-private-key");
    let out = root.join("session");
    let (original, server) = upstream(vec![OK, PEM_RESPONSE]);
    let (child, addr) = start(&out, original, 2, true);

    let request_body = format!(
        "POST /upload HTTP/1.1\\r\\nContent-Length: {}\\r\\n\\r\\n{}",
        PEM_BODY.len(),
        PEM_BODY
    );
    assert!(request(addr, &request_body).starts_with("HTTP/1.1 200"));
    assert!(request(addr, "GET /download HTTP/1.1\\r\\n\\r\\n").starts_with("HTTP/1.1 200"));
    assert_eq!(server.join().unwrap().len(), 2);

    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let counts: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(counts["saved"], 0);
    assert_eq!(counts["skipped"], 2);

    let trace = std::fs::read_to_string(out.join("trace.jsonl")).unwrap();
    assert!(!trace.contains("BEGIN PRIVATE KEY"));
    assert_eq!(trace.lines().count(), 2);
    assert_eq!(
        std::fs::read_dir(out.join("rust/app-cases/http"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn replay_uses_the_captured_response_and_detects_a_changed_build() {
    let Some(py) = common::python() else { return };
    let root = scratch("replay");
    let out = root.join("session");
    let (original, server) = upstream(vec![
        "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok",
        "HTTP/1.1 404 Missing\r\nContent-Length: 4\r\n\r\n[..]",
    ]);
    let (child, addr) = start(&out, original, 2, true);
    assert!(request(addr, "POST /items HTTP/1.1\r\nContent-Length: 3\r\n\r\nnew").ends_with("ok"));
    assert!(request(addr, "GET /missing HTTP/1.1\r\n\r\n").ends_with("[..]"));
    assert_eq!(server.join().unwrap().len(), 2);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let counts: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(counts["saved"], 2);
    let trace = std::fs::read_to_string(out.join("trace.jsonl")).unwrap();
    for (i, line) in trace.lines().enumerate() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["case"], format!("capture-{:010}", i + 1));
    }
    std::fs::write(
        out.join("server.py"),
        r#"import os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class Test(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == '/items' and self.rfile.read(3) == b'new'
        self.send_response(201)
        self.end_headers()
        self.wfile.write(b'ok')
    def do_GET(self):
        assert self.path == '/missing'
        self.send_response(404)
        self.end_headers()
        self.wfile.write(sys.argv[1].encode())
HTTPServer(('127.0.0.1', int(os.environ['PORT'])), Test).serve_forever()
"#,
    )
    .unwrap();
    let replay = |body: &str| {
        common::cli()
            .args(["app", "replay"])
            .arg(&out)
            .args(["--build", &format!("{py} server.py {body}"), "--json"])
            .output()
            .unwrap()
    };
    let same = replay("[..]");
    assert!(same.status.success(), "{same:?}");
    let changed = replay("different");
    assert_eq!(changed.status.code(), Some(1), "{changed:?}");
    let report: serde_json::Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(report["passed"], 1);
    assert_eq!(report["total"], 2);
    assert_eq!(report["failures"][0]["problems"][0]["field"], "body");
}

#[test]
fn refuses_remote_targets_invalid_limits_and_existing_destinations() {
    let root = scratch("refusal");
    let new = root.join("unused");
    for (path, args) in [
        (root.as_ref(), vec!["--upstream", "127.0.0.1:8000"]),
        (new.as_path(), vec!["--upstream", "192.0.2.1:8000"]),
        (
            new.as_path(),
            vec!["--upstream", "127.0.0.1:8000", "--timeout", "0"],
        ),
        (
            new.as_path(),
            vec!["--upstream", "127.0.0.1:8000", "--requests", "0"],
        ),
    ] {
        let run = common::cli()
            .args(["app", "capture", "--out"])
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(!run.status.success());
    }
    assert!(!new.exists());
    assert!(!root.join("trace.jsonl").exists());
}

#[test]
fn inspect_filters_and_counts_without_opening_saved_cases_by_default() {
    let root = scratch("inspect");
    let out = root.join("session");
    let (original, server) = upstream(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "HTTP/1.1 404 Missing\r\nContent-Length: 6\r\n\r\nhidden",
        "HTTP/1.1 404 Missing\r\nContent-Length: 6\r\n\r\nhidden",
        "",
    ]);
    let (child, addr) = start(&out, original, 4, true);
    for path in ["/", "/synthetic", "/?token=abc", "/"] {
        request(addr, &format!("GET {path} HTTP/1.1\r\n\r\n"));
    }
    server.join().unwrap();
    assert!(!child.wait_with_output().unwrap().status.success());
    let inspect = |args: &[&str]| {
        common::cli()
            .args(["app", "inspect"])
            .arg(&out)
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    };
    let result = inspect(&["--method", "get", "--status", "404", "--limit", "1"]);
    assert!(result.status.success(), "{result:?}");
    let summary = String::from_utf8(result.stdout).unwrap();
    for text in ["synthetic", "hidden", "token", "abc"] {
        assert!(!summary.contains(text));
    }
    let report: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(report["selected"], 2);
    assert_eq!(report["total"], 4);
    assert_eq!(report["statuses"]["404"], 2);
    assert_eq!(report["outcomes"]["sensitive"], 1);
    assert_eq!(report["rows"].as_array().unwrap().len(), 1);
    let item = inspect(&["--show-case", "2"]);
    assert!(item.status.success(), "{item:?}");
    let detail: serde_json::Value = serde_json::from_slice(&item.stdout).unwrap();
    assert_eq!(detail["payload"]["response_body"], "hidden");
    assert!(
        detail["payload"]["fixture_toml"]
            .as_str()
            .unwrap()
            .contains("/synthetic")
    );
    assert!(!inspect(&["--show-case", "3"]).status.success());
    assert!(!inspect(&["--show-case", "999"]).status.success());
    let totals = inspect(&["--limit", "0"]);
    let totals: serde_json::Value = serde_json::from_slice(&totals.stdout).unwrap();
    assert_eq!(totals["outcomes"]["upstream_error"], 1);
    assert_eq!(totals["rows"], serde_json::json!([]));
    let trace = out.join("trace.jsonl");
    let text = std::fs::read_to_string(&trace).unwrap();
    std::fs::write(
        &trace,
        text.replace("capture-0000000002", "../../untrusted"),
    )
    .unwrap();
    let invalid = inspect(&["--show-case", "2"]);
    assert!(!invalid.status.success());
    assert!(!String::from_utf8_lossy(&invalid.stdout).contains("untrusted"));
}

#[test]
fn inspect_accepts_custom_statuses_written_by_the_recorder() {
    let root = scratch("custom");
    let out = root.join("trace");
    let custom = "HTTP/1.1 600 Custom\r\nContent-Length: 0\r\n\r\n";
    let (original, server) = upstream(vec![custom]);
    let (child, addr) = start(&out, original, 1, false);
    assert_eq!(request(addr, "GET / HTTP/1.1\r\n\r\n"), custom);
    assert!(child.wait_with_output().unwrap().status.success());
    server.join().unwrap();
    for (args, count) in [
        (["--limit", "0"], 1),
        (["--status", "600"], 1),
        (["--status", "200"], 0),
    ] {
        let result = common::cli()
            .args(["app", "inspect"])
            .arg(&out)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["total"], 1);
        assert_eq!(report["selected"], count);
        if count == 1 {
            assert_eq!(report["statuses"]["600"], 1);
        }
    }
}
