//! Range reconciliation over HTTP. A server that gets its own subdivided
//! ranges back unchanged must recognise every one of them as in sync.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// RAII guard that kills and waits on the server child process when
/// dropped. Prevents zombie processes on test success, failure, or panic.
/// Also owns the TempDir so the store root is cleaned up after the child exits.
struct ServerGuard {
    child: Child,
    _tmp: tempfile::TempDir,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        // Capture stderr to see any panic messages from the server
        if let Some(stderr) = self.child.stderr.take() {
            use std::io::Read;
            let mut buf = String::new();
            let mut stderr = stderr;
            let _ = stderr.read_to_string(&mut buf);
            if !buf.is_empty() {
                eprintln!("--- server stderr ---\n{}\n--- end server stderr ---", buf);
            }
        }
        let _ = self.child.wait();
    }
}

fn pick_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn start_server() -> (ServerGuard, String) {
    // pick_port releases the port before the server binds it, so under
    // parallel tests another server can take it. Ours then exits and
    // /_status answers from someone else's. Ready means our child is still
    // running and the port answers; otherwise retry on a fresh port.
    for _attempt in 0..3 {
        let port = pick_port();
        let tmp = tempfile::tempdir().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_kappa-server"))
            .env("KAPPA_LISTEN_ADDR", format!("127.0.0.1:{}", port))
            .env("KAPPA_STORE_ROOT", tmp.path().to_str().unwrap())
            .env("KAPPA_RATELIMIT_READ_PERIOD_MS", "0")
            .env("KAPPA_RATELIMIT_WRITE_PERIOD_MS", "0")
            .env("KAPPA_RATELIMIT_ADMIN_PERIOD_MS", "0")
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to start kappa-server");

        let base = format!("http://127.0.0.1:{}", port);
        let mut guard = ServerGuard { child, _tmp: tmp };

        // Poll readiness -- guard ensures cleanup on panic
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(100));
            if !matches!(guard.child.try_wait(), Ok(None)) {
                break;
            }
            if client.get(format!("{}/_status", base)).send().is_ok()
                && matches!(guard.child.try_wait(), Ok(None))
            {
                return (guard, base);
            }
        }
    }
    panic!("kappa-server did not become ready (3 attempts)");
}

fn reconcile(base: &str, message: &serde_json::Value) -> serde_json::Value {
    let resp = reqwest::blocking::Client::new()
        .post(format!("{}/v2/test/_reconcile", base))
        .header("content-type", "application/json")
        .body(message.to_string())
        .send()
        .unwrap();
    let status = resp.status();
    let body = resp.text().unwrap();
    assert_eq!(status, 200, "reconcile: {body}");
    serde_json::from_str(&body).unwrap()
}

fn put_tags(base: &str, prefix: &str, count: usize) {
    let client = reqwest::blocking::Client::new();
    for i in 0..count {
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "annotations": {"n": i.to_string()},
        });
        let resp = client
            .put(format!("{}/v2/test/manifests/{}{:03}", base, prefix, i))
            .header("content-type", "application/vnd.oci.image.manifest.v1+json")
            .body(manifest.to_string())
            .send()
            .unwrap();
        let status = resp.status();
        assert_eq!(status, 201, "PUT manifest: {}", resp.text().unwrap());
    }
}

fn mismatch() -> serde_json::Value {
    serde_json::json!({
        "type": "fingerprint", "lower": "", "upper": "~", "fingerprint": "0".repeat(64),
    })
}

/// The prefix sorts the tag names before or after every "sha256:" label.
fn assert_own_ranges_are_in_sync(prefix: &str, count: usize) {
    let (guard, base) = start_server();
    put_tags(&base, prefix, count);

    let reply = reconcile(&base, &mismatch());
    assert_eq!(reply["type"], "subdivide", "{reply}");
    let ranges = reply["ranges"].as_array().unwrap();
    assert_eq!(ranges.len(), 4, "{reply}");

    let mut covered = 0;
    for range in ranges {
        let back = reconcile(&base, range);
        assert_eq!(back["type"], "done", "range {range} answered {back}");

        let items = reconcile(
            &base,
            &serde_json::json!({
                "type": "items_request", "lower": range["lower"], "upper": range["upper"],
            }),
        );
        let len = items["items"].as_array().unwrap().len();
        assert_eq!(range["count"], len, "range {range} holds {items}");
        covered += len;
    }
    assert_eq!(covered, count, "the ranges cover every tag once");
    drop(guard);
}

#[test]
fn own_ranges_are_in_sync_just_above_the_threshold() {
    assert_own_ranges_are_in_sync("v", 33);
}

#[test]
fn own_ranges_are_in_sync_for_names_before_the_labels() {
    assert_own_ranges_are_in_sync("a", 100);
}

#[test]
fn own_ranges_are_in_sync_for_names_after_the_labels() {
    assert_own_ranges_are_in_sync("v", 100);
}

#[test]
fn items_are_sent_whole_at_the_threshold() {
    let (guard, base) = start_server();
    put_tags(&base, "v", 32);
    let reply = reconcile(&base, &mismatch());
    assert_eq!(reply["type"], "items", "{reply}");
    assert_eq!(reply["items"].as_array().unwrap().len(), 32, "{reply}");
    drop(guard);
}
