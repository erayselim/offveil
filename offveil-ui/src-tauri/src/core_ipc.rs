//! JSON-RPC client → offveil-core.
//! Windows: named pipe `\\.\pipe\offveil-core`.
//! Darwin: unix socket `/var/run/offveil/core.sock` (override `OFFVEIL_IPC_SOCK`).
//! Kontrat: docs/contracts.md §2.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
#[path = "pipe_windows.rs"]
mod pipe_windows;

#[cfg(windows)]
pub const PIPE_PATH: &str = r"\\.\pipe\offveil-core";
/// LaunchDaemon socket when the UI is a normal user (docs/contracts.md §2).
#[cfg_attr(not(unix), allow(dead_code))]
pub const DARWIN_ROOT_SOCKET: &str = "/var/run/offveil/core.sock";

#[cfg(windows)]
const ERROR_PIPE_BUSY: i32 = 231;
#[cfg(windows)]
const ERROR_FILE_NOT_FOUND: i32 = 2;

#[derive(Debug, Serialize)]
struct Request {
    id: String,
    method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct Response {
    #[allow(dead_code)]
    id: String,
    ok: bool,
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<String>,
    /// Protection was lost and the core will not retry by itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recovery_failed: bool,
    pub protection: bool,
    pub summary: String,
    #[serde(default)]
    pub outbound_hint: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub targets: Vec<TargetStatus>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub health: Option<String>,
    #[serde(default)]
    pub tunnel: Option<Value>,
    #[serde(default)]
    pub network: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_tunnel: Option<SplitTunnelSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelSummary {
    pub mode: String,
    pub app_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelApp {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelConfig {
    #[serde(default = "default_split_tunnel_version")]
    pub version: u32,
    pub mode: String,
    #[serde(default)]
    pub apps: Vec<SplitTunnelApp>,
}

fn default_split_tunnel_version() -> u32 {
    1
}

impl Status {
    /// Local snapshot when the demand-start service is not running (protection off).
    pub fn stopped() -> Self {
        Self {
            state: "stopped".into(),
            transition: None,
            recovery_failed: false,
            protection: false,
            summary: String::new(),
            outbound_hint: None,
            since: None,
            targets: Vec::new(),
            last_error: None,
            health: None,
            tunnel: None,
            network: None,
            dns: None,
            split_tunnel: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetStatus {
    pub id: String,
    pub label: String,
    pub outcome: String,
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct PingResult {
    pub version: String,
    pub contracts_version: i32,
    pub service: String,
}

#[derive(Clone, Copy)]
pub struct CallOpts {
    /// Overall wall-clock budget for connect+RPC.
    pub timeout: Duration,
    /// Retry only while pipe is busy (server exists but no free instance).
    pub busy_retries: u32,
}

impl Default for CallOpts {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            busy_retries: 40,
        }
    }
}

pub fn call(method: &str, params: Option<Value>) -> Result<Value, String> {
    call_with(method, params, CallOpts::default())
}

pub fn call_with(method: &str, params: Option<Value>, opts: CallOpts) -> Result<Value, String> {
    let req = Request {
        id: uuid::Uuid::new_v4().to_string(),
        method: method.to_string(),
        params,
    };
    let mut body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    body.push(b'\n');

    let deadline = Instant::now() + opts.timeout;
    let mut busy_left = opts.busy_retries;
    let mut last_err = String::from("pipe unavailable");

    loop {
        if Instant::now() >= deadline {
            return Err(last_err);
        }
        match try_once(&body, deadline) {
            Ok(v) => return Ok(v),
            Err(e) => {
                let busy = e == "pipe busy";
                last_err = e;
                if busy && busy_left > 0 {
                    busy_left -= 1;
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                // NotFound / access / other → fail immediately (no 25s spin).
                return Err(last_err);
            }
        }
    }
}

fn try_once(body: &[u8], deadline: Instant) -> Result<Value, String> {
    let stream = connect(deadline)?;
    rpc_roundtrip(stream, body)
}

fn rpc_roundtrip<S: Read + Write>(mut stream: S, body: &[u8]) -> Result<Value, String> {
    if body.ends_with(b"\n") {
        stream
            .write_all(body)
            .map_err(|e| format!("pipe write: {e}"))?;
    } else {
        let mut framed = Vec::with_capacity(body.len() + 1);
        framed.extend_from_slice(body);
        framed.push(b'\n');
        stream
            .write_all(&framed)
            .map_err(|e| format!("pipe write: {e}"))?;
    }
    stream.flush().map_err(|e| format!("pipe flush: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            "core response timed out; save diagnostics to inspect startup progress".to_string()
        }
        _ => format!("pipe read: {e}"),
    })?;
    if line.is_empty() {
        return Err("empty response".into());
    }

    let resp: Response = serde_json::from_str(line.trim()).map_err(|e| format!("json: {e}"))?;
    if !resp.ok {
        let err = resp.error.unwrap_or(RpcError {
            code: "internal".into(),
            message: "unknown error".into(),
        });
        return Err(format!("{}: {}", err.code, err.message));
    }
    Ok(resp.result.unwrap_or(Value::Null))
}

#[cfg(windows)]
fn connect(deadline: Instant) -> Result<pipe_windows::DeadlinePipe, String> {
    pipe_windows::DeadlinePipe::open(PIPE_PATH, deadline).map_err(|e| match e.raw_os_error() {
        Some(ERROR_PIPE_BUSY) => "pipe busy".into(),
        Some(ERROR_FILE_NOT_FOUND) => "pipe not found".into(),
        _ => format!("pipe open: {e}"),
    })
}

#[cfg(unix)]
fn connect(deadline: Instant) -> Result<DeadlineStream, String> {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixStream;

    let path = dial_path();
    match UnixStream::connect(&path) {
        Ok(stream) => Ok(DeadlineStream { stream, deadline }),
        Err(e) => {
            let busy = matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                || e.raw_os_error() == Some(35); // EAGAIN on Darwin
            if busy {
                return Err("pipe busy".into());
            }
            match e.kind() {
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                    Err("socket not found".into())
                }
                _ => Err(format!("socket open: {e}")),
            }
        }
    }
}

#[cfg(not(any(windows, unix)))]
fn connect(_deadline: Instant) -> Result<std::fs::File, String> {
    Err("named pipe IPC is Windows-only".into())
}

/// Each socket operation uses the remaining RPC budget, including partial reads.
/// Retrying a timed-out RPC could execute start/stop twice, so never replay it.
#[cfg(unix)]
struct DeadlineStream {
    stream: std::os::unix::net::UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl DeadlineStream {
    fn remaining(&self) -> std::io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "RPC deadline elapsed")
            })
    }
}

#[cfg(unix)]
impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

#[cfg(unix)]
impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// Path the UI dials. Matches core `ipc.DialPath` (env, then root socket, then temp).
#[cfg(unix)]
pub fn dial_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("OFFVEIL_IPC_SOCK") {
        let p = p.trim();
        if !p.is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    std::path::PathBuf::from(DARWIN_ROOT_SOCKET)
}

/// Whether protection is supposed to be on, also while the core is down. The
/// core sets this mark on start and clears it on every intended stop; see
/// offveil-core/internal/resume.
#[cfg(windows)]
pub fn protection_wanted() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    };
    let path: Vec<u16> = r"SOFTWARE\offveil-core-resume"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut key = std::ptr::null_mut();
    // SAFETY: path is NUL-terminated and key is closed when it was opened.
    unsafe {
        let found = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        ) == 0;
        if found {
            RegCloseKey(key);
        }
        found
    }
}

/// The file may outlive a reboot; callers only use it for protection they saw
/// running themselves.
#[cfg(not(windows))]
pub fn protection_wanted() -> bool {
    std::path::Path::new("/Library/Application Support/offveil/resume.json").is_file()
}

/// True when core is down / unreachable (not a business-logic RPC error).
pub fn is_unreachable(err: &str) -> bool {
    err.contains("pipe not found")
        || err.contains("socket not found")
        || err.contains("pipe open")
        || err.contains("socket open")
        || err.contains("pipe unavailable")
        || err.contains("socket unavailable")
}

/// Single quick probe - must not block the UI for seconds when core is down.
pub fn is_reachable() -> bool {
    call_with(
        "ping",
        None,
        CallOpts {
            timeout: Duration::from_millis(400),
            busy_retries: 4,
        },
    )
    .is_ok()
}

/// Kept for diagnostics / future health checks.
#[allow(dead_code)]
pub fn ping() -> Result<PingResult, String> {
    let v = call_with(
        "ping",
        None,
        CallOpts {
            timeout: Duration::from_secs(2),
            busy_retries: 20,
        },
    )?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn status() -> Result<Status, String> {
    let v = call("status", None)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn start() -> Result<Status, String> {
    let params = serde_json::json!({ "mode": "auto" });
    // Engine start can take several seconds (probe + sidecars + cold TUN retry).
    let v = call_with(
        "start",
        Some(params),
        CallOpts {
            timeout: Duration::from_secs(if cfg!(unix) { 90 } else { 60 }),
            busy_retries: 20,
        },
    )?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn stop() -> Result<Status, String> {
    let v = call_with(
        "stop",
        None,
        CallOpts {
            timeout: Duration::from_secs(15),
            busy_retries: 20,
        },
    )?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Stop (if needed) then start - UI “Yenile”.
pub fn restart() -> Result<Status, String> {
    let v = call_with(
        "restart",
        None,
        CallOpts {
            timeout: Duration::from_secs(if cfg!(unix) { 120 } else { 75 }),
            busy_retries: 20,
        },
    )?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Stop protection, restore leftover DNS/NRPT/adapter, flush cache.
pub fn repair() -> Result<Status, String> {
    repair_once()
}

fn repair_once() -> Result<Status, String> {
    let v = call_with(
        "repair",
        None,
        CallOpts {
            timeout: Duration::from_secs(25),
            busy_retries: 20,
        },
    )?;
    let status = v
        .get("status")
        .cloned()
        .ok_or_else(|| "repair: missing status".to_string())?;
    serde_json::from_value(status).map_err(|e| e.to_string())
}

pub fn is_unknown_method(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("unknown method") || (low.contains("bad_request") && low.contains("repair"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestReport {
    pub asn: String,
    #[serde(default)]
    pub isp_hint: Option<String>,
    #[serde(default)]
    pub results: Vec<TestResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestResult {
    pub target: String,
    pub class: String,
    pub path: String,
    pub ok: bool,
}

/// IPC `test` - UI “Bağlantı testi” (contracts.md §4.3).
pub fn test_connection(targets: Option<Vec<String>>) -> Result<TestReport, String> {
    let params = match targets {
        Some(t) if !t.is_empty() => Some(serde_json::json!({ "targets": t })),
        _ => Some(serde_json::json!({})),
    };
    let v = call_with(
        "test",
        params,
        CallOpts {
            timeout: Duration::from_secs(20),
            busy_retries: 20,
        },
    )?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    pub path: String,
    pub created_at: String,
    pub sha256: String,
    pub version: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// Fetch per-app split-tunnel configuration from offveil-core.
pub fn split_tunnel_get() -> Result<SplitTunnelConfig, String> {
    let v = call("split_tunnel_get", None)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Persist and apply per-app split-tunnel configuration in offveil-core.
pub fn split_tunnel_set(cfg: &SplitTunnelConfig) -> Result<SplitTunnelConfig, String> {
    let params = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
    let v = call_with(
        "split_tunnel_set",
        Some(params),
        CallOpts {
            // A change waits for a running gateway recovery before it applies.
            timeout: Duration::from_secs(if cfg!(unix) { 120 } else { 75 }),
            busy_retries: 20,
        },
    )?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Choose between automatic layers and always running the TCP layer.
pub fn full_protection_set(enabled: bool) -> Result<(), String> {
    call_with(
        "full_protection_set",
        Some(serde_json::json!({ "enabled": enabled })),
        CallOpts {
            // A live change measures the line or starts the gateway first.
            timeout: Duration::from_secs(if cfg!(unix) { 120 } else { 75 }),
            busy_retries: 20,
        },
    )
    .map(|_| ())
}

/// Stop protection if needed, then ask the demand-start service to exit (UI quit).
pub fn shutdown() -> Result<(), String> {
    let _ = call_with(
        "shutdown",
        None,
        CallOpts {
            timeout: Duration::from_secs(20),
            busy_retries: 5,
        },
    );
    // Transport may close before a full JSON response - treat unreachable as success.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_bridge_preserves_automatic_reconnection() {
        for transition in ["network_heal", "transport_recovery"] {
            let input = serde_json::json!({
                "state": "starting", "protection": false, "summary": "",
                "transition": transition,
            });
            let status: Status = serde_json::from_value(input).unwrap();
            let output = serde_json::to_value(status).unwrap();
            assert_eq!(output["transition"], transition);
        }
        let legacy: Status = serde_json::from_value(serde_json::json!({
            "state": "stopped", "protection": false, "summary": "",
        }))
        .unwrap();
        let output = serde_json::to_value(legacy).unwrap();
        assert!(output.get("transition").is_none());
        let stopped = serde_json::to_value(Status::stopped()).unwrap();
        assert!(stopped.get("transition").is_none());
        assert!(stopped.get("dns").is_none());
        assert!(stopped.get("split_tunnel").is_none());
    }

    #[test]
    fn status_bridge_preserves_dns_fallback_state() {
        let input = serde_json::json!({
            "state": "active",
            "protection": true,
            "summary": "Sınırlı koruma",
            "dns": {
                "doh_mode": "plain_skip",
                "transport": "plain",
                "plain_fallbacks": 3
            },
            "network": {
                "mode": "selective",
                "coverage": "dns_web_desync",
                "healthy": false,
                "reason": "dns_plain_fallback",
                "layers": { "dns": "plain_fallback", "tcp": "up", "tunnel": "off" }
            }
        });
        let status: Status = serde_json::from_value(input).unwrap();
        let output = serde_json::to_value(status).unwrap();
        assert_eq!(output["dns"]["doh_mode"], "plain_skip");
        assert_eq!(output["dns"]["transport"], "plain");
        assert_eq!(output["network"]["reason"], "dns_plain_fallback");
    }

    #[test]
    fn status_bridge_deserializes_split_tunnel_summary() {
        let input = serde_json::json!({
            "state": "active",
            "protection": true,
            "summary": "Aktif",
            "split_tunnel": { "mode": "exclusive", "app_count": 2 }
        });
        let status: Status = serde_json::from_value(input).unwrap();
        assert_eq!(
            status.split_tunnel,
            Some(SplitTunnelSummary {
                mode: "exclusive".into(),
                app_count: 2,
            })
        );
    }

    #[test]
    fn read_timeout_is_actionable() {
        struct Stalled;
        impl Write for Stalled {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Read for Stalled {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            }
        }
        let err = rpc_roundtrip(Stalled, b"{}").unwrap_err();
        assert!(err.contains("timed out"));
        assert!(err.contains("diagnostics"));
        assert!(!is_unreachable(&err)); // A slow engine must not trigger reinstallation.
    }

    #[cfg(unix)]
    #[test]
    fn unix_start_waits_longer_than_old_eight_second_limit() {
        use std::os::unix::net::UnixStream;
        let (client, server) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            let mut reader = BufReader::new(server);
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            thread::sleep(Duration::from_millis(8500));
            reader
                .get_mut()
                .write_all(b"{\"id\":\"test\",\"ok\":true,\"result\":{\"state\":\"active\"}}\n")
                .unwrap();
        });
        let stream = DeadlineStream {
            stream: client,
            deadline: Instant::now() + Duration::from_secs(30),
        };
        let result = rpc_roundtrip(stream, b"{\"method\":\"start\"}");
        worker.join().unwrap();
        assert_eq!(result.unwrap()["state"], "active");
    }

    #[cfg(unix)]
    #[test]
    fn unix_probe_honors_short_budget() {
        use std::os::unix::net::UnixStream;
        let (client, _server) = UnixStream::pair().unwrap();
        let began = Instant::now();
        let stream = DeadlineStream {
            stream: client,
            deadline: began + Duration::from_millis(80),
        };
        assert!(rpc_roundtrip(stream, b"{}")
            .unwrap_err()
            .contains("timed out"));
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn unix_partial_response_cannot_extend_deadline() {
        use std::os::unix::net::UnixStream;
        let (client, mut server) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            for _ in 0..30 {
                thread::sleep(Duration::from_millis(20));
                if server.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        let began = Instant::now();
        let stream = DeadlineStream {
            stream: client,
            deadline: began + Duration::from_millis(100),
        };
        assert!(rpc_roundtrip(stream, b"{}")
            .unwrap_err()
            .contains("timed out"));
        assert!(began.elapsed() < Duration::from_millis(500));
        worker.join().unwrap();
    }

    #[test]
    fn unreachable_matches_pipe_and_socket() {
        assert!(is_unreachable("pipe not found"));
        assert!(is_unreachable("socket not found"));
        assert!(is_unreachable("pipe open: access denied"));
        assert!(is_unreachable("socket open: permission denied"));
        assert!(is_unreachable("pipe unavailable"));
        assert!(!is_unreachable("already_running: protection on"));
        assert!(!is_unreachable("not_running"));
    }

    #[cfg(unix)]
    #[test]
    fn dial_path_honors_env() {
        let prev = std::env::var("OFFVEIL_IPC_SOCK").ok();
        std::env::set_var("OFFVEIL_IPC_SOCK", "/tmp/offveil-test-core.sock");
        let got = dial_path();
        match prev {
            Some(v) => std::env::set_var("OFFVEIL_IPC_SOCK", v),
            None => std::env::remove_var("OFFVEIL_IPC_SOCK"),
        }
        assert_eq!(got, std::path::PathBuf::from("/tmp/offveil-test-core.sock"));
    }

    #[cfg(unix)]
    #[test]
    fn default_root_socket_constant() {
        assert_eq!(DARWIN_ROOT_SOCKET, "/var/run/offveil/core.sock");
    }
}
