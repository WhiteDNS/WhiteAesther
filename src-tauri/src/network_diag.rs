//! Offline FilterNet network diagnostics and pre-flight ISP fingerprinting.
//!
//! Drives the pure-Go `filternet` sidecar with remote region fetching disabled
//! so all probes rely solely on the bundled regional JSON files.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::core_supervisor::{hide_console, CoreSupervisor};
use crate::route_memory;

#[cfg(windows)]
const FILTERNET_FILENAME: &str = "filternet.exe";
#[cfg(not(windows))]
const FILTERNET_FILENAME: &str = "filternet";

const PREFLIGHT_TTL_SECS: u64 = 24 * 60 * 60;
const PREFLIGHT_MAX_NETWORKS: usize = 16;
const PREFLIGHT_TIMEOUT: Duration = Duration::from_millis(5_500);
const MAX_HTML_REPORT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NetworkPreFlightHint {
    pub quic_blocked: bool,
    pub sni_reset_confirmed: bool,
    pub anti_frag_trap: bool,
    pub tls_intercepted: bool,
    pub dns_poisoned: bool,
    pub https_rr_stripped: bool,
    pub working_evasions: Vec<String>,
    pub best_evasion_method: String,
    pub best_ech_dns: String,
    pub isp_verdict: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PreFlightEntry {
    hint: NetworkPreFlightHint,
    probed_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreFlightMemory {
    #[serde(default)]
    networks: BTreeMap<String, PreFlightEntry>,
}

impl PreFlightMemory {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let staging = path.with_extension("json.tmp");
        std::fs::write(&staging, body).map_err(|e| e.to_string())?;
        std::fs::rename(&staging, path).map_err(|e| e.to_string())
    }

    pub fn recall(&self, network: &str, now: u64) -> Option<NetworkPreFlightHint> {
        let entry = self.networks.get(network)?;
        if now.saturating_sub(entry.probed_at) >= PREFLIGHT_TTL_SECS {
            return None;
        }
        Some(entry.hint.clone())
    }

    pub fn record(&mut self, network: &str, hint: NetworkPreFlightHint, now: u64) {
        self.networks.insert(
            network.to_string(),
            PreFlightEntry { hint, probed_at: now },
        );
        self.prune(now);
    }

    fn prune(&mut self, now: u64) {
        self.networks
            .retain(|_, entry| now.saturating_sub(entry.probed_at) < PREFLIGHT_TTL_SECS);
        while self.networks.len() > PREFLIGHT_MAX_NETWORKS {
            let Some(oldest) = self
                .networks
                .iter()
                .min_by_key(|(_, entry)| entry.probed_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.networks.remove(&oldest);
        }
    }
}

pub fn preflight_memory_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|p| p.join("preflight-memory.json"))
}

pub fn load_cached_preflight(app: &AppHandle, network: &str) -> Option<NetworkPreFlightHint> {
    let path = preflight_memory_path(app)?;
    PreFlightMemory::load(&path).recall(network, route_memory::now_unix())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiagSummary {
    pub verdict: String,
    pub health_score: i32,
    pub censorship_severity: String,
    pub headline_en: String,
    pub headline_fa: String,
    pub findings_en: Vec<String>,
    pub findings_fa: Vec<String>,
    pub best_evasion_method: String,
    pub recommended_dns: String,
    pub quic_blocked: bool,
    pub sni_reset_confirmed: bool,
    pub anti_frag_trap: bool,
    pub dns_poisoned: bool,
    pub https_rr_stripped: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiagRecommendation {
    pub key: String,
    pub title: String,
    pub detail: String,
    pub action: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagState {
    pub status: String,
    pub percent: u32,
    pub stage: String,
    pub label: String,
    pub error: Option<String>,
    pub summary: Option<DiagSummary>,
    pub recommendations: Vec<DiagRecommendation>,
    pub pre_flight: Option<NetworkPreFlightHint>,
    pub html_report: Option<String>,
    pub run_id: u64,
}

impl Default for NetworkDiagState {
    fn default() -> Self {
        Self {
            status: "idle".into(),
            percent: 0,
            stage: String::new(),
            label: String::new(),
            error: None,
            summary: None,
            recommendations: Vec::new(),
            pre_flight: None,
            html_report: None,
            run_id: 0,
        }
    }
}

pub struct NetworkDiagManager {
    state: Arc<Mutex<NetworkDiagState>>,
    child: Arc<Mutex<Option<Child>>>,
    cancelled: Arc<AtomicBool>,
    seq: AtomicU64,
}

impl NetworkDiagManager {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(NetworkDiagState::default())),
            child: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
            seq: AtomicU64::new(0),
        }
    }

    pub fn stop(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum SidecarLine {
    Progress {
        stage: String,
        percent: u32,
        label: String,
    },
    Result {
        summary: DiagSummary,
        recommendations: Vec<DiagRecommendation>,
        #[serde(rename = "preFlight")]
        pre_flight: NetworkPreFlightHint,
        #[serde(rename = "htmlReport")]
        html_report: String,
    },
}

fn locate_binary(app: &AppHandle) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(path) = std::env::var("WHITEAESTHER_FILTERNET_PATH") {
        if !path.trim().is_empty() {
            candidates.push(PathBuf::from(path));
        }
    }
    if let Ok(resources) = app.path().resource_dir() {
        candidates.push(resources.join(FILTERNET_FILENAME));
        candidates.push(resources.join("binaries").join(FILTERNET_FILENAME));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join(FILTERNET_FILENAME));
        }
    }
    let dev_bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries");
    if let Ok(entries) = std::fs::read_dir(&dev_bin) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("filternet-") {
                candidates.push(entry.path());
            }
        }
    }
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("the FilterNet diagnostics binary is missing from this installation".into())
}

fn locate_regions_dir(app: &AppHandle) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(resources) = app.path().resource_dir() {
        candidates.push(resources.join("filternet-regions"));
        candidates.push(resources.join("filternet"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("filternet-regions"));
            candidates.push(parent.join("filternet"));
        }
    }
    candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("assets").join("filternet"));
    candidates.into_iter().find(|p| p.is_dir())
}

pub fn run_preflight_if_needed(
    app: &AppHandle,
    network: &str,
    has_proven_route: bool,
    engine_recently_failed: bool,
) -> Option<NetworkPreFlightHint> {
    let path = preflight_memory_path(app)?;
    let now = route_memory::now_unix();
    if let Some(cached) = PreFlightMemory::load(&path).recall(network, now) {
        return Some(cached);
    }
    if has_proven_route && !engine_recently_failed {
        return None;
    }
    let binary = locate_binary(app).ok()?;
    let mut command = Command::new(&binary);
    command
        .arg("--preflight")
        .arg("--region")
        .arg("auto")
        .arg("--timeout-ms")
        .arg("5000")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(dir) = locate_regions_dir(app) {
        command.arg("--regions-dir").arg(dir);
    }
    if let Some(dns) = route_memory::network_resolvers().first() {
        command.arg("--dns").arg(dns.to_string());
    }
    if let Some(gw) = route_memory::network_gateway() {
        command.arg("--gateway").arg(gw);
    }
    hide_console(&mut command);

    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(65_536).read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let bytes = match rx.recv_timeout(remaining) {
        Ok(b) => {
            let _ = child.wait();
            b
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let hint: NetworkPreFlightHint = serde_json::from_slice(&bytes).ok()?;
    let mut mem = PreFlightMemory::load(&path);
    mem.record(network, hint.clone(), route_memory::now_unix());
    let _ = mem.save(&path);
    Some(hint)
}

#[tauri::command]
pub fn start_network_diag(
    app: AppHandle,
    supervisor: State<'_, CoreSupervisor>,
    diag: State<'_, NetworkDiagManager>,
    region: String,
    quick: bool,
    redact_ips: bool,
    lang: Option<String>,
) -> Result<u64, String> {
    supervisor.require_idle("Disconnect before running network diagnosis.")?;
    let binary = locate_binary(&app)?;
    let norm_region = match region.trim().to_ascii_lowercase().as_str() {
        "ir" | "iran" => "ir",
        "global" | "world" => "global",
        _ => "auto",
    };
    let norm_lang = if lang.as_deref() == Some("fa") { "fa" } else { "en" };

    diag.stop();
    let run_id = diag.seq.fetch_add(1, Ordering::SeqCst) + 1;
    diag.cancelled.store(false, Ordering::SeqCst);
    {
        let mut st = diag.state.lock().map_err(|_| "diag lock poisoned".to_string())?;
        *st = NetworkDiagState {
            status: "running".into(),
            percent: 2,
            stage: "starting".into(),
            label: "Initializing network diagnostics".into(),
            run_id,
            ..Default::default()
        };
    }

    let mut command = Command::new(&binary);
    command
        .arg("--diagnose")
        .arg("--region")
        .arg(norm_region)
        .arg("--lang")
        .arg(norm_lang)
        .arg(format!("--quick={quick}"))
        .arg(format!("--redact-ips={redact_ips}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = locate_regions_dir(&app) {
        command.arg("--regions-dir").arg(dir);
    }
    if let Some(dns) = route_memory::network_resolvers().first() {
        command.arg("--dns").arg(dns.to_string());
    }
    if let Some(gw) = route_memory::network_gateway() {
        command.arg("--gateway").arg(gw);
    }
    hide_console(&mut command);

    let mut child = command.spawn().map_err(|e| format!("cannot start FilterNet: {e}"))?;
    let stdout = child.stdout.take().ok_or("cannot read FilterNet output")?;
    let stderr = child.stderr.take();
    if let Ok(mut guard) = diag.child.lock() {
        *guard = Some(child);
    }

    let state = diag.state.clone();
    let child_slot = diag.child.clone();
    let cancelled = diag.cancelled.clone();
    let app_handle = app.clone();
    let network_key = route_memory::current_network();

    thread::spawn(move || {
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        if let Some(err_stream) = stderr {
            let err_copy = stderr_buf.clone();
            thread::spawn(move || {
                let mut text = String::new();
                let _ = err_stream.take(16_384).read_to_string(&mut text);
                if let Ok(mut slot) = err_copy.lock() {
                    *slot = text.trim().to_string();
                }
            });
        }

        let mut got_result = false;
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(parsed) = serde_json::from_str::<SidecarLine>(&line) {
                match parsed {
                    SidecarLine::Progress { stage, percent, label } => {
                        if let Ok(mut st) = state.lock() {
                            if st.run_id == run_id && st.status == "running" {
                                st.stage = stage;
                                st.percent = percent.min(99);
                                st.label = label;
                            }
                        }
                    }
                    SidecarLine::Result { summary, recommendations, pre_flight, html_report } => {
                        got_result = true;
                        if let (Some(path), Some(net)) = (preflight_memory_path(&app_handle), &network_key) {
                            let mut mem = PreFlightMemory::load(&path);
                            mem.record(net, pre_flight.clone(), route_memory::now_unix());
                            let _ = mem.save(&path);
                        }
                        if let Ok(mut st) = state.lock() {
                            if st.run_id == run_id {
                                st.status = "done".into();
                                st.percent = 100;
                                st.stage = "done".into();
                                st.label = "Diagnostics complete".into();
                                st.summary = Some(summary);
                                st.recommendations = recommendations;
                                st.pre_flight = Some(pre_flight);
                                st.html_report = if html_report.is_empty() { None } else { Some(html_report) };
                            }
                        }
                    }
                }
            }
        }

        if let Ok(mut guard) = child_slot.lock() {
            if let Some(mut c) = guard.take() {
                let _ = c.wait();
            }
        }

        if !got_result {
            let was_cancelled = cancelled.load(Ordering::SeqCst);
            let err_msg = stderr_buf.lock().ok().map(|s| s.clone()).unwrap_or_default();
            if let Ok(mut st) = state.lock() {
                if st.run_id == run_id && st.status == "running" {
                    st.status = if was_cancelled { "cancelled" } else { "error" }.into();
                    st.stage = st.status.clone();
                    st.error = if was_cancelled {
                        None
                    } else if !err_msg.is_empty() {
                        Some(err_msg)
                    } else {
                        Some("Network diagnosis ended without a result.".into())
                    };
                }
            }
        }
    });

    Ok(run_id)
}

#[tauri::command]
pub fn poll_network_diag(diag: State<'_, NetworkDiagManager>) -> NetworkDiagState {
    diag.state.lock().map(|s| s.clone()).unwrap_or_default()
}

#[tauri::command]
pub fn cancel_network_diag(diag: State<'_, NetworkDiagManager>) -> bool {
    let was_running = diag
        .state
        .lock()
        .map(|s| s.status == "running")
        .unwrap_or(false);
    diag.stop();
    if let Ok(mut st) = diag.state.lock() {
        if st.status == "running" {
            st.status = "cancelled".into();
            st.stage = "cancelled".into();
            st.error = None;
        }
    }
    was_running
}

#[tauri::command]
pub fn clear_network_diag(diag: State<'_, NetworkDiagManager>) {
    diag.stop();
    if let Ok(mut st) = diag.state.lock() {
        *st = NetworkDiagState::default();
    }
}

#[tauri::command]
pub async fn save_html_report(
    app: AppHandle,
    contents: String,
    filename: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || save_html_report_blocking(&app, contents, filename))
        .await
        .map_err(|e| format!("saving HTML report failed: {e}"))?
}

fn save_html_report_blocking(
    app: &AppHandle,
    contents: String,
    filename: String,
) -> Result<String, String> {
    if contents.trim().is_empty() {
        return Err("the HTML report is empty".into());
    }
    if contents.len() > MAX_HTML_REPORT_BYTES {
        return Err("the HTML report is too large to save".into());
    }
    let name = sanitize_html_report_name(&filename)?;
    let directory = app
        .path()
        .app_config_dir()
        .map_err(|e| format!("cannot resolve app config directory: {e}"))?
        .join("reports");
    std::fs::create_dir_all(&directory)
        .map_err(|e| format!("cannot create the reports directory: {e}"))?;
    let path = directory.join(name);
    std::fs::write(&path, contents).map_err(|e| format!("cannot save the HTML report: {e}"))?;
    Ok(path.to_string_lossy().into_owned())
}

pub(crate) fn sanitize_html_report_name(filename: &str) -> Result<String, String> {
    let name = filename.trim();
    if name.is_empty() || name.len() > 128 || !name.ends_with(".html") {
        return Err("reports are saved as .html".into());
    }
    if name.starts_with('.')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("the report file name is invalid".into());
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_memory_round_trips_expires_and_evicts_oldest() {
        let mut mem = PreFlightMemory::default();
        let hint = NetworkPreFlightHint {
            quic_blocked: true,
            anti_frag_trap: true,
            best_ech_dns: "https://1.1.1.1/dns-query".into(),
            ..Default::default()
        };
        mem.record("net0", hint.clone(), 1_000);
        assert_eq!(mem.recall("net0", 1_060), Some(hint.clone()));
        assert_eq!(mem.recall("net0", 1_000 + PREFLIGHT_TTL_SECS), None);

        let path = std::env::temp_dir().join(format!("preflight-memory-{}.json", std::process::id()));
        mem.save(&path).unwrap();
        let loaded = PreFlightMemory::load(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded.recall("net0", 1_060), Some(hint));

        for i in 0..(PREFLIGHT_MAX_NETWORKS + 4) {
            mem.record(
                &format!("net-{i}"),
                NetworkPreFlightHint::default(),
                2_000 + i as u64,
            );
        }
        assert_eq!(mem.networks.len(), PREFLIGHT_MAX_NETWORKS);
        assert!(mem.recall("net-0", 2_100).is_none());
        assert!(mem.recall(&format!("net-{}", PREFLIGHT_MAX_NETWORKS + 3), 2_100).is_some());
    }

    #[test]
    fn html_report_name_validation_blocks_traversal() {
        assert_eq!(
            sanitize_html_report_name("whiteaesther-diagnosis-20261226-010000.html").unwrap(),
            "whiteaesther-diagnosis-20261226-010000.html"
        );
        assert!(sanitize_html_report_name("../evil.html").is_err());
        assert!(sanitize_html_report_name("report.txt").is_err());
        assert!(sanitize_html_report_name(".hidden.html").is_err());
    }
}
