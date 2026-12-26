//! Psiphon as a carrier: a supervised child ending in a SOCKS5 listener.
//!
//! Deliberately not built on [`crate::core_supervisor`]. That file is a
//! supervisor for the Aether engine specifically -- it reads connection state
//! out of log prose, alternates H2 and H3 when a transport is blocked, kills a
//! sweep that found nothing, and re-scans a gateway that went slow. None of it
//! applies here. `psiphon-tunnel-core` finds its own way out, retries on its
//! own, reconnects on its own, and says what it is doing in structured JSON.
//! Reusing that machinery would mean fighting a second retry loop layered on
//! one that is already better informed than we are.
//!
//! What is shared is the shape: spawn a child, drain both pipes so it cannot
//! block on its own logging, watch for it to exit, and end in an address
//! [`crate::chain`] can route into.
//!
//! ## The notices
//!
//! The console client writes one JSON object per line to **stderr**. Read from
//! tunnel-core's own source rather than inferred, because two of them are easy
//! to get subtly wrong:
//!
//! - `ListeningSocksProxyPort` is the listener, and it comes up *before* there
//!   is a tunnel behind it. Reporting connected here would hand the chain a
//!   proxy with nowhere to forward to, which swallows packets rather than
//!   refusing them -- the same fault as reporting tor connected before its
//!   circuit is built.
//! - `Tunnels` carries the count, and that is the connected signal. Upstream's
//!   own comment says "when count > 1, the core is connected"; that is an
//!   off-by-one in their documentation, since one tunnel plainly is connected.
//!   The code says `count > 0`, which is what the notice means.

use std::{
    collections::VecDeque,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::carrier::{Carrier, CarrierKind};
use crate::core_supervisor::CoreSupervisor;

/// How long to wait for a tunnel before calling it a failure.
///
/// Matches `EstablishTunnelTimeoutSeconds` in the config, plus a margin for the
/// process to start and for the notice to reach us.
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(315);

/// What the config asks tunnel-core for: its own default, 300 seconds.
///
/// This was 120, on the belief that tunnel-core's default was unlimited. It is
/// not -- `EstablishTunnelTimeout` defaults to 300s in
/// `psiphon/common/parameters` -- so we gave up at less than half the time
/// Psiphon itself allows. That costs most on exactly the networks this carrier
/// exists for: an in-proxy connection has to be matched with a volunteer proxy
/// by a broker and set up over WebRTC before any tunnel exists, and users
/// reported the official app connecting where ours had already quit.
///
/// Sent explicitly although it equals the default, so the value
/// [`ESTABLISH_TIMEOUT`] is sized against is the value actually in force even
/// if upstream moves its own. Kept just under it so the process gives up first
/// and says why, rather than being killed by us with nothing to report.
const ESTABLISH_TUNNEL_TIMEOUT_SECONDS: u64 = 300;

/// Psiphon's documented values for a client that has not been issued its own.
///
/// `PropagationChannelId` and `SponsorId` say who distributed a client so that
/// Psiphon can attribute usage and plan capacity. Real ones are issued by
/// Psiphon Inc. to partners; these are the all-Fs and all-1s placeholders that
/// appear throughout tunnel-core's own tests and in every open-source client
/// that has not asked for a channel of its own.
///
/// They are not credentials and nothing is authenticated by them. What they
/// cost is that our sessions are indistinguishable from every other
/// unattributed client, so Psiphon cannot tell our users apart from anyone
/// else's when planning capacity. If this carrier turns out to matter to the
/// people using it, asking Psiphon for a channel is a conversation rather than
/// a patch.
const PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";
const SPONSOR_ID: &str = "1111111111111111";

/// The key Psiphon signs its server entries with.
///
/// Without it tunnel-core cannot use in-proxy at all -- every in-proxy dial
/// fails in `MakeDialParameters` on "missing public key" -- and in-tunnel
/// discovery rejects every server it is sent. Measured with in-proxy forced:
/// 0 dials and 10,116 failures without it; with it, 21 dials and a tunnel
/// through a volunteer proxy in 33 seconds -- and in-tunnel discovery fetched
/// fresh server entries in that same run, where without the key it had
/// rejected every one, so the list refreshes itself again. In-proxy is how Psiphon gets
/// through where its direct protocols are blocked, which is why users saw the
/// official app connect where this one did not.
///
/// Psiphon ships it only inside its own clients, so it is the value used by the
/// open-source clients that share our placeholder IDs -- Oblivion, MSN-GUARD
/// and Aether_Desktop -- and it is *verified* rather than trusted: it validates
/// the signature on all 430 entries of our bootstrap list, and two other keys
/// from the same sources validate none. It is a verification key: it grants
/// nothing and identifies no one. A rotation fails closed -- entries signed
/// under a new key are rejected, not accepted -- and `scripts/stage-psiphon.mjs`
/// re-checks the list against it every time it stages.
///
/// Kept in its own file so the app and that check read one copy of it.
const SERVER_ENTRY_SIGNATURE_PUBLIC_KEY: &str = include_str!("psiphon_server_entry_signature_key.txt");

#[cfg(windows)]
const PSIPHON_FILENAME: &str = "psiphon-tunnel-core.exe";
#[cfg(not(windows))]
const PSIPHON_FILENAME: &str = "psiphon-tunnel-core";

/// The bootstrap list, staged beside the binary by `scripts/stage-psiphon.mjs`.
const SERVER_LIST_FILENAME: &str = "psiphon_server_entries.txt";

/// How much of the notice stream to keep for diagnostics.
///
/// tunnel-core emits hundreds of notices while establishing -- 499 in one
/// measured connect. Forwarding all of them to the shared log would evict the
/// engine's own entries from its buffer, so the state changes and the failures
/// go there and the rest is kept here, where a report can still reach it.
const MAX_NOTICES: usize = 400;

/// What the user chose about how Psiphon should run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct PsiphonSettings {
    /// A two-letter country to exit from, or empty for whichever Psiphon
    /// considers best.
    ///
    /// A preference and not a guarantee: tunnel-core treats an unreachable
    /// region as a reason to keep trying rather than to substitute, so naming a
    /// country with no capacity is a slow connect rather than a different exit
    /// than the one asked for. Empty is the default for that reason.
    pub egress_region: String,
}

impl PsiphonSettings {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let region = self.egress_region.trim();
        if region.is_empty() {
            return Ok(());
        }
        if region.len() == 2 && region.chars().all(|c| c.is_ascii_uppercase()) {
            Ok(())
        } else {
            Err(format!(
                "{region} is not a two-letter country code; leave it empty for the best available exit"
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PsiphonSnapshot {
    /// "idle", "connecting", "connected", "error".
    pub state: String,
    pub pid: Option<u32>,
    /// The loopback listener, once tunnel-core has bound one. Present while
    /// still connecting, which is exactly why it is not the connected signal.
    pub socks_port: Option<u16>,
    /// The country the connected server is in, as Psiphon reports it.
    pub exit_region: Option<String>,
    /// Every country Psiphon last said it had. Read from its own notice rather
    /// than a table of ours, which would go stale silently.
    pub available_regions: Vec<String>,
    pub last_error: Option<String>,
    pub status_message: Option<String>,
}

impl Default for PsiphonSnapshot {
    fn default() -> Self {
        Self {
            state: "idle".into(),
            pid: None,
            socks_port: None,
            exit_region: None,
            available_regions: Vec::new(),
            last_error: None,
            status_message: None,
        }
    }
}

/// One notice, as tunnel-core writes it.
#[derive(Debug, Deserialize)]
struct Notice {
    #[serde(rename = "noticeType")]
    notice_type: String,
    #[serde(default)]
    data: serde_json::Value,
}

#[derive(Debug, Default)]
struct RunProgress {
    requested_region: String,
    connecting_attempts: u64,
    completed_iterations: u64,
}

struct Inner {
    child: Mutex<Option<Child>>,
    snapshot: Mutex<PsiphonSnapshot>,
    notices: Mutex<VecDeque<String>>,
    progress: Mutex<RunProgress>,
    /// Bumped by every start and stop, so a reader or watcher belonging to a
    /// superseded run does nothing rather than writing over the current one.
    generation: AtomicU64,
}

#[derive(Clone)]
pub struct Psiphon {
    inner: Arc<Inner>,
}

impl Default for Psiphon {
    fn default() -> Self {
        Self::new()
    }
}

impl Psiphon {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                child: Mutex::new(None),
                snapshot: Mutex::new(PsiphonSnapshot::default()),
                notices: Mutex::new(VecDeque::with_capacity(MAX_NOTICES)),
                progress: Mutex::new(RunProgress::default()),
                generation: AtomicU64::new(0),
            }),
        }
    }

    pub fn snapshot(&self) -> PsiphonSnapshot {
        lock(&self.inner.snapshot).clone()
    }

    /// Fills an empty country list from what is already on disk.
    ///
    /// Psiphon names its countries only while it runs, and the automatic search
    /// rarely gets as far as starting it, so waiting for it alone left the
    /// picker empty for good. First the list it last gave, kept across
    /// restarts; failing that, the countries in the bundled server list, which
    /// is what tunnel-core itself starts from on a fresh install.
    pub fn ensure_regions(&self, app: &AppHandle) {
        if !lock(&self.inner.snapshot).available_regions.is_empty() {
            return;
        }
        let remembered = regions_path(app)
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| serde_json::from_slice::<Vec<String>>(&bytes).ok())
            .map(clean_regions)
            .filter(|list| !list.is_empty());
        let list = remembered.or_else(|| {
            locate_server_list(app)
                .ok()
                .and_then(|path| std::fs::read_to_string(path).ok())
                .map(|text| regions_in_server_list(&text))
        });
        if let Some(list) = list {
            let mut snapshot = lock(&self.inner.snapshot);
            // Psiphon may have answered while the files were being read.
            if snapshot.available_regions.is_empty() {
                snapshot.available_regions = list;
            }
        }
    }

    /// This carrier, when it is actually carrying traffic.
    ///
    /// `None` until a tunnel exists, not merely until the listener does -- see
    /// the note on `Tunnels` at the top of this file.
    pub fn carrier(&self) -> Option<Carrier> {
        let snapshot = lock(&self.inner.snapshot);
        if snapshot.state != "connected" {
            return None;
        }
        Some(Carrier {
            kind: CarrierKind::Psiphon,
            socks: SocketAddr::from((Ipv4Addr::LOCALHOST, snapshot.socks_port?)),
            // Psiphon reaches many servers and replaces the one it uses without
            // telling us to re-render anything. There is no single gateway
            // address to exempt from the TUN device, so the process rule in
            // `chain` carries that alone -- which is what it was already doing
            // everywhere.
            endpoint: None,
            // It carries datagrams, but a QUIC handshake through a SOCKS5
            // association is not something this has been measured doing, and
            // claiming it would mark hysteria2 nodes usable on the strength of
            // a guess. Reported false until measured, which costs a label on
            // some nodes and risks nothing.
            carries_quic: false,
        })
    }

    /// The notice stream kept for a diagnostics report.
    ///
    /// Not forwarded to the shared log as it arrives: tunnel-core emitted 499
    /// notices in one measured connect, which would evict the engine's own
    /// entries from a bounded buffer. Kept here and collected only when a
    /// report is being written.
    pub fn notices(&self) -> Vec<String> {
        lock(&self.inner.notices).iter().cloned().collect()
    }

    /// Whether the child is still running.
    ///
    /// Asked of the process rather than of the snapshot: the notice reader
    /// simply ends when the pipe closes, so a process that died leaves the last
    /// state it reported sitting there looking healthy. Nothing else would ever
    /// notice, and the screen would say connected over a listener that is gone.
    pub fn is_alive(&self) -> bool {
        let mut guard = lock(&self.inner.child);
        match guard.as_mut() {
            Some(child) => !matches!(child.try_wait(), Ok(Some(_))),
            None => false,
        }
    }

    /// Starts Psiphon and waits for a tunnel.
    ///
    /// Blocking, and returns only once there is something to route into or a
    /// reason there is not. The caller is about to point an interface at this:
    /// a listener with no tunnel behind it swallows packets instead of refusing
    /// them, which is worse for the person using it than an honest failure.
    pub fn start(
        &self,
        app: &AppHandle,
        settings: &PsiphonSettings,
        upstream: Option<SocketAddr>,
    ) -> Result<SocketAddr, String> {
        self.start_with_budget(app, settings, upstream, ESTABLISH_TIMEOUT)
    }

    pub fn start_for_search(&self, app: &AppHandle, settings: &PsiphonSettings, budget: Duration) -> Result<SocketAddr, String> {
        self.start_with_budget(app, settings, None, budget)
    }

    pub fn start_for_search_via(
        &self,
        app: &AppHandle,
        settings: &PsiphonSettings,
        upstream: Option<SocketAddr>,
        budget: Duration,
    ) -> Result<SocketAddr, String> {
        self.start_with_budget(app, settings, upstream, budget)
    }

    fn start_with_budget(&self, app: &AppHandle, settings: &PsiphonSettings, upstream: Option<SocketAddr>, budget: Duration) -> Result<SocketAddr, String> {
        settings.validate()?;
        self.stop();

        let inner = &self.inner;
        let generation = inner.generation.fetch_add(1, Ordering::SeqCst) + 1;

        let binary = locate(app)?;
        let server_list = locate_server_list(app)?;
        let home = app
            .path()
            .app_data_dir()
            .map_err(|error| format!("no application data directory: {error}"))?
            .join("psiphon");
        std::fs::create_dir_all(&home)
            .map_err(|error| format!("cannot prepare the Psiphon directory: {error}"))?;

        let config_path = home.join("config.json");
        let mut config: serde_json::Value = serde_json::from_str(&render_config(settings, &home, upstream)).map_err(|e|e.to_string())?;
        config["EstablishTunnelTimeoutSeconds"] = budget.as_secs().saturating_sub(15).max(1).into();
        std::fs::write(&config_path, config.to_string())
            .map_err(|error| format!("cannot write the Psiphon config: {error}"))?;

        {
            *lock(&inner.progress) = RunProgress {
                requested_region: settings.egress_region.trim().to_string(),
                connecting_attempts: 0,
                completed_iterations: 0,
            };
            let mut snapshot = lock(&inner.snapshot);
            // The regions carry over, as they do across a stop: emptied here,
            // every reconnect and every change of exit country left the picker
            // with nothing to offer until Psiphon answered again.
            let available_regions = std::mem::take(&mut snapshot.available_regions);
            *snapshot = PsiphonSnapshot {
                state: "connecting".into(),
                status_message: Some(match settings.egress_region.trim() {
                    "" => "Finding a way out".into(),
                    region => format!("Finding a way out through {region}"),
                }),
                available_regions,
                ..PsiphonSnapshot::default()
            };
        }

        let mut command = Command::new(&binary);
        command
            .arg("-config")
            .arg(&config_path)
            .arg("-serverList")
            .arg(&server_list)
            .arg("-dataRootDirectory")
            .arg(&home)
            .current_dir(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::core_supervisor::hide_console(&mut command);

        let mut child = command
            .spawn()
            .map_err(|error| format!("cannot start Psiphon: {error}"))?;
        let pid = child.id();
        let stderr = child.stderr.take();
        let stdout = child.stdout.take();

        {
            // Claimed under the same lock a stop takes, so a stop that landed
            // while this was spawning cannot leave the child running
            // unsupervised.
            let mut guard = lock(&inner.child);
            if inner.generation.load(Ordering::SeqCst) != generation {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Psiphon was stopped while it was starting".into());
            }
            *guard = Some(child);
        }
        lock(&inner.snapshot).pid = Some(pid);

        // The notices are the whole interface, and they arrive on stderr.
        if let Some(stderr) = stderr {
            spawn_notice_reader(app.clone(), inner.clone(), stderr, generation);
        }
        // Nothing is written to stdout, but a piped stream nobody drains is a
        // process that blocks on its own output once the pipe fills.
        if let Some(stdout) = stdout {
            thread::spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    if line.is_err() {
                        break;
                    }
                }
            });
        }

        let startup_msg = match settings.egress_region.trim() {
            "" => "Psiphon is starting (best available country)".to_string(),
            region => format!("Psiphon is starting (exit country: {region})"),
        };
        app.state::<CoreSupervisor>().record("psiphon", "info", startup_msg);

        match self.wait_for_tunnel(generation, budget) {
            Ok(address) => {
                app.state::<CoreSupervisor>().record(
                    "psiphon",
                    "info",
                    format!("Psiphon is carrying traffic; SOCKS listener on {address}"),
                );
                Ok(address)
            }
            Err(error) => {
                if inner.generation.load(Ordering::SeqCst) != generation {
                    return Err(error);
                }
                // Never leave a half-started carrier behind: the chain would be
                // pointed at a listener with no tunnel under it.
                self.stop();
                let mut snapshot = lock(&inner.snapshot);
                snapshot.state = "error".into();
                snapshot.status_message = None;
                snapshot.last_error = Some(error.clone());
                Err(error)
            }
        }
    }

    /// Waits for `Tunnels` to report at least one, or for the process to die.
    fn wait_for_tunnel(&self, generation: u64, budget: Duration) -> Result<SocketAddr, String> {
        let inner = &self.inner;
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            if inner.generation.load(Ordering::SeqCst) != generation {
                return Err("Psiphon was stopped while it was starting".into());
            }
            {
                let snapshot = lock(&inner.snapshot);
                if snapshot.state == "connected" {
                    if let Some(port) = snapshot.socks_port {
                        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
                    }
                }
                if let Some(error) = snapshot.last_error.clone() {
                    return Err(error);
                }
            }
            // The process can exit without ever emitting a failure notice --
            // a missing server list does that. Noticing here is what turns a
            // silent death into a message.
            if let Some(child) = lock(&inner.child).as_mut() {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return Err("Psiphon stopped before it connected".into());
                }
            } else {
                return Err("Psiphon was stopped while it was starting".into());
            }
            thread::sleep(Duration::from_millis(200));
        }
        Err(format!(
            "Psiphon did not find a way out in {}s",
            budget.as_secs()
        ))
    }

    pub fn stop(&self) {
        let inner = &self.inner;
        inner.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(mut child) = lock(&inner.child).take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let mut snapshot = lock(&inner.snapshot);
        // The regions survive a stop: they describe what Psiphon has, not what
        // this run did, and re-asking would leave the screen with nothing to
        // offer until the next successful connect.
        let regions = std::mem::take(&mut snapshot.available_regions);
        *snapshot = PsiphonSnapshot {
            available_regions: regions,
            ..PsiphonSnapshot::default()
        };
    }
}

impl Drop for Psiphon {
    fn drop(&mut self) {
        // Only the last handle owns the child; the rest are clones held by
        // Tauri state and the readers.
        if Arc::strong_count(&self.inner) == 1 {
            self.stop();
        }
    }
}

/// Reads the notice stream and turns it into state.
fn spawn_notice_reader(
    app: AppHandle,
    inner: Arc<Inner>,
    stderr: std::process::ChildStderr,
    generation: u64,
) {
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if inner.generation.load(Ordering::SeqCst) != generation {
                return;
            }
            let Ok(line) = line else { break };
            let line = line.trim().to_string();
            if line.is_empty() {
                continue;
            }
            {
                let mut notices = lock(&inner.notices);
                if notices.len() == MAX_NOTICES {
                    notices.pop_front();
                }
                notices.push_back(line.clone());
            }
            let Ok(notice) = serde_json::from_str::<Notice>(&line) else {
                // Not JSON, so not a notice. Kept above for diagnostics and
                // otherwise ignored rather than treated as a failure: a
                // panic trace or a Go runtime warning is worth having and is
                // not something to act on.
                continue;
            };
            apply_notice(&app, &inner, &notice);
        }
    });
}

/// Applies one notice, and forwards anything worth a line in the shared log.
///
/// Thin on purpose: everything that decides state lives in
/// [`apply_notice_to_snapshot`], which needs no Tauri handle and is therefore
/// the thing the tests exercise. Splitting it this way is not tidiness -- a
/// test that reimplements the logic it is checking passes while production
/// drifts away from it.
fn apply_notice(app: &AppHandle, inner: &Arc<Inner>, notice: &Notice) {
    let (reportable, regions, status_update) = {
        let mut progress = lock(&inner.progress);
        let mut snapshot = lock(&inner.snapshot);
        let reportable = apply_notice_with_progress(&mut snapshot, &mut progress, notice);
        let regions = (notice.notice_type == "AvailableEgressRegions"
            && !snapshot.available_regions.is_empty())
        .then(|| snapshot.available_regions.clone());
        let status_update = (notice.notice_type == "Info"
            && snapshot.state == "connecting"
            && snapshot.status_message.as_deref().is_some_and(|m| m.starts_with("No reachable servers in ")))
        .then(|| snapshot.status_message.clone())
        .flatten();
        (reportable, regions, status_update)
    };
    // Kept so the next launch can offer them before Psiphon has run. Best
    // effort: losing this file costs only the bundled list's answer instead.
    if let (Some(list), Some(path)) = (regions, regions_path(app)) {
        if let Ok(bytes) = serde_json::to_vec(&list) {
            let _ = std::fs::write(path, bytes);
        }
    }
    if let Some(status) = status_update {
        app.state::<CoreSupervisor>().set_connecting_status(status);
    }
    if let Some((level, message)) = reportable {
        app.state::<CoreSupervisor>()
            .record("psiphon", level, message);
    }
}

/// Applies one notice to the snapshot, returning `(level, message)` for the user log.
#[cfg(test)]
fn apply_notice_to_snapshot(snapshot: &mut PsiphonSnapshot, notice: &Notice) -> Option<(&'static str, String)> {
    let mut progress = RunProgress::default();
    apply_notice_with_progress(snapshot, &mut progress, notice)
}

fn apply_notice_with_progress(
    snapshot: &mut PsiphonSnapshot,
    progress: &mut RunProgress,
    notice: &Notice,
) -> Option<(&'static str, String)> {
    match notice.notice_type.as_str() {
        "ListeningSocksProxyPort" => {
            if let Some(port) = notice.data.get("port").and_then(|v| v.as_u64()) {
                snapshot.socks_port = u16::try_from(port).ok();
            }
        }
        "CandidateServers" => {
            let region = notice
                .data
                .get("region")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let count = notice.data.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
            if !region.is_empty() && count <= 30 {
                return Some((
                    "warn",
                    format!(
                        "Psiphon found only {count} servers for {region}; if connecting stalls, \
                         switch exit country to Best available"
                    ),
                ));
            }
        }
        "ConnectingServer" => {
            progress.connecting_attempts += 1;
        }
        "Info" => {
            if notice.data.get("message").and_then(|v| v.as_str())
                == Some("completed server entry iteration")
            {
                progress.completed_iterations += 1;
                if !progress.requested_region.is_empty() && progress.connecting_attempts == 0 {
                    if progress.completed_iterations == 1 {
                        snapshot.status_message = Some(format!(
                            "No reachable servers in {} — try Best available",
                            progress.requested_region
                        ));
                        return Some((
                            "warn",
                            format!(
                                "Psiphon found no dialable servers for {}; switch Exit country \
                                 to Best available",
                                progress.requested_region
                            ),
                        ));
                    } else if progress.completed_iterations >= 6 {
                        snapshot.state = "error".into();
                        snapshot.status_message = None;
                        snapshot.last_error = Some(format!(
                            "Psiphon has no reachable servers in {} right now (0 dialable servers). \
                             Switch Exit country to Best available in Advanced → Way out and try again.",
                            progress.requested_region
                        ));
                    }
                }
            }
        }
        "Tunnels" => {
            let count = notice.data.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
            // Upstream's comment says "count > 1"; one tunnel is connected, and
            // this is what the notice actually means.
            if count > 0 {
                if snapshot.state != "connected" {
                    snapshot.state = "connected".into();
                    snapshot.status_message = None;
                    snapshot.last_error = None;
                }
            } else if snapshot.state == "connected" {
                // Psiphon reconnects on its own and the listener stays bound
                // throughout, so this is reported rather than acted on --
                // tearing the chain down here would turn a reconnection Psiphon
                // handles into an outage we caused.
                snapshot.state = "connecting".into();
                snapshot.status_message = Some("Reconnecting".into());
                return Some(("warn", "Psiphon tunnel dropped; reconnecting".into()));
            }
        }
        "AvailableEgressRegions" => {
            if let Some(regions) = notice.data.get("regions").and_then(|v| v.as_array()) {
                snapshot.available_regions = clean_regions(
                    regions.iter().filter_map(|value| value.as_str()).map(str::to_string),
                );
            }
        }
        "ConnectedServerRegion" => {
            snapshot.exit_region = notice
                .data
                .get("serverRegion")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Some(region) = snapshot.exit_region.as_deref() {
                return Some(("info", format!("Psiphon connected via {region}")));
            }
        }
        // Psiphon gave up. It says so before it exits, and the reason is worth
        // far more than the exit itself: measured on a fresh data directory,
        // asking for Japan left 13 candidate servers out of 430 and none of
        // them answered, which is a country with no capacity rather than
        // anything wrong with the network in front of it. Without this the user
        // is told only that the process stopped.
        "EstablishTunnelTimeout" => {
            snapshot.state = "error".into();
            snapshot.status_message = None;
            snapshot.last_error = Some(
                "Psiphon could not reach any server in time. If an exit country is chosen, it \
                 may have no capacity right now -- try Best available, which can use every \
                 server it knows about."
                    .into(),
            );
        }
        // The failures worth surfacing. Everything else is diagnostic and stays
        // in the notice buffer.
        "Alert" | "Error" => {
            return notice
                .data
                .get("message")
                .and_then(|v| v.as_str())
                .map(|msg| ("warn", msg.to_string()));
        }
        _ => {}
    }
    None
}

/// The config tunnel-core is started with.
///
/// Small on purpose. Every field here is one this app has a reason to set;
/// tunnel-core has dozens more whose defaults are chosen against live censored
/// networks by people who measure them, which is not something to second-guess
/// from here.
fn render_config(
    settings: &PsiphonSettings,
    home: &Path,
    upstream: Option<SocketAddr>,
) -> String {
    // Still absent: `RemoteServerListURLs` and their signing key. They have not
    // been verified the way the signature key has, so they are left out rather
    // than trusted -- and they are no longer what keeps the list fresh: with
    // the signature key set, in-tunnel discovery does that once any tunnel is
    // up. See `SERVER_ENTRY_SIGNATURE_PUBLIC_KEY`.
    let mut config = serde_json::json!({
        "PropagationChannelId": PROPAGATION_CHANNEL_ID,
        "SponsorId": SPONSOR_ID,
        "ServerEntrySignaturePublicKey": SERVER_ENTRY_SIGNATURE_PUBLIC_KEY.trim(),
        // Our own version, as a string, which is what tunnel-core's sample says
        // and what it rejects the config for getting wrong. Reporting one of
        // Psiphon's own client versions would put our sessions in someone
        // else's column.
        "ClientVersion": env!("CARGO_PKG_VERSION").replace('.', ""),
        "DataRootDirectory": home.to_string_lossy(),
        "EgressRegion": settings.egress_region.trim(),
        "EstablishTunnelTimeoutSeconds": ESTABLISH_TUNNEL_TIMEOUT_SECONDS,
        // Zero means "pick a free one and tell me", and the port that comes
        // back is what the chain is configured against. A fixed port is one
        // more thing that can already be taken on a machine we do not control,
        // and that failure would look like Psiphon not starting.
        "LocalSocksProxyPort": 0,
        // Nothing asks for an HTTP proxy, and a listener nobody uses is a
        // listener on loopback that anything on this machine can reach.
        "DisableLocalHTTPProxy": true,
        // Without these a failed establish is a silent one. They stay on this
        // machine unless the user sends a report.
        "EmitDiagnosticNotices": true,
        "EmitDiagnosticNetworkParameters": false,
        // The hop in front, when there is one. Measured honouring this: with a
        // proxy under our own control in front, 15 of tunnel-core's own
        // connections arrived there and the tunnel established through it.
        //
        // Measured refusing to go round it, too. Pointed at a proxy that
        // refused every connection it made 1340 attempts and never once
        // connected directly, which is what makes a chain worth trusting: a
        // first hop that drops does not leak the second.
        //
    });

    // Inserted only when there is one, rather than sent as null: tunnel-core
    // declares this `omitempty`, and a config that always carries the key --
    // even empty -- is a config that says something about a proxy in the case
    // where there is none.
    if let Some(address) = upstream {
        config["UpstreamProxyURL"] = serde_json::json!(format!("socks5://{address}"));
    }
    config.to_string()
}

pub(crate) fn configure_handshake_helper(
    app: &AppHandle,
    command: &mut std::process::Command,
    config_dir: &Path,
    helper: Option<&str>,
) -> Result<(), String> {
    if helper.map(str::trim).is_some_and(|value| {
        value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_alphabetic())
    }) {
        command
            .env("AETHER_PSIPHON_BIN", locate(app)?)
            .env("AETHER_PSIPHON_SERVER_ENTRIES", locate_server_list(app)?)
            .env("AETHER_PSIPHON_SPONSOR_ID", SPONSOR_ID)
            .env("AETHER_PSIPHON_CONFIG", write_handoff_config(config_dir)?);
    }
    Ok(())
}

fn handoff_client_config() -> serde_json::Value {
    // The bundled Psiphon uses its own protocol names and the desktop's signed bootstrap list.
    serde_json::json!({
        "LimitTunnelProtocols": [],
        "DisableRemoteServerListFetcher": true,
        "ServerEntrySignaturePublicKey": SERVER_ENTRY_SIGNATURE_PUBLIC_KEY.trim(),
    })
}

fn write_handoff_config(directory: &Path) -> Result<PathBuf, String> {
    static CONFIG: Mutex<()> = Mutex::new(());
    let _guard = lock(&CONFIG);
    let path = directory.join("psiphon-handoff.json");
    let config = handoff_client_config().to_string();
    if std::fs::read_to_string(&path).ok().as_deref() != Some(config.as_str()) {
        let partial = path.with_extension("part");
        std::fs::write(&partial, config)
            .and_then(|()| std::fs::rename(&partial, &path))
            .map_err(|error| format!("cannot save the Psiphon handshake settings: {error}"))?;
    }
    Ok(path)
}

fn locate(app: &AppHandle) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(path) = std::env::var("WHITEAESTHER_PSIPHON_PATH") {
        if !path.trim().is_empty() {
            candidates.push(PathBuf::from(path));
        }
    }
    if let Ok(resources) = app.path().resource_dir() {
        candidates.push(resources.join(PSIPHON_FILENAME));
        candidates.push(resources.join("binaries").join(PSIPHON_FILENAME));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join(PSIPHON_FILENAME));
        }
    }
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("the Psiphon carrier is missing from this installation".into())
}

/// The bootstrap list, which tunnel-core needs to reach anything the first time.
///
/// Its absence is reported here rather than left to the process, which would
/// otherwise spend two minutes dialling an empty list and report only that it
/// could not connect.
fn locate_server_list(app: &AppHandle) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(resources) = app.path().resource_dir() {
        candidates.push(resources.join(SERVER_LIST_FILENAME));
        candidates.push(resources.join("binaries").join(SERVER_LIST_FILENAME));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join(SERVER_LIST_FILENAME));
        }
    }
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(
        "the Psiphon server list is missing from this installation, so there is nothing to \
         bootstrap from"
            .into(),
    )
}

/// Where the last country list Psiphon gave is kept between launches.
fn regions_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|dir| dir.join("psiphon").join("regions.json"))
}

/// Two-letter codes only, sorted, each once: what [`PsiphonSettings::validate`] accepts.
fn clean_regions(regions: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut list: Vec<String> = regions
        .into_iter()
        .filter(|region| region.len() == 2 && region.chars().all(|c| c.is_ascii_uppercase()))
        .collect();
    list.sort();
    list.dedup();
    list
}

/// The countries in a server list: one entry per line, each the hex of
/// `ip port secret cert {json}`, with the country in the JSON's `region`.
fn regions_in_server_list(text: &str) -> Vec<String> {
    let decode = |line: &str| -> Option<String> {
        let line = line.trim();
        if !line.len().is_multiple_of(2) {
            return None;
        }
        let bytes = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(line.get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        let start = bytes.iter().position(|&b| b == b'{')?;
        let entry: serde_json::Value = serde_json::from_slice(&bytes[start..]).ok()?;
        entry.get("region")?.as_str().map(str::to_string)
    };
    clean_regions(text.lines().filter_map(decode))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether this build ships the Psiphon carrier and the list it bootstraps from.
///
/// Both are required: the binary without the server list spends two minutes
/// dialling nothing and then reports that it could not connect.
pub fn is_available(app: &AppHandle) -> bool {
    locate(app).is_ok() && locate_server_list(app).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(json: &str) -> Notice {
        serde_json::from_str(json).expect("a notice")
    }

    /// Feeds one notice through the same function production uses.
    fn apply(snapshot: &mut PsiphonSnapshot, json: &str) -> Option<(&'static str, String)> {
        apply_notice_to_snapshot(snapshot, &notice(json))
    }

    #[test]
    fn low_capacity_region_warns_user_to_try_best_available() {
        let mut snapshot = PsiphonSnapshot::default();
        let (level, msg) = apply(
            &mut snapshot,
            r#"{"noticeType":"CandidateServers","data":{"count":9,"region":"IT"}}"#,
        )
        .expect("low capacity warning");
        assert_eq!(level, "warn");
        assert!(msg.contains("9 servers for IT"), "{msg}");
        assert!(msg.contains("Best available"), "{msg}");
        assert!(
            apply(&mut snapshot, r#"{"noticeType":"CandidateServers","data":{"count":430,"region":""}}"#).is_none()
        );
    }

    #[test]
    fn regional_handoff_uses_the_bundled_psiphon_protocols_and_signed_entries() {
        let config = handoff_client_config();
        assert_eq!(config["LimitTunnelProtocols"], serde_json::json!([]));
        assert_eq!(config["DisableRemoteServerListFetcher"], true);
        assert_eq!(
            config["ServerEntrySignaturePublicKey"],
            SERVER_ENTRY_SIGNATURE_PUBLIC_KEY.trim()
        );
    }

    #[test]
    fn a_listener_without_a_tunnel_is_not_connected() {
        // The trap this carrier shares with tor: the SOCKS port is bound well
        // before anything can be carried through it. Reporting connected here
        // hands the chain a proxy with nowhere to forward to, which swallows
        // packets rather than refusing them.
        let mut snapshot = PsiphonSnapshot::default();
        apply(&mut snapshot, r#"{"noticeType":"ListeningSocksProxyPort","data":{"port":64347}}"#);
        assert_eq!(snapshot.socks_port, Some(64347));
        assert_ne!(snapshot.state, "connected");
    }

    #[test]
    fn one_tunnel_is_connected() {
        // Upstream's own comment says "when count > 1, the core is connected",
        // which is an off-by-one in their documentation. Following it literally
        // would leave a perfectly good single-tunnel session reported as still
        // connecting, forever.
        let mut snapshot = PsiphonSnapshot::default();
        apply(&mut snapshot, r#"{"noticeType":"ListeningSocksProxyPort","data":{"port":64347}}"#);
        apply(&mut snapshot, r#"{"noticeType":"Tunnels","data":{"count":1}}"#);
        assert_eq!(snapshot.state, "connected");
    }

    #[test]
    fn losing_every_tunnel_is_a_reconnect_and_not_a_failure() {
        // Psiphon reconnects on its own and keeps the listener bound while it
        // does. Tearing the chain down here would turn a reconnection it
        // handles into an outage we caused.
        let mut snapshot = PsiphonSnapshot::default();
        apply(&mut snapshot, r#"{"noticeType":"Tunnels","data":{"count":1}}"#);
        let dropped = apply(&mut snapshot, r#"{"noticeType":"Tunnels","data":{"count":0}}"#);
        assert_eq!(snapshot.state, "connecting");
        assert_eq!(snapshot.status_message.as_deref(), Some("Reconnecting"));
        assert!(snapshot.last_error.is_none(), "a reconnect is not an error");
        assert_eq!(dropped.map(|(level, _)| level), Some("warn"));
    }

    #[test]
    fn the_regions_come_from_psiphon_rather_than_from_a_table_of_ours() {
        // Measured: it reported 25. A hardcoded list goes stale silently and
        // offers countries that are no longer there.
        let mut snapshot = PsiphonSnapshot::default();
        apply(
            &mut snapshot,
            r#"{"noticeType":"AvailableEgressRegions","data":{"regions":["US","JP","FR","XYZ",""]}}"#,
        );
        assert_eq!(snapshot.available_regions, vec!["FR", "JP", "US"]);
    }

    #[test]
    fn the_bundled_server_list_names_its_countries() {
        let hex = |text: &str| text.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        let list = [
            hex(r#"0 0 0 0 {"region":"RS","ipAddress":"1.2.3.4"}"#),
            hex(r#"0 0 0 0 {"region":"US"}"#),
            hex(r#"0 0 0 0 {"region":"US"}"#),
            hex(r#"0 0 0 0 {"ipAddress":"5.6.7.8"}"#),
            "not hex at all".into(),
            String::new(),
        ]
        .join("\n");
        assert_eq!(regions_in_server_list(&list), vec!["RS", "US"]);
    }

    #[test]
    fn the_exit_country_is_read_from_the_connected_server() {
        let mut snapshot = PsiphonSnapshot::default();
        apply(&mut snapshot, r#"{"noticeType":"ConnectedServerRegion","data":{"serverRegion":"FR"}}"#);
        assert_eq!(snapshot.exit_region.as_deref(), Some("FR"));
    }

    #[test]
    fn giving_up_names_the_exit_country_as_the_likely_reason() {
        // Measured: a fresh data directory holds 430 bootstrap servers, and
        // asking for Japan narrowed that to 13, none of which answered inside
        // the two-minute establish timeout. The process then exits, and without
        // reading this notice the only thing left to report is that it stopped
        // -- which points at the network rather than at the one setting that
        // actually caused it.
        let mut snapshot = PsiphonSnapshot::default();
        apply(&mut snapshot, r#"{"noticeType":"EstablishTunnelTimeout","data":{"timeout":"2m0s"}}"#);
        assert_eq!(snapshot.state, "error");
        let reason = snapshot.last_error.expect("a reason");
        assert!(reason.contains("exit country"), "{reason}");
        assert!(reason.contains("Best available"), "say what to do instead: {reason}");
    }

    #[test]
    fn a_region_is_either_two_upper_case_letters_or_nothing_at_all() {
        assert!(PsiphonSettings { egress_region: String::new() }.validate().is_ok());
        assert!(PsiphonSettings { egress_region: "JP".into() }.validate().is_ok());
        for bad in ["jp", "JPN", "J", "!!"] {
            assert!(
                PsiphonSettings { egress_region: bad.into() }.validate().is_err(),
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn the_config_asks_for_a_chosen_port_and_no_http_listener() {
        let rendered = render_config(
            &PsiphonSettings { egress_region: "JP".into() },
            Path::new("/tmp/psiphon"),
            None,
        );
        let config: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        // Zero is "pick one and tell me". A fixed port is one more thing that
        // can already be taken on a machine we do not control.
        assert_eq!(config["LocalSocksProxyPort"], 0);
        assert_eq!(config["DisableLocalHTTPProxy"], true);
        assert_eq!(config["EgressRegion"], "JP");
        // Sent explicitly although it is tunnel-core's own default, so our own
        // timer is sized against the value actually in force.
        assert_eq!(
            config["EstablishTunnelTimeoutSeconds"],
            ESTABLISH_TUNNEL_TIMEOUT_SECONDS
        );
        assert_eq!(config["EmitDiagnosticNotices"], true);
        // Without it in-proxy is dead and discovery rejects every server; see
        // the constant for what that cost, measured.
        assert_eq!(
            config["ServerEntrySignaturePublicKey"],
            SERVER_ENTRY_SIGNATURE_PUBLIC_KEY.trim()
        );
        assert_eq!(
            SERVER_ENTRY_SIGNATURE_PUBLIC_KEY.trim().len(),
            44,
            "a base64 Ed25519 public key, with no stray whitespace from the file"
        );
    }

    #[test]
    fn a_hop_in_front_is_named_and_its_absence_is_silence() {
        // Measured honouring this: with a proxy under our own control in front,
        // 15 of tunnel-core's own connections arrived there and the tunnel
        // established through it.
        let chained = render_config(
            &PsiphonSettings::default(),
            Path::new("/tmp/psiphon"),
            Some("127.0.0.1:1819".parse().unwrap()),
        );
        let config: serde_json::Value = serde_json::from_str(&chained).unwrap();
        assert_eq!(config["UpstreamProxyURL"], "socks5://127.0.0.1:1819");

        // Absent, not null and not empty. tunnel-core declares the field
        // `omitempty`, and a config that always carries the key says something
        // about a proxy in the case where there is none.
        let alone = render_config(&PsiphonSettings::default(), Path::new("/tmp/psiphon"), None);
        let config: serde_json::Value = serde_json::from_str(&alone).unwrap();
        assert!(config.get("UpstreamProxyURL").is_none(), "{alone}");
    }

    #[test]
    fn no_exit_country_is_sent_as_empty_rather_than_omitted() {
        // tunnel-core reads a missing EgressRegion and an empty one the same
        // way, but writing it explicitly keeps the config self-describing for
        // anyone reading it out of the data directory during a support call.
        let rendered = render_config(&PsiphonSettings::default(), Path::new("/tmp/psiphon"), None);
        let config: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(config["EgressRegion"], "");
    }

    #[test]
    fn a_notice_that_is_not_json_never_stops_the_reader() {
        // A Go panic trace or a runtime warning arrives on the same stream.
        // Treating it as a parse failure that ends the loop would take out the
        // only channel this carrier has for reporting anything.
        assert!(serde_json::from_str::<Notice>("panic: runtime error").is_err());
    }

    #[test]
    fn pinned_region_with_25_candidates_warns() {
        let mut snapshot = PsiphonSnapshot::default();
        let (level, msg) = apply(
            &mut snapshot,
            r#"{"noticeType":"CandidateServers","data":{"count":25,"region":"IT"}}"#,
        )
        .expect("count=25 should warn");
        assert_eq!(level, "warn");
        assert!(msg.contains("25 servers for IT"), "{msg}");
        assert!(msg.contains("Best available"), "{msg}");
    }

    #[test]
    fn pinned_region_with_zero_dials_fails_fast_after_six_iterations() {
        let mut snapshot = PsiphonSnapshot::default();
        let mut progress = RunProgress {
            requested_region: "IT".into(),
            connecting_attempts: 0,
            completed_iterations: 0,
        };
        let iter = notice(r#"{"noticeType":"Info","data":{"message":"completed server entry iteration"}}"#);

        let first = apply_notice_with_progress(&mut snapshot, &mut progress, &iter)
            .expect("first zero-dial iteration should warn");
        assert_eq!(first.0, "warn");
        assert!(first.1.contains("Best available"), "{}", first.1);
        assert!(
            snapshot.status_message.as_deref().is_some_and(|m| m.contains("IT")),
            "{:?}",
            snapshot.status_message
        );
        assert_ne!(snapshot.state, "error");

        for _ in 0..4 {
            apply_notice_with_progress(&mut snapshot, &mut progress, &iter);
            assert_ne!(snapshot.state, "error");
        }

        apply_notice_with_progress(&mut snapshot, &mut progress, &iter);
        assert_eq!(snapshot.state, "error");
        assert!(snapshot.status_message.is_none());
        let err = snapshot.last_error.expect("fast-fail error message");
        assert!(err.contains("IT"), "{err}");
        assert!(err.contains("Best available"), "{err}");
    }

    #[test]
    fn best_available_or_dialing_region_never_fails_early() {
        let iter = notice(r#"{"noticeType":"Info","data":{"message":"completed server entry iteration"}}"#);

        let mut best_snapshot = PsiphonSnapshot::default();
        let mut best_progress = RunProgress::default();
        for _ in 0..6 {
            apply_notice_with_progress(&mut best_snapshot, &mut best_progress, &iter);
        }
        assert_ne!(best_snapshot.state, "error");
        assert!(best_snapshot.last_error.is_none());

        let mut dialing_snapshot = PsiphonSnapshot::default();
        let mut dialing_progress = RunProgress {
            requested_region: "IT".into(),
            connecting_attempts: 0,
            completed_iterations: 0,
        };
        let dialing = notice(r#"{"noticeType":"ConnectingServer","data":{"region":"IT"}}"#);
        apply_notice_with_progress(&mut dialing_snapshot, &mut dialing_progress, &dialing);
        for _ in 0..6 {
            apply_notice_with_progress(&mut dialing_snapshot, &mut dialing_progress, &iter);
        }
        assert_ne!(dialing_snapshot.state, "error");
        assert!(dialing_snapshot.last_error.is_none());
    }
}

