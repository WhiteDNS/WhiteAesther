//! Multi-stage intelligent Automatic connection search.
//!
//! Stage 0: FilterNet pre-flight ISP fingerprinting (cached 24h, bounded 5.5s, offline region JSONs).
//! Stage 0.5: Fast retry of a remembered mixed two-hop chain or direct Exit Chain.
//! Stage 1: Concurrent solo race across Aether (adaptive + FilterNet-ordered recipes),
//!          Cloudflare Worker (when ready), Psiphon, and Tor.
//! Stage 2: Sequential mixed two-hop chain escalation (up to 6 pairs, respecting identity & availability).
//! Stage 3: Direct Exit Chain fallback (when enabled with configured nodes).
use crate::{
    carrier::CarrierKind,
    carrier_probe::{answers_any, carries_verified_traffic_unless},
    chain::{Chain, ChainRequest, ChainSettings},
    core_supervisor::{engine_command, listen_port, resolve_core_path, CoreProfile, CoreSupervisor},
    network_diag::{self, NetworkPreFlightHint},
    recovery::{self, EngineRecipe},
    route_memory::{self, Recall, Remedy, Route, RouteMemory},
    tor::{BridgeMode, TorSettings},
};
use serde::Serialize;
use std::{
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    process::Child,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Manager, State};

const POLL: Duration = Duration::from_millis(200);
const ENGINE_GRACE: Duration = Duration::from_secs(3);
const MAX_AUTO_SEARCH_BUDGET: Duration = Duration::from_secs(900);
const MAX_SOLO_RACE_BUDGET: Duration = Duration::from_secs(600);
const MIXED_CHAIN_BUDGET: Duration = Duration::from_secs(40);
const DIRECT_EXIT_CHAIN_BUDGET: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaneOutcome {
    pub carrier: String,
    pub transport: Option<String>,
    pub outcome: String,
    pub detail: Option<String>,
    pub seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RaceReport {
    pub winner: Option<RaceWinner>,
    pub lanes: Vec<LaneOutcome>,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RaceWinner {
    pub carrier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_carrier: Option<String>,
    #[serde(default)]
    pub direct_exit_chain: bool,
    pub masque_transport: Option<String>,
    pub protocol: Option<String>,
    pub fragment_client_hello: Option<bool>,
    pub ech: Option<String>,
    pub endpoint_mode: Option<String>,
    pub peer: Option<String>,
    pub recipe: Option<EngineRecipe>,
    pub tor: Option<TorSettings>,
    pub seconds: u64,
}

fn parse_carrier(name: &str) -> CarrierKind {
    match name {
        "psiphon" => CarrierKind::Psiphon,
        "tor" => CarrierKind::Tor,
        "worker" => CarrierKind::Worker,
        _ => CarrierKind::Aether,
    }
}

impl RaceWinner {
    pub(crate) fn apply(&self, base: &CoreProfile) -> CoreProfile {
        let mut profile = self
            .recipe
            .as_ref()
            .map(|r| r.apply(base))
            .unwrap_or_else(|| base.clone());
        profile.direct_exit_chain = self.direct_exit_chain;
        if self.direct_exit_chain {
            profile.chain.through_tunnel = false;
            return profile;
        }
        profile.carriers = crate::carrier::CarrierChain {
            first: parse_carrier(&self.carrier),
            second: self.second_carrier.as_deref().map(parse_carrier),
        };
        // Automatic races Psiphon with an empty egress region ("Best available").
        // Clear any pinned region so the winning session matches what was verified.
        if self.carrier == "psiphon" || self.second_carrier.as_deref() == Some("psiphon") {
            profile.psiphon.egress_region.clear();
        }
        if let Some(mode) = &self.endpoint_mode {
            profile.endpoint_mode = mode.clone();
        }
        if let Some(peer) = &self.peer {
            profile.peer = Some(peer.clone());
        }
        if let Some(tor) = &self.tor {
            profile.tor = tor.clone();
        }
        if self.recipe.is_some() {
            profile.recovery_base = Some(
                base.recovery_base
                    .clone()
                    .unwrap_or_else(|| EngineRecipe::from_profile(base)),
            );
        }
        profile
    }
}

#[derive(Debug, Clone)]
struct Lane {
    kind: CarrierKind,
    recipe: Option<EngineRecipe>,
    tor: Option<TorSettings>,
    budget: Duration,
}

impl Lane {
    fn name(&self) -> String {
        if let Some(r) = &self.recipe {
            return r.label();
        }
        if let Some(t) = &self.tor {
            return format!(
                "tor {}",
                match t.bridges {
                    BridgeMode::Custom => "custom",
                    BridgeMode::BuiltIn => &t.transport,
                    BridgeMode::None => "direct",
                }
            );
        }
        self.kind.proxy_name().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MixedChainSpec {
    first: CarrierKind,
    second: CarrierKind,
    tor_bridge: BridgeMode,
}

impl MixedChainSpec {
    fn label(&self) -> String {
        format!("{} -> {}", self.first.proxy_name(), self.second.proxy_name())
    }
}

struct Group {
    kind: CarrierKind,
    routes: Vec<Lane>,
    delay: Duration,
}

fn has_exit_chain_nodes(chain: &ChainSettings) -> bool {
    chain.enabled && (!chain.manual.trim().is_empty() || chain.sources.iter().any(|s| s.enabled && !s.url.trim().is_empty()))
}

fn has_aether_identity(app: &AppHandle) -> bool {
    let Some(dir) = app.path().app_config_dir().ok().map(|d| d.join("identity")) else {
        return false;
    };
    ["aether.toml", "aether-masque.toml", "aether-store.toml"]
        .iter()
        .any(|name| dir.join(name).metadata().is_ok_and(|m| m.is_file() && m.len() > 0))
}

fn mixed_chain_specs(available: &[CarrierKind], has_identity: bool) -> Vec<MixedChainSpec> {
    let has = |k: CarrierKind| available.contains(&k);
    let mut specs = Vec::new();
    if has(CarrierKind::Aether) && has(CarrierKind::Psiphon) {
        specs.push(MixedChainSpec { first: CarrierKind::Aether, second: CarrierKind::Psiphon, tor_bridge: BridgeMode::None });
    }
    if has(CarrierKind::Psiphon) && has(CarrierKind::Aether) && has_identity {
        specs.push(MixedChainSpec { first: CarrierKind::Psiphon, second: CarrierKind::Aether, tor_bridge: BridgeMode::None });
    }
    if has(CarrierKind::Aether) && has(CarrierKind::Tor) {
        specs.push(MixedChainSpec { first: CarrierKind::Aether, second: CarrierKind::Tor, tor_bridge: BridgeMode::None });
    }
    if has(CarrierKind::Psiphon) && has(CarrierKind::Tor) {
        specs.push(MixedChainSpec { first: CarrierKind::Psiphon, second: CarrierKind::Tor, tor_bridge: BridgeMode::None });
    }
    if has(CarrierKind::Tor) && has(CarrierKind::Psiphon) {
        specs.push(MixedChainSpec { first: CarrierKind::Tor, second: CarrierKind::Psiphon, tor_bridge: BridgeMode::BuiltIn });
    }
    if has(CarrierKind::Tor) && has(CarrierKind::Aether) && has_identity {
        specs.push(MixedChainSpec { first: CarrierKind::Tor, second: CarrierKind::Aether, tor_bridge: BridgeMode::BuiltIn });
    }
    specs
}

fn tor_routes(p: &CoreProfile) -> Vec<Lane> {
    let mut result = Vec::new();
    if !p.tor.custom_bridges.trim().is_empty() {
        result.push(Lane {
            kind: CarrierKind::Tor,
            recipe: None,
            tor: Some(TorSettings {
                bridges: BridgeMode::Custom,
                ..p.tor.clone()
            }),
            budget: Duration::from_secs(120),
        });
    }
    for (transport, seconds) in [("snowflake", 120), ("obfs4", 100)] {
        result.push(Lane {
            kind: CarrierKind::Tor,
            recipe: None,
            tor: Some(TorSettings {
                bridges: BridgeMode::BuiltIn,
                transport: transport.into(),
                ..p.tor.clone()
            }),
            budget: Duration::from_secs(seconds),
        });
    }
    result.push(Lane {
        kind: CarrierKind::Tor,
        recipe: None,
        tor: Some(TorSettings {
            bridges: BridgeMode::None,
            ..p.tor.clone()
        }),
        budget: Duration::from_secs(60),
    });
    result
}

fn groups(
    p: &CoreProfile,
    available: &[CarrierKind],
    recall: &Recall,
    pre_flight: Option<&NetworkPreFlightHint>,
    worker_ready: bool,
) -> Vec<Group> {
    let context = recovery::context(p);
    let remembered = recall
        .engine_route
        .as_ref()
        .filter(|r| r.context.as_deref() == Some(context.as_str()))
        .and_then(|r| r.recipe.as_ref());
    let failure = recall.remedy.map(|r| match r {
        Remedy::Ech => "ECH required",
        Remedy::Fragment => "unrecognized name",
    });
    let mut result = Vec::new();
    if available.contains(&CarrierKind::Aether) {
        let handoff = p.tls.handoff_startup_floor();
        result.push(Group {
            kind: CarrierKind::Aether,
            delay: Duration::ZERO,
            routes: recovery::recipes(p, remembered, failure, pre_flight)
                .into_iter()
                .map(|r| {
                    let budget = if r.masque_sni.is_some()
                        && p.tls.masque_sni.as_deref().is_none_or(|s| s.trim().is_empty())
                    {
                        Duration::from_secs(18)
                    } else {
                        r.budget()
                    };
                    let budget = if handoff.is_zero() {
                        budget
                    } else {
                        budget.max(handoff * 2 + Duration::from_secs(20))
                    };
                    Lane {
                        kind: CarrierKind::Aether,
                        recipe: Some(r),
                        tor: None,
                        budget,
                    }
                })
                .collect(),
        });
    }
    if available.contains(&CarrierKind::Worker) && worker_ready {
        result.push(Group {
            kind: CarrierKind::Worker,
            delay: Duration::ZERO,
            routes: vec![Lane {
                kind: CarrierKind::Worker,
                recipe: None,
                tor: None,
                budget: Duration::from_secs(45),
            }],
        });
    }
    if available.contains(&CarrierKind::Psiphon) {
        result.push(Group {
            kind: CarrierKind::Psiphon,
            delay: Duration::from_secs(if remembered.is_some() { 30 } else { 0 }),
            routes: vec![Lane {
                kind: CarrierKind::Psiphon,
                recipe: None,
                tor: None,
                budget: Duration::from_secs(330),
            }],
        });
    }
    if available.contains(&CarrierKind::Tor) {
        result.push(Group {
            kind: CarrierKind::Tor,
            delay: Duration::from_secs(if remembered.is_some() { 45 } else { 15 }),
            routes: tor_routes(p),
        });
    }
    result
}

fn trial_profile(p: &CoreProfile, lane: &Lane) -> CoreProfile {
    let mut p = lane
        .recipe
        .as_ref()
        .map(|r| r.apply(p))
        .unwrap_or_else(|| p.clone());
    p.endpoint_mode = "automatic".into();
    p.peer = None;
    p.h2_peer = None;
    p.wg_peer = None;
    p.auto_reconnect = false;
    p
}

fn lead_with_h3(groups: &mut [Group]) {
    if let Some(group) = groups.iter_mut().find(|group| group.kind == CarrierKind::Aether) {
        if let Some(index) = group.routes.iter().position(|lane| {
            lane.recipe.as_ref().is_some_and(|recipe| {
                recipe.protocol == "masque" && recipe.masque_transport == "h3"
            })
        }) {
            group.routes[..=index].rotate_right(1);
        }
    }
}

fn route_of(p: &CoreProfile, lane: &Lane) -> Route {
    let trial = trial_profile(p, lane);
    Route {
        carrier: lane.kind.proxy_name().into(),
        second_carrier: None,
        direct_exit_chain: false,
        protocol: lane.recipe.as_ref().map(|r| r.protocol.clone()),
        transport: lane.recipe.as_ref().map(|r| r.masque_transport.clone()),
        fragment: trial.fragment_client_hello && trial.masque_transport == "h2",
        ech: trial.ech_setting().map(str::to_string),
        recipe: lane.recipe.clone(),
        context: Some(recovery::context(p)),
        tor: lane.tor.clone(),
    }
}

fn free_port() -> Result<u16, String> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|s| s.local_addr())
        .map(|s| s.port())
        .map_err(|e| e.to_string())
}

struct TrialEngine(Child);
impl Drop for TrialEngine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_aether_trial(
    app: &AppHandle,
    profile: &CoreProfile,
    upstream: Option<SocketAddr>,
    endpoint: Arc<Mutex<Option<String>>>,
    error: Arc<Mutex<Option<String>>>,
) -> Result<(SocketAddr, TrialEngine), String> {
    let mut trial = profile.clone();
    trial.endpoint_mode = "automatic".into();
    trial.peer = None;
    trial.h2_peer = None;
    trial.wg_peer = None;
    trial.auto_reconnect = false;
    trial.socks_address = format!("127.0.0.1:{}", free_port()?);
    if let Some(proxy) = upstream {
        trial.upstream_proxy = format!("socks5://{proxy}");
    }
    let path = resolve_core_path(app, profile.core_path.as_deref())?;
    let mut child = engine_command(app, &trial, &path)?
        .spawn()
        .map_err(|e| format!("cannot start trial: {e}"))?;
    if let Some(stdout) = child.stdout.take() {
        thread::spawn(move || {
            let _ = std::io::copy(&mut BufReader::new(stdout), &mut std::io::sink());
        });
    }
    if let Some(stderr) = child.stderr.take() {
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(peer) = crate::core_supervisor::parse_endpoint(&line) {
                    if let Ok(mut slot) = endpoint.lock() {
                        *slot = Some(peer);
                    }
                }
                if let Ok(mut slot) = error.lock() {
                    *slot = Some(line);
                }
            }
        });
    }
    let addr = trial
        .socks_address
        .parse::<SocketAddr>()
        .map_err(|e| e.to_string())?;
    Ok((addr, TrialEngine(child)))
}

fn wait_for_verified(
    listener: SocketAddr,
    targets: Option<&[&str]>,
    mut engine: Option<&mut TrialEngine>,
    error: &Arc<Mutex<Option<String>>>,
    remedy: Option<&Mutex<Option<Remedy>>>,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    let mut last = "route did not carry verified traffic".to_string();
    while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
        if let Some(remedy_slot) = remedy {
            if let Ok(slot) = error.lock() {
                if let Some(line) = slot.as_deref() {
                    if let Some(named) = Remedy::named_in(line) {
                        if let Ok(mut r) = remedy_slot.lock() {
                            *r = Some(named);
                        }
                    }
                }
            }
        }
        if let Some(child) = engine.as_deref_mut() {
            if let Some(status) = child.0.try_wait().map_err(|e| e.to_string())? {
                return Err(error
                    .lock()
                    .ok()
                    .and_then(|e| e.clone())
                    .unwrap_or_else(|| format!("trial engine exited: {status}")));
            }
        }
        let give_up = || stop.load(Ordering::SeqCst) || Instant::now() >= deadline;
        let check = match targets {
            Some(list) => answers_any(listener, list, &give_up),
            None => carries_verified_traffic_unless(listener, &give_up),
        };
        match check {
            Ok(()) => return Ok(()),
            Err(reason) => last = reason,
        }
        thread::sleep(POLL);
    }
    Err(if stop.load(Ordering::SeqCst) {
        "search cancelled".into()
    } else {
        last
    })
}

fn run_lane(
    app: &AppHandle,
    lane: &Lane,
    p: &CoreProfile,
    stop: &AtomicBool,
    remedy: &Mutex<Option<Remedy>>,
) -> Result<Option<String>, String> {
    if stop.load(Ordering::SeqCst) {
        return Err("search cancelled".into());
    }
    let deadline = Instant::now() + lane.budget;
    let endpoint = Arc::new(Mutex::new(None));
    let error = Arc::new(Mutex::new(None::<String>));
    let (listener, mut engine, targets) = match lane.kind {
        CarrierKind::Aether => {
            let trial = trial_profile(p, lane);
            let (addr, child) = spawn_aether_trial(app, &trial, None, endpoint.clone(), error.clone())?;
            (addr, Some(child), None)
        }
        CarrierKind::Worker => {
            let addr = app
                .state::<crate::worker::Worker>()
                .start_for_search(app, &p.worker, lane.budget)?;
            (addr, None, Some(&crate::worker::PROBE_TARGETS[..]))
        }
        CarrierKind::Psiphon => {
            let mut settings = p.psiphon.clone();
            settings.egress_region.clear();
            let addr = app
                .state::<crate::psiphon::Psiphon>()
                .start_for_search(app, &settings, lane.budget)?;
            (addr, None, None)
        }
        CarrierKind::Tor => {
            let addr = app
                .state::<crate::tor::Tor>()
                .start_for_search(app, lane.tor.as_ref().unwrap_or(&p.tor), lane.budget)?;
            (addr, None, None)
        }
    };
    let result = wait_for_verified(
        listener,
        targets,
        engine.as_mut(),
        &error,
        Some(remedy),
        stop,
        deadline,
    );
    if lane.kind == CarrierKind::Worker {
        app.state::<crate::worker::Worker>().stop(app);
    }
    result.map(|()| endpoint.lock().ok().and_then(|p| p.clone()))
}

fn aether_hop1_profile(base: &CoreProfile, pre_flight: Option<&NetworkPreFlightHint>) -> CoreProfile {
    let mut hop = base.clone();
    hop.protocol = "masque".into();
    hop.masque_transport = "h2".into();
    hop.scan_mode = "turbo".into();
    hop.fragment_client_hello = true;
    if pre_flight.is_some_and(|h| h.anti_frag_trap) {
        hop.hello_shape.clear();
        hop.fragment_size = "2-5".into();
        hop.fragment_delay = "10-14".into();
        hop.fragment_sni = true;
    } else if pre_flight.is_some_and(|h| h.sni_reset_confirmed) {
        hop.hello_shape.clear();
        hop.fragment_size = "2-5".into();
        hop.fragment_delay = "10-14".into();
        hop.fragment_sni = true;
        if hop.tls.masque_sni.as_deref().is_none_or(|s| s.trim().is_empty()) {
            hop.tls.masque_sni = Some("speed.cloudflare.com".into());
        }
    } else {
        hop.hello_shape = "records".into();
    }
    hop
}

fn run_mixed_chain(
    app: &AppHandle,
    spec: &MixedChainSpec,
    profile: &CoreProfile,
    pre_flight: Option<&NetworkPreFlightHint>,
    budget: Duration,
    stop: &AtomicBool,
) -> Result<(), String> {
    if stop.load(Ordering::SeqCst) {
        return Err("search cancelled".into());
    }
    let started = Instant::now();
    let deadline = started + budget;
    let first_budget = budget
        .mul_f32(0.45)
        .min(Duration::from_secs(25))
        .max(Duration::from_secs(15));
    let endpoint = Arc::new(Mutex::new(None));
    let error1 = Arc::new(Mutex::new(None::<String>));
    let error2 = Arc::new(Mutex::new(None::<String>));
    let mut engine1: Option<TrialEngine> = None;
    let mut engine2: Option<TrialEngine> = None;

    let cleanup = |app: &AppHandle, e2: &mut Option<TrialEngine>, e1: &mut Option<TrialEngine>| {
        drop(e2.take());
        drop(e1.take());
        app.state::<crate::psiphon::Psiphon>().stop();
        app.state::<crate::tor::Tor>().stop();
    };

    let hop1_addr = match spec.first {
        CarrierKind::Aether => {
            let hop_profile = aether_hop1_profile(profile, pre_flight);
            let (addr, child) = spawn_aether_trial(app, &hop_profile, None, endpoint.clone(), error1.clone())?;
            engine1 = Some(child);
            if let Err(err) = wait_for_verified(addr, None, engine1.as_mut(), &error1, None, stop, Instant::now() + first_budget) {
                cleanup(app, &mut engine2, &mut engine1);
                return Err(format!("hop 1 ({}) failed: {err}", spec.first.proxy_name()));
            }
            addr
        }
        CarrierKind::Psiphon => {
            let mut settings = profile.psiphon.clone();
            settings.egress_region.clear();
            match app.state::<crate::psiphon::Psiphon>().start_for_search_via(app, &settings, None, first_budget) {
                Ok(addr) => addr,
                Err(err) => {
                    cleanup(app, &mut engine2, &mut engine1);
                    return Err(format!("hop 1 (psiphon) failed: {err}"));
                }
            }
        }
        CarrierKind::Tor => {
            let tor_settings = TorSettings {
                bridges: spec.tor_bridge.clone(),
                transport: "snowflake".into(),
                ..profile.tor.clone()
            };
            match app.state::<crate::tor::Tor>().start_for_search_via(app, &tor_settings, None, first_budget) {
                Ok(addr) => addr,
                Err(err) => {
                    cleanup(app, &mut engine2, &mut engine1);
                    return Err(format!("hop 1 (tor) failed: {err}"));
                }
            }
        }
        CarrierKind::Worker => return Err("worker cannot be chained".into()),
    };

    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_secs(10));
    let hop2_addr = match spec.second {
        CarrierKind::Aether => {
            match spawn_aether_trial(app, profile, Some(hop1_addr), endpoint, error2.clone()) {
                Ok((addr, child)) => {
                    engine2 = Some(child);
                    addr
                }
                Err(err) => {
                    cleanup(app, &mut engine2, &mut engine1);
                    return Err(format!("hop 2 (aether) failed: {err}"));
                }
            }
        }
        CarrierKind::Psiphon => {
            let mut settings = profile.psiphon.clone();
            settings.egress_region.clear();
            match app.state::<crate::psiphon::Psiphon>().start_for_search_via(app, &settings, Some(hop1_addr), remaining) {
                Ok(addr) => addr,
                Err(err) => {
                    cleanup(app, &mut engine2, &mut engine1);
                    return Err(format!("hop 2 (psiphon) failed: {err}"));
                }
            }
        }
        CarrierKind::Tor => {
            let tor_settings = TorSettings {
                bridges: BridgeMode::None,
                ..profile.tor.clone()
            };
            match app.state::<crate::tor::Tor>().start_for_search_via(app, &tor_settings, Some(hop1_addr), remaining) {
                Ok(addr) => addr,
                Err(err) => {
                    cleanup(app, &mut engine2, &mut engine1);
                    return Err(format!("hop 2 (tor) failed: {err}"));
                }
            }
        }
        CarrierKind::Worker => {
            cleanup(app, &mut engine2, &mut engine1);
            return Err("worker cannot be chained".into());
        }
    };

    let result = wait_for_verified(
        hop2_addr,
        None,
        engine2.as_mut(),
        &error2,
        None,
        stop,
        Instant::now() + remaining,
    );
    cleanup(app, &mut engine2, &mut engine1);
    result
}

fn run_direct_exit_chain_probe(
    app: &AppHandle,
    profile: &CoreProfile,
    budget: Duration,
    stop: &AtomicBool,
) -> Result<(), String> {
    if stop.load(Ordering::SeqCst) {
        return Err("search cancelled".into());
    }
    let mut settings = profile.chain.clone();
    settings.through_tunnel = false;
    let chain = app.state::<Chain>();
    let addr = chain.start(
        app,
        &ChainRequest {
            carriers: None,
            settings: &settings,
            listen: listen_port(&profile.socks_address),
            bypass_iran_sites: profile.bypass_iran_sites,
            tun: false,
            resolvers: profile.dns.clone(),
            routes: crate::chain::ChainRoutes::default(),
        },
    )?;
    let error = Arc::new(Mutex::new(None));
    let res = wait_for_verified(addr, None, None, &error, None, stop, Instant::now() + budget);
    chain.stop();
    res
}

enum Event {
    Attempt(Lane, Result<Option<String>, String>, u64),
    Done(CarrierKind),
}

fn wait_unless(stop: &AtomicBool, until: Instant) {
    while Instant::now() < until && !stop.load(Ordering::SeqCst) {
        thread::sleep(POLL);
    }
}

fn run_group(
    app: AppHandle,
    group: Group,
    profile: CoreProfile,
    stop: Arc<AtomicBool>,
    sender: mpsc::Sender<Event>,
    ceiling: Duration,
    remedy: Arc<Mutex<Option<Remedy>>>,
) {
    let began = Instant::now();
    wait_unless(&stop, began + group.delay);
    let deadline = began + ceiling;
    let mut round = 0;
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        let round_started = Instant::now();
        for lane in &group.routes {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            if round > 0 && deadline.saturating_duration_since(Instant::now()) < lane.budget {
                break;
            }
            let mut lane = lane.clone();
            if lane.kind == CarrierKind::Psiphon {
                lane.budget = lane
                    .budget
                    .max(deadline.saturating_duration_since(Instant::now()));
            }
            let started = Instant::now();
            let result = run_lane(&app, &lane, &profile, &stop, &remedy);
            let carried = result.is_ok();
            let conclusive = result
                .as_ref()
                .err()
                .is_some_and(|e| recovery::conclusive_identity_error(e));
            let _ = sender.send(Event::Attempt(
                lane.clone(),
                result,
                started.elapsed().as_secs(),
            ));
            if carried || (conclusive && lane.kind == CarrierKind::Aether) {
                let _ = sender.send(Event::Done(group.kind));
                return;
            }
            if lane.kind == CarrierKind::Tor {
                app.state::<crate::tor::Tor>().stop();
            }
        }
        round += 1;
        let pause = recovery::pause_after_round(round_started.elapsed(), round);
        if Instant::now() + pause >= deadline {
            break;
        }
        wait_unless(&stop, Instant::now() + pause);
    }
    let _ = sender.send(Event::Done(group.kind));
}

fn winner(p: &CoreProfile, lane: &Lane, peer: Option<String>, seconds: u64) -> RaceWinner {
    let recipe = lane.recipe.clone();
    RaceWinner {
        carrier: lane.kind.proxy_name().into(),
        second_carrier: None,
        direct_exit_chain: false,
        masque_transport: recipe.as_ref().map(|r| r.masque_transport.clone()),
        protocol: recipe.as_ref().map(|r| r.protocol.clone()),
        fragment_client_hello: recipe.as_ref().map(|r| r.fragment_client_hello),
        ech: recipe.as_ref().and_then(|r| r.ech.clone()),
        endpoint_mode: recipe.as_ref().map(|_| {
            if peer.is_some() || p.endpoint_mode == "custom-only" {
                "custom-first".into()
            } else {
                p.endpoint_mode.clone()
            }
        }),
        peer,
        recipe,
        tor: lane.tor.clone(),
        seconds,
    }
}

#[tauri::command]
pub async fn race_carriers(
    app: AppHandle,
    supervisor: State<'_, CoreSupervisor>,
    profile: CoreProfile,
) -> Result<RaceReport, String> {
    let supervisor = supervisor.inner().clone();
    tauri::async_runtime::spawn_blocking(move || search_blocking(app, supervisor, profile, false))
        .await
        .map_err(|e| format!("connection search failed: {e}"))?
}

pub(crate) fn search_blocking(
    app: AppHandle,
    supervisor: CoreSupervisor,
    profile: CoreProfile,
    prefer_h3: bool,
) -> Result<RaceReport, String> {
    let profile = profile
        .recovery_base
        .as_ref()
        .map(|r| r.apply(&profile))
        .unwrap_or(profile);
    profile.validate()?;
    let stop = supervisor.begin_search()?;
    let generation = supervisor.current_generation();
    let memory_path = app
        .path()
        .app_config_dir()
        .ok()
        .map(|p| p.join("route-memory.json"));
    let network = route_memory::current_network();
    let recall = match (&network, &memory_path) {
        (Some(n), Some(p)) => RouteMemory::load(p).recall(n, route_memory::now_unix()),
        _ => Recall::default(),
    };
    let available = crate::carriers_installed(&app);
    let worker_ready = available.contains(&CarrierKind::Worker)
        && app
            .state::<crate::worker::Worker>()
            .has_ready_deployment(&app, &profile.worker);
    let identity_exists = has_aether_identity(&app);
    let exit_chain_ready = has_exit_chain_nodes(&profile.chain);
    let started = Instant::now();
    let search_deadline = started + MAX_AUTO_SEARCH_BUDGET;
    let mut outcomes = Vec::new();
    let mut cancelled = false;

    supervisor.show_search(true, Some("Checking network conditions".into()));

    // Stage 0: FilterNet pre-flight probe (cached 24h, bounded 5.5s, strictly offline region JSONs).
    let engine_failed_recently = recall.remedy.is_some();
    let pre_flight = network.as_deref().and_then(|net| {
        let hint = network_diag::run_preflight_if_needed(
            &app,
            net,
            recall.last_route.is_some(),
            engine_failed_recently,
        );
        if let Some(ref h) = hint {
            supervisor.log(
                "info",
                format!(
                    "preflight: verdict={} quicBlocked={} sniReset={} antiFragTrap={} dnsPoisoned={} bestEchDns={}",
                    h.isp_verdict,
                    h.quic_blocked,
                    h.sni_reset_confirmed,
                    h.anti_frag_trap,
                    h.dns_poisoned,
                    if h.best_ech_dns.is_empty() { "none" } else { &h.best_ech_dns }
                ),
            );
        }
        hint
    });

    // Stage 0.5: Fast retry of a remembered direct Exit Chain or mixed two-hop chain.
    if let Some(ref last) = recall.last_route {
        if last.direct_exit_chain && exit_chain_ready && !stop.load(Ordering::SeqCst) {
            supervisor.show_search(true, Some("Retrying direct Exit Chain".into()));
            let t0 = Instant::now();
            match run_direct_exit_chain_probe(&app, &profile, DIRECT_EXIT_CHAIN_BUDGET, &stop) {
                Ok(()) => {
                    let w = RaceWinner {
                        carrier: "aether".into(),
                        second_carrier: None,
                        direct_exit_chain: true,
                        masque_transport: None,
                        protocol: None,
                        fragment_client_hello: None,
                        ech: None,
                        endpoint_mode: None,
                        peer: None,
                        recipe: None,
                        tor: None,
                        seconds: started.elapsed().as_secs(),
                    };
                    outcomes.push(LaneOutcome {
                        carrier: "exit-chain".into(),
                        transport: Some("direct exit chain".into()),
                        outcome: "carried".into(),
                        detail: None,
                        seconds: t0.elapsed().as_secs(),
                    });
                    supervisor.finish_search(&stop);
                    return Ok(RaceReport { winner: Some(w), lanes: outcomes, cancelled: false });
                }
                Err(err) => outcomes.push(LaneOutcome {
                    carrier: "exit-chain".into(),
                    transport: Some("direct exit chain".into()),
                    outcome: "failed".into(),
                    detail: Some(err),
                    seconds: t0.elapsed().as_secs(),
                }),
            }
        } else if let Some(ref second_name) = last.second_carrier {
            let spec = MixedChainSpec {
                first: parse_carrier(&last.carrier),
                second: parse_carrier(second_name),
                tor_bridge: last.tor.as_ref().map(|t| t.bridges.clone()).unwrap_or(BridgeMode::BuiltIn),
            };
            let specs = mixed_chain_specs(&available, identity_exists);
            if specs.iter().any(|s| s.first == spec.first && s.second == spec.second) && !stop.load(Ordering::SeqCst) {
                supervisor.show_search(true, Some(format!("Retrying {}", spec.label())));
                let t0 = Instant::now();
                match run_mixed_chain(&app, &spec, &profile, pre_flight.as_ref(), MIXED_CHAIN_BUDGET, &stop) {
                    Ok(()) => {
                        let w = RaceWinner {
                            carrier: spec.first.proxy_name().into(),
                            second_carrier: Some(spec.second.proxy_name().into()),
                            direct_exit_chain: false,
                            masque_transport: None,
                            protocol: None,
                            fragment_client_hello: None,
                            ech: None,
                            endpoint_mode: None,
                            peer: None,
                            recipe: None,
                            tor: None,
                            seconds: started.elapsed().as_secs(),
                        };
                        outcomes.push(LaneOutcome {
                            carrier: spec.first.proxy_name().into(),
                            transport: Some(spec.label()),
                            outcome: "carried".into(),
                            detail: None,
                            seconds: t0.elapsed().as_secs(),
                        });
                        supervisor.finish_search(&stop);
                        return Ok(RaceReport { winner: Some(w), lanes: outcomes, cancelled: false });
                    }
                    Err(err) => outcomes.push(LaneOutcome {
                        carrier: spec.first.proxy_name().into(),
                        transport: Some(spec.label()),
                        outcome: "failed".into(),
                        detail: Some(err),
                        seconds: t0.elapsed().as_secs(),
                    }),
                }
            }
        }
    }

    // Stage 1: Solo race across all available solo carriers.
    let mut groups = groups(&profile, &available, &recall, pre_flight.as_ref(), worker_ready);
    if prefer_h3 {
        lead_with_h3(&mut groups);
    }
    let ceiling = groups
        .iter()
        .map(|g| g.delay + g.routes.iter().map(|l| l.budget).sum::<Duration>())
        .max()
        .unwrap_or(Duration::ZERO)
        .min(MAX_SOLO_RACE_BUDGET)
        .min(search_deadline.saturating_duration_since(Instant::now()));
    let expected = groups.len();
    supervisor.show_search(true, Some("Searching for a working connection".into()));
    let (sender, receiver) = mpsc::channel();
    let remedy = Arc::new(Mutex::new(None));
    let solo_stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for group in groups {
        let (app, worker_stop, sender, profile, remedy) = (
            app.clone(),
            solo_stop.clone(),
            sender.clone(),
            profile.clone(),
            remedy.clone(),
        );
        workers.push(thread::spawn(move || {
            run_group(app, group, profile, worker_stop, sender, ceiling, remedy)
        }));
    }
    drop(sender);
    let (mut done, mut engine_done) = (0, !available.contains(&CarrierKind::Aether));
    let mut chosen: Option<(Lane, Option<String>)> = None;
    let mut provisional: Option<(Lane, Option<String>, Instant)> = None;
    let mut network_check = Instant::now();
    loop {
        if stop.load(Ordering::SeqCst) {
            solo_stop.store(true, Ordering::SeqCst);
            cancelled = true;
            break;
        }
        if network_check.elapsed() >= Duration::from_secs(1) {
            network_check = Instant::now();
            if network.is_some() && route_memory::current_network() != network {
                solo_stop.store(true, Ordering::SeqCst);
                cancelled = true;
                break;
            }
        }
        if provisional
            .as_ref()
            .is_some_and(|(_, _, at)| at.elapsed() >= ENGINE_GRACE || engine_done)
        {
            let (lane, peer, _) = provisional.take().unwrap();
            chosen = Some((lane, peer));
            break;
        }
        if done >= expected {
            break;
        }
        match receiver.recv_timeout(POLL) {
            Ok(Event::Done(kind)) => {
                done += 1;
                if kind == CarrierKind::Aether {
                    engine_done = true;
                }
            }
            Ok(Event::Attempt(lane, result, seconds)) => {
                let carried = result.is_ok();
                let peer = result.as_ref().ok().cloned().flatten();
                supervisor.log(
                    if carried { "info" } else { "warn" },
                    format!(
                        "searching: {}: {} ({seconds}s)",
                        lane.name(),
                        result
                            .as_ref()
                            .err()
                            .map(String::as_str)
                            .unwrap_or("verified traffic")
                    ),
                );
                outcomes.push(LaneOutcome {
                    carrier: lane.kind.proxy_name().into(),
                    transport: Some(lane.name()),
                    outcome: if carried { "carried".into() } else { "failed".into() },
                    detail: result.err(),
                    seconds,
                });
                if carried {
                    if lane.kind == CarrierKind::Aether || engine_done {
                        chosen = Some((lane, peer));
                        break;
                    }
                    if provisional.is_none() {
                        provisional = Some((lane, peer, Instant::now()));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if chosen.is_none() && !cancelled {
        chosen = provisional.map(|(l, p, _)| (l, p));
    }
    solo_stop.store(true, Ordering::SeqCst);
    app.state::<crate::psiphon::Psiphon>().stop();
    app.state::<crate::tor::Tor>().stop();
    app.state::<crate::worker::Worker>().stop(&app);
    for worker in workers {
        let _ = worker.join();
    }
    if supervisor.current_generation() != generation
        || (network.is_some() && route_memory::current_network() != network)
    {
        cancelled = true;
        chosen = None;
    }
    for event in receiver.try_iter() {
        if let Event::Attempt(lane, result, seconds) = event {
            outcomes.push(LaneOutcome {
                carrier: lane.kind.proxy_name().into(),
                transport: Some(lane.name()),
                outcome: if result.is_ok() { "carried".into() } else { "failed".into() },
                detail: result.err(),
                seconds,
            });
        }
    }

    let mut result = if cancelled {
        None
    } else {
        chosen
            .as_ref()
            .map(|(l, p)| winner(&profile, l, p.clone(), started.elapsed().as_secs()))
    };
    let mut won_route = chosen.as_ref().map(|(l, _)| route_of(&profile, l));

    // Only escalate to Stage 2/3 if the solo race finished naturally without cancellation.
    let user_cancelled = supervisor.current_generation() != generation
        || (network.is_some() && route_memory::current_network() != network);
    if result.is_none() && !user_cancelled && chosen.is_none() && !cancelled {
        let chain_specs = mixed_chain_specs(&available, identity_exists);
        for spec in chain_specs {
            if stop.load(Ordering::SeqCst)
                || supervisor.current_generation() != generation
                || (network.is_some() && route_memory::current_network() != network)
                || Instant::now() >= search_deadline
            {
                if stop.load(Ordering::SeqCst) {
                    cancelled = true;
                }
                break;
            }
            let budget = MIXED_CHAIN_BUDGET.min(search_deadline.saturating_duration_since(Instant::now()));
            if budget < Duration::from_secs(20) {
                break;
            }
            supervisor.show_search(true, Some(format!("Trying combined route {}", spec.label())));
            let t0 = Instant::now();
            match run_mixed_chain(&app, &spec, &profile, pre_flight.as_ref(), budget, &stop) {
                Ok(()) => {
                    supervisor.log("info", format!("searching: {}: verified traffic", spec.label()));
                    outcomes.push(LaneOutcome {
                        carrier: spec.first.proxy_name().into(),
                        transport: Some(spec.label()),
                        outcome: "carried".into(),
                        detail: None,
                        seconds: t0.elapsed().as_secs(),
                    });
                    result = Some(RaceWinner {
                        carrier: spec.first.proxy_name().into(),
                        second_carrier: Some(spec.second.proxy_name().into()),
                        direct_exit_chain: false,
                        masque_transport: None,
                        protocol: None,
                        fragment_client_hello: None,
                        ech: None,
                        endpoint_mode: None,
                        peer: None,
                        recipe: None,
                        tor: None,
                        seconds: started.elapsed().as_secs(),
                    });
                    won_route = Some(Route {
                        carrier: spec.first.proxy_name().into(),
                        second_carrier: Some(spec.second.proxy_name().into()),
                        direct_exit_chain: false,
                        ..Default::default()
                    });
                    break;
                }
                Err(err) => {
                    supervisor.log("warn", format!("searching: {}: {err}", spec.label()));
                    outcomes.push(LaneOutcome {
                        carrier: spec.first.proxy_name().into(),
                        transport: Some(spec.label()),
                        outcome: "failed".into(),
                        detail: Some(err),
                        seconds: t0.elapsed().as_secs(),
                    });
                }
            }
        }

        // Stage 3: Last-resort direct Exit Chain fallback.
        if result.is_none()
            && !cancelled
            && !stop.load(Ordering::SeqCst)
            && exit_chain_ready
            && supervisor.current_generation() == generation
            && Instant::now() < search_deadline
        {
            let budget = DIRECT_EXIT_CHAIN_BUDGET.min(search_deadline.saturating_duration_since(Instant::now()));
            if budget >= Duration::from_secs(10) {
                supervisor.show_search(true, Some("Trying direct Exit Chain fallback".into()));
                let t0 = Instant::now();
                match run_direct_exit_chain_probe(&app, &profile, budget, &stop) {
                    Ok(()) => {
                        supervisor.log("info", "searching: direct exit chain: verified traffic".into());
                        outcomes.push(LaneOutcome {
                            carrier: "exit-chain".into(),
                            transport: Some("direct exit chain".into()),
                            outcome: "carried".into(),
                            detail: None,
                            seconds: t0.elapsed().as_secs(),
                        });
                        result = Some(RaceWinner {
                            carrier: "aether".into(),
                            second_carrier: None,
                            direct_exit_chain: true,
                            masque_transport: None,
                            protocol: None,
                            fragment_client_hello: None,
                            ech: None,
                            endpoint_mode: None,
                            peer: None,
                            recipe: None,
                            tor: None,
                            seconds: started.elapsed().as_secs(),
                        });
                        won_route = Some(Route {
                            carrier: "aether".into(),
                            second_carrier: None,
                            direct_exit_chain: true,
                            ..Default::default()
                        });
                    }
                    Err(err) => {
                        supervisor.log("warn", format!("searching: direct exit chain: {err}"));
                        outcomes.push(LaneOutcome {
                            carrier: "exit-chain".into(),
                            transport: Some("direct exit chain".into()),
                            outcome: "failed".into(),
                            detail: Some(err),
                            seconds: t0.elapsed().as_secs(),
                        });
                    }
                }
            }
        }
    }

    if !cancelled {
        if let (Some(path), Some(network)) = (&memory_path, &network) {
            let mut memory = RouteMemory::load(path);
            let now = route_memory::now_unix();
            if let Some(route) = won_route {
                memory.record_win(network, route, now);
            }
            if !result
                .as_ref()
                .is_some_and(|w| w.carrier == "aether" && w.second_carrier.is_none() && !w.direct_exit_chain)
            {
                memory.record_engine_failure(
                    network,
                    engine_done,
                    remedy.lock().ok().and_then(|r| *r),
                    now,
                );
            }
            if let Err(e) = memory.save(path) {
                supervisor.log("warn", format!("cannot remember route: {e}"));
            }
        }
    }
    supervisor.finish_search(&stop);
    Ok(RaceReport {
        winner: result,
        lanes: outcomes,
        cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_engine_lane_covers_every_recipe() {
        let g = groups(
            &CoreProfile::default(),
            &[CarrierKind::Aether, CarrierKind::Psiphon, CarrierKind::Tor],
            &Recall::default(),
            None,
            false,
        );
        assert_eq!(g.len(), 3);
        assert!(g[0].routes.iter().any(|l| l.name() == "aether h2+records"));
        assert!(g[0].routes.iter().any(|l| l.name() == "aether h2+header-split"));
        assert!(g[0].routes.iter().any(|l| l.name() == "aether h3+ech"));
        assert_eq!(g[2].delay, Duration::from_secs(15));
    }

    #[test]
    fn worker_group_is_added_only_when_ready() {
        let without = groups(&CoreProfile::default(), &[CarrierKind::Worker], &Recall::default(), None, false);
        assert!(without.is_empty());
        let with = groups(&CoreProfile::default(), &[CarrierKind::Worker], &Recall::default(), None, true);
        assert_eq!(with.len(), 1);
        assert_eq!(with[0].kind, CarrierKind::Worker);
    }

    #[test]
    fn mixed_chains_respect_identity_and_carrier_guards() {
        let no_id = mixed_chain_specs(&[CarrierKind::Aether, CarrierKind::Psiphon, CarrierKind::Tor], false);
        assert_eq!(no_id.len(), 4);
        assert!(!no_id.iter().any(|s| s.second == CarrierKind::Aether));

        let with_id = mixed_chain_specs(&[CarrierKind::Aether, CarrierKind::Psiphon, CarrierKind::Tor], true);
        assert_eq!(with_id.len(), 6);
        assert!(with_id.iter().any(|s| s.first == CarrierKind::Psiphon && s.second == CarrierKind::Aether));
        assert!(with_id.iter().any(|s| s.first == CarrierKind::Tor && s.second == CarrierKind::Aether));

        let bare = mixed_chain_specs(&[CarrierKind::Aether], true);
        assert!(bare.is_empty());
    }

    #[test]
    fn winner_apply_handles_mixed_chain_and_direct_exit_chain() {
        let base = CoreProfile::default();
        let chain_winner = RaceWinner {
            carrier: "aether".into(),
            second_carrier: Some("psiphon".into()),
            direct_exit_chain: false,
            masque_transport: None,
            protocol: None,
            fragment_client_hello: None,
            ech: None,
            endpoint_mode: None,
            peer: None,
            recipe: None,
            tor: None,
            seconds: 12,
        };
        let applied_chain = chain_winner.apply(&base);
        assert_eq!(applied_chain.carriers.first, CarrierKind::Aether);
        assert_eq!(applied_chain.carriers.second, Some(CarrierKind::Psiphon));
        assert!(!applied_chain.direct_exit_chain);

        let direct_winner = RaceWinner {
            direct_exit_chain: true,
            ..chain_winner.clone()
        };
        let applied_direct = direct_winner.apply(&base);
        assert!(applied_direct.direct_exit_chain);
        assert!(!applied_direct.chain.through_tunnel);

        let mut with_region = CoreProfile::default();
        with_region.psiphon.egress_region = "IT".into();
        let solo_psiphon = RaceWinner {
            carrier: "psiphon".into(),
            second_carrier: None,
            ..chain_winner.clone()
        };
        assert_eq!(solo_psiphon.apply(&with_region).psiphon.egress_region, "");
        assert_eq!(chain_winner.apply(&with_region).psiphon.egress_region, "");
        let aether_only = RaceWinner {
            carrier: "aether".into(),
            second_carrier: None,
            ..chain_winner
        };
        assert_eq!(aether_only.apply(&with_region).psiphon.egress_region, "IT");
    }

    #[test]
    fn tor_tries_custom_snowflake_obfs4_direct() {
        let mut p = CoreProfile::default();
        p.tor.custom_bridges = "obfs4 192.0.2.1:443 key".into();
        assert_eq!(
            tor_routes(&p).iter().map(Lane::name).collect::<Vec<_>>(),
            vec!["tor custom", "tor snowflake", "tor obfs4", "tor direct"]
        );
    }

    #[test]
    fn unavailable_carriers_have_no_worker() {
        assert!(groups(&CoreProfile::default(), &[], &Recall::default(), None, false).is_empty());
        assert_eq!(
            groups(
                &CoreProfile::default(),
                &[CarrierKind::Psiphon],
                &Recall::default(),
                None,
                false,
            )
            .len(),
            1
        );
    }

    #[test]
    fn successful_recipe_is_preserved_and_gets_the_next_lead() {
        let p = CoreProfile::default();
        let recipe = recovery::recipes(&p, None, None, None)
            .into_iter()
            .find(|r| r.label() == "aether h2+compact")
            .unwrap();
        let lane = Lane {
            kind: CarrierKind::Aether,
            budget: recipe.budget(),
            recipe: Some(recipe.clone()),
            tor: None,
        };
        let recall = Recall {
            engine_route: Some(route_of(&p, &lane)),
            last_route: Some(route_of(&p, &lane)),
            remedy: None,
        };
        let g = groups(&p, &[CarrierKind::Aether, CarrierKind::Psiphon], &recall, None, false);
        assert_eq!(g[0].routes[0].recipe, Some(recipe.clone()));
        assert_eq!(g[1].delay, Duration::from_secs(30));
        let w = winner(&p, &lane, Some("192.0.2.1:443".into()), 1);
        assert_eq!(w.recipe, Some(recipe));
        assert_eq!(w.peer.as_deref(), Some("192.0.2.1:443"));
    }

    #[test]
    fn h2_stall_recovery_moves_h3_ahead_of_h2_and_keeps_h2_available() {
        let p = CoreProfile::default();
        let mut groups = groups(&p, &[CarrierKind::Aether], &Recall::default(), None, false);
        let previous = groups[0].routes[0].name();
        lead_with_h3(&mut groups);
        assert_eq!(groups[0].routes[0].name(), "aether h3");
        assert_eq!(groups[0].routes[1].name(), previous);
    }

    #[test]
    fn changed_tls_invalidates_the_recipe() {
        let p = CoreProfile::default();
        let lane = groups(&p, &[CarrierKind::Aether], &Recall::default(), None, false)
            .remove(0)
            .routes
            .remove(2);
        let recall = Recall {
            engine_route: Some(route_of(&p, &lane)),
            last_route: Some(route_of(&p, &lane)),
            remedy: None,
        };
        let available = [CarrierKind::Aether];
        assert_eq!(groups(&p, &available, &recall, None, false)[0].routes[0].recipe, lane.recipe);

        let mut changed = p.clone();
        changed.tls.masque_sni = Some("example.com".into());
        let actual = groups(&changed, &available, &recall, None, false);
        let fresh = groups(&changed, &available, &Recall::default(), None, false);
        let actual_recipes = actual[0].routes.iter().map(|lane| &lane.recipe);
        let fresh_recipes = fresh[0].routes.iter().map(|lane| &lane.recipe);
        assert!(actual_recipes.eq(fresh_recipes));
        assert_eq!(
            trial_profile(&changed, &actual[0].routes[0]).tls.masque_sni.as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn trials_clear_pins_without_losing_upstream_or_tls() {
        let mut p = CoreProfile::default();
        p.peer = Some("192.0.2.1:443".into());
        p.h2_peer = p.peer.clone();
        p.endpoint_mode = "custom-only".into();
        p.upstream_proxy = "socks5://user:secret@127.0.0.1:1234".into();
        p.tls.tls13_ciphers = Some("TLS_AES_128_GCM_SHA256".into());
        let lane = groups(&p, &[CarrierKind::Aether], &Recall::default(), None, false)
            .remove(0)
            .routes
            .remove(0);
        let trial = trial_profile(&p, &lane);
        assert!(trial.peer.is_none() && trial.h2_peer.is_none());
        assert!(!trial.auto_reconnect);
        assert_eq!(trial.upstream_proxy, p.upstream_proxy);
        assert_eq!(trial.tls, p.tls);
    }
}
