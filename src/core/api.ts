import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  CarrierKind,
  ChainSettings,
  ConnectionProfile,
  LanSettings,
  CoreLogEvent,
  CoreProbe,
  CoreSnapshot,
  PsiphonSnapshot,
  TorSnapshot,
  WorkerAccount,
  WorkerDeployment,
  WorkerOptions,
  WorkerSnapshot,
} from "../types";

export function isDesktopRuntime(): boolean {
  return "__TAURI_INTERNALS__" in window;
}

function requireDesktop() {
  if (!isDesktopRuntime()) {
    throw new Error("Real core control is available in the WhiteAesther desktop app, not the browser preview.");
  }
}

export async function runtimeInfo(): Promise<{ os: string; arch: string }> {
  requireDesktop();
  return invoke("runtime_info");
}

export async function probeCore(profile: ConnectionProfile): Promise<CoreProbe> {
  requireDesktop();
  return invoke("probe_core", { profile });
}

export async function startCore(profile: ConnectionProfile): Promise<CoreSnapshot> {
  requireDesktop();
  return invoke("start_core", { profile });
}

export async function stopCore(): Promise<CoreSnapshot> {
  requireDesktop();
  return invoke("stop_core");
}

export async function getCoreStatus(): Promise<CoreSnapshot> {
  requireDesktop();
  return invoke("core_status");
}

export async function getCoreLogs(): Promise<CoreLogEvent[]> {
  requireDesktop();
  return invoke("core_logs");
}

export async function loadProfile(): Promise<ConnectionProfile> {
  requireDesktop();
  return invoke("load_profile");
}

let profileWrites: Promise<unknown> = Promise.resolve();

export function saveProfile(profile: ConnectionProfile): Promise<ConnectionProfile> {
  requireDesktop();
  const submitted: ConnectionProfile = JSON.parse(JSON.stringify(profile));
  // Storage sees Save and write-through switches in the order they were used.
  // A failed write must not block a later correction.
  const saved = profileWrites.then(() => invoke<ConnectionProfile>("save_profile", { profile: submitted }));
  profileWrites = saved.then(() => undefined, () => undefined);
  return saved;
}

/** Writes an already-composed, already-reviewed report and returns its path. */
export async function saveReport(contents: string, filename: string): Promise<string> {
  requireDesktop();
  return invoke("save_report", { contents, filename });
}

/**
 * Log lines arrive in batches, not one message per line.
 *
 * The thread reading the core's output is the only thing draining its pipe, so
 * a message per line made a busy window throttle the core itself. Batching is
 * the contract, not an optimisation: keep appending a whole batch at once.
 */
export async function subscribeCore(
  onStatus: (status: CoreSnapshot) => void,
  onLogs: (logs: CoreLogEvent[]) => void,
): Promise<UnlistenFn> {
  requireDesktop();
  const unlistenStatus = await listen<CoreSnapshot>("core-status", (event) => onStatus(event.payload));
  const unlistenLogs = await listen<CoreLogEvent[]>("core-logs", (event) => onLogs(event.payload));
  return () => { unlistenStatus(); unlistenLogs(); };
}

export type TrayAction = "toggle-connection" | "open-diagnostics" | "restore-proxy";

export async function subscribeTrayActions(onAction: (action: TrayAction) => void): Promise<UnlistenFn> {
  requireDesktop();
  return listen<TrayAction>("tray-action", (event) => onAction(event.payload));
}

export interface ScanCandidate {
  recipe?: EngineRecipe | null;
  successfulChecks?: number;
  attemptedChecks?: number;
  jitterMs?: number;
  peer: string;
  rttMs: number;
}

export interface ScanOutcome {
  diagnostics?: string[];
  candidates: ScanCandidate[];
  /** Which transport produced these, which is not always the one configured. */
  transport: string;
  /** True when the configured transport found nothing and the other was swept. */
  fellBack: boolean;
}

/** Ranks reachable gateways without connecting. Rejects while a tunnel is up. */
export async function scanEndpoints(profile: ConnectionProfile, limit = 8): Promise<ScanOutcome> {
  requireDesktop();
  return invoke("scan_endpoints", { profile, limit });
}

/** Validates one address with a real authenticated handshake. */
export async function testEndpoint(profile: ConnectionProfile, endpoint: string): Promise<ScanCandidate> {
  requireDesktop();
  return invoke("test_endpoint", { profile, endpoint });
}

/** Kills an in-flight scan. Returns false when there was nothing to stop. */
export async function cancelScan(): Promise<boolean> {
  requireDesktop();
  return invoke("cancel_scan");
}

/**
 * Times one round trip through the live tunnel, in milliseconds.
 *
 * Null means there was nothing to measure — no tunnel, or a probe that did not
 * come back. Both are ordinary while a route is settling.
 */
export async function probeLatency(): Promise<number | null> {
  requireDesktop();
  return invoke("probe_latency");
}

/**
 * Whether the live route carries traffic to a host that proved who it is.
 *
 * `null` means it does — or that there was nothing connected to ask about,
 * which is ordinary while a route is still coming up. A string is the reason it
 * did not, ready to show beside the attempt it rules out.
 *
 * Distinct from `probeLatency`, which measures a route already trusted. This
 * one decides whether to trust it: a TLS handshake to a name the carrier
 * resolves, verified against that name, because a reply on its own is something
 * an interception can produce just as promptly as the real host.
 */
export async function probeCarrier(): Promise<string | null> {
  requireDesktop();
  return invoke("probe_carrier");
}

/** Whether this machine has a global IPv6 address the OS would route out of. */
export async function hasGlobalIpv6(): Promise<boolean> {
  if (!isDesktopRuntime()) return true;
  return invoke("has_global_ipv6");
}

export type EngineRecipe = Pick<ConnectionProfile,
  "protocol" | "masqueTransport" | "fragmentClientHello" | "helloShape" | "fragmentSize" | "fragmentDelay" | "fragmentSni" | "ech" | "ipFamily" | "scanMode"
> & Partial<Pick<ConnectionProfile, "masqueSni" | "noize" | "disableGrease" | "echResolver">>;

export interface RaceWinner {
  recipe?: EngineRecipe | null;
  tor?: ConnectionProfile["tor"] | null;
  /** The carrier that proved itself, named as the profile names it. */
  carrier: CarrierKind;
  /** Optional second hop carrier when a mixed two-hop chain won. */
  secondCarrier?: CarrierKind | null;
  /** True when direct Exit Chain fallback won without an outer carrier. */
  directExitChain?: boolean;
  /** Which MASQUE framing won, when the winner was the engine on one. */
  masqueTransport: "h2" | "h3" | null;
  /** The protocol the winning lane ran, when it differs from the profile's. */
  protocol: ConnectionProfile["protocol"] | null;
  /** Whether the winning engine lane split its ClientHello. */
  fragmentClientHello: boolean | null;
  /** The ECH setting the winning engine lane ran with. */
  ech: string | null;
  /** The endpoint mode the session should run with, when not the profile's. */
  endpointMode: ConnectionProfile["endpointMode"] | null;
  peer: string | null;
  seconds: number;
}

/** What one way out did, whether or not it won. */
export interface LaneOutcome {
  carrier: CarrierKind;
  transport: string | null;
  outcome: "carried" | "failed";
  detail: string | null;
  seconds: number;
}

/**
 * The winner, and what everything else did.
 *
 * The lanes matter as much as the winner. A search that ends with "nothing got
 * out" and no record of what each way out actually did cannot be checked — and
 * on a network with severe disruption, the failure worth catching is a working
 * route being discarded, which leaves no trace unless the attempt writes one.
 */
export interface RaceReport {
  cancelled?: boolean;
  winner: RaceWinner | null;
  lanes: LaneOutcome[];
}

/**
 * Starts every single carrier at once and returns the first that carries
 * traffic, or `null` when none of them does.
 *
 * The backend owns this rather than the window, because a race has to bring
 * carriers up and take them down again and there is one supervisor to claim.
 * What comes back is the *identity* of a way out; starting it for real is still
 * `startCore`, on the same path the Connect button uses.
 */
export async function raceCarriers(profile: ConnectionProfile): Promise<RaceReport> {
  requireDesktop();
  return invoke("race_carriers", { profile });
}

/** What a backup or restore did. Closing the picker is not an error. */
export type BackupOutcome = "saved" | "restored" | "cancelled";

/**
 * Saves this install's identity to a file the user picks. The picker is
 * opened by the backend and the file written there, so its contents — private
 * keys — never reach this page.
 */
export async function backupIdentity(profile: ConnectionProfile): Promise<BackupOutcome> {
  requireDesktop();
  return invoke("backup_identity", { profile });
}

/** Restores an identity from a file the user picks. Refused while anything is running. */
export async function restoreIdentity(profile: ConnectionProfile): Promise<BackupOutcome> {
  requireDesktop();
  return invoke("restore_identity", { profile });
}

export interface SpeedResult {
  mbps: number;
  bytes: number;
  seconds: number;
}

/** Downloads a fixed payload through the tunnel and reports the throughput. */
export async function speedTest(): Promise<SpeedResult> {
  requireDesktop();
  return invoke("speed_test");
}

export interface ExitInfo {
  /** The address a website logs for this connection. */
  ip: string;
  /** Two-letter country as Cloudflare geolocates that address. */
  country: string;
  colo: string;
  /**
   * Whether Cloudflare sees a WARP connection. Only meaningful when `chained`
   * is false — through a second hop it is always off, because the last leg is
   * the node's own connection.
   */
  warp: boolean;
  gateway: boolean;
  /** Whether this was read through the second hop rather than the tunnel. */
  chained: boolean;
}

/** Reads the exit address and country from inside the tunnel. */
export async function exitInfo(): Promise<ExitInfo> {
  requireDesktop();
  return invoke("exit_info");
}

export interface ChainStatus {
  running: boolean;
  /** Where traffic is carried while the chain is up, or null when it is not. */
  address: string | null;
  /** What the exit group is on: a node name, or {@link AUTOMATIC_NODE}. */
  node: string | null;
  /** The node the fastest-node group picked, when `node` is that group. */
  auto: string | null;
}

/** The fastest-node group. Selecting it is what "Automatic node" means. */
export const AUTOMATIC_NODE = "__whiteaesther_auto";

export interface ChainNode {
  name: string;
  /** Which subscription supplied it. */
  source: string;
  kind: string;
  /** Milliseconds through the tunnel, or null when the last test failed. */
  delay: number | null;
  /**
   * Why this node cannot work as things are set up, when it cannot.
   *
   * Set for QUIC protocols while the nodes are dialled through the tunnel: the
   * handshake needs a bigger packet than the tunnel carries, so a measurement
   * would fail however healthy the node is.
   */
  unusable: string | null;
}

/**
 * Turns the chain on or off on a live connection, and reloads it after a
 * subscription changes. Returns whether it is now carrying traffic.
 */
export async function setChain(settings: ChainSettings): Promise<boolean> {
  requireDesktop();
  return invoke("set_chain", { settings });
}

export async function chainStatus(): Promise<ChainStatus> {
  requireDesktop();
  return invoke("chain_status");
}

/**
 * What the Psiphon carrier is doing, including every exit country it has.
 *
 * The country list is Psiphon's own answer: the one it gave last, or before it
 * has ever run, the countries in the bundled server list.
 */
export async function psiphonStatus(): Promise<PsiphonSnapshot> {
  requireDesktop();
  return invoke("psiphon_status");
}

/** What Tor is doing, including how far bootstrapping has got. */
export async function torStatus(): Promise<TorSnapshot> {
  requireDesktop();
  return invoke("tor_status");
}

/**
 * Which carriers this build can actually run.
 *
 * Not every build ships every one: Tor publishes no expert bundle for arm64
 * Windows or Linux. The picker offers only what is here, rather than a control
 * that saves and cannot start.
 */
export async function carriersAvailable(): Promise<CarrierKind[]> {
  requireDesktop();
  return invoke("carriers_available");
}

/**
 * Asks Tor's circumvention service which bridges work in a given country.
 *
 * Goes out through whichever carrier is up, because the service is itself
 * blocked in most of the places its answer is wanted. The country is the
 * user's own and is asked for rather than guessed — inferring it from the
 * current exit would ask about the one country the answer does not apply to.
 */
export async function fetchBridges(country: string): Promise<string[]> {
  requireDesktop();
  return invoke("fetch_bridges", { country });
}

/**
 * Moves a live carrier to a different exit country.
 *
 * A restart rather than a setting change: Psiphon picks its egress during the
 * handshake and cannot be told to move afterwards. The chain and the system
 * proxy follow the new listener, so this takes as long as a connect does.
 */
export async function setPsiphonRegion(region: string): Promise<CoreSnapshot> {
  requireDesktop();
  return invoke("set_psiphon_region", { region });
}

/** Where another device points, and on what terms. */
export interface LanStatus {
  running: boolean;
  /** The address to type into the other device, e.g. `192.168.1.24:1080`. */
  address: string | null;
  /** Running with no sign-in: anyone on this network can use the tunnel. */
  open: boolean;
}

/**
 * Opens or closes the door other devices come in through.
 *
 * Takes effect immediately rather than at the next connect, because the person
 * flipping it is usually standing next to the device they are configuring.
 */
/**
 * Turns full tunnel on or off on a live connection.
 *
 * Returns whether the device is actually up — not whether it was asked for.
 * The engine keeps running when it cannot create the adapter, so anything that
 * trusted the call succeeding would report a captured machine that is not.
 */
export async function setFullTunnel(enabled: boolean): Promise<boolean> {
  requireDesktop();
  return invoke("set_full_tunnel", { enabled });
}

/**
 * What [`setFullTunnel`] reports when the device needs permission this process
 * does not have. Matched rather than shown: the screen turns it into an offer
 * to restart, which is the only thing that actually helps.
 */
export const NEEDS_ADMINISTRATOR = "needs-administrator";

/** Whether full tunnel can start without asking for anything first. */
export async function fullTunnelIsPermitted(): Promise<boolean> {
  if (!isDesktopRuntime()) return false;
  return invoke("full_tunnel_is_permitted");
}

/** Whether this copy was restarted to finish switching full tunnel on. */
export async function resumingFullTunnel(): Promise<boolean> {
  if (!isDesktopRuntime()) return false;
  return invoke("resuming_full_tunnel");
}

/**
 * Restarts the app with the permission a network device needs.
 *
 * Resolves only if the prompt was refused or failed — on success this process
 * is on its way out and nothing after the call runs.
 */
export async function restartAsAdministrator(): Promise<void> {
  requireDesktop();
  return invoke("restart_as_administrator");
}

export async function setLanShare(settings: LanSettings): Promise<LanStatus> {
  requireDesktop();
  return invoke("set_lan_share", { settings });
}

export async function lanShareStatus(): Promise<LanStatus> {
  requireDesktop();
  return invoke("lan_share_status");
}

/**
 * Makes the node list readable while disconnected. With `update`, every
 * subscription is fetched now; connected, over each one's own route.
 */
export async function chainPreview(settings: ChainSettings, update: boolean): Promise<void> {
  requireDesktop();
  return invoke("chain_preview", { settings, update });
}

/** Stops the listener-less engine the node list uses while disconnected. */
export async function chainPreviewStop(): Promise<void> {
  requireDesktop();
  return invoke("chain_preview_stop");
}

export async function chainNodes(): Promise<ChainNode[]> {
  requireDesktop();
  return invoke("chain_nodes");
}

/**
 * Measures one node through the tunnel.
 *
 * Null means the node could not be reached from behind the tunnel — which is
 * the answer the dashboard needs, not an error to report.
 */
export async function chainTest(source: string, node: string): Promise<number | null> {
  requireDesktop();
  return invoke("chain_test", { source, node });
}

export async function chainSelect(node: string): Promise<void> {
  requireDesktop();
  return invoke("chain_select", { node });
}

/**
 * Applies or removes the system proxy on a connection that is already up.
 * Returns whether it is now applied.
 */
export async function setSystemProxy(enabled: boolean): Promise<boolean> {
  requireDesktop();
  return invoke("set_system_proxy", { enabled });
}

/*
 * Cloudflare Worker management. The API token is passed with each call and held
 * only in the screen's memory; the backend never stores it.
 */
export async function workerStatus(): Promise<WorkerSnapshot> {
  requireDesktop();
  return invoke("worker_status");
}

export async function workerTokenUrl(): Promise<string> {
  requireDesktop();
  return invoke("worker_token_url");
}

export async function workerDeployments(): Promise<WorkerDeployment[]> {
  requireDesktop();
  return invoke("worker_deployments");
}

export async function workerAccounts(token: string): Promise<WorkerAccount[]> {
  requireDesktop();
  return invoke("worker_accounts", { token });
}

export async function workerCreate(token: string, accountId: string, pages: boolean, relay: string): Promise<WorkerDeployment> {
  requireDesktop();
  return invoke("worker_create", { token, accountId, pages, relay });
}

export async function workerUpdate(token: string, key: string, relay: string): Promise<WorkerDeployment> {
  requireDesktop();
  return invoke("worker_update", { token, key, relay });
}

export async function workerSaveOptions(token: string, key: string, options: WorkerOptions): Promise<WorkerDeployment> {
  requireDesktop();
  return invoke("worker_save_options", { token, key, options });
}

export async function workerAttachDomain(token: string, key: string, hostname: string): Promise<WorkerDeployment> {
  requireDesktop();
  return invoke("worker_attach_domain", { token, key, hostname });
}

export async function workerDetachDomain(token: string, key: string): Promise<WorkerDeployment> {
  requireDesktop();
  return invoke("worker_detach_domain", { token, key });
}

export async function workerUsage(token: string, key: string): Promise<[number, number]> {
  requireDesktop();
  return invoke("worker_usage", { token, key });
}

export async function workerDelete(token: string, key: string): Promise<void> {
  requireDesktop();
  return invoke("worker_delete", { token, key });
}

/** Removes a deployment from this computer only; it stays on Cloudflare. */
export async function workerForget(key: string): Promise<void> {
  requireDesktop();
  return invoke("worker_forget", { key });
}

/** Every Worker script and Pages project in the account, including ones made elsewhere. */
export async function workerAccountList(token: string, accountId: string): Promise<Array<{ name: string; pages: boolean; host: string }>> {
  requireDesktop();
  return invoke("worker_account_list", { token, accountId });
}

export async function workerAccountDelete(token: string, accountId: string, name: string, pages: boolean): Promise<void> {
  requireDesktop();
  return invoke("worker_account_delete", { token, accountId, name, pages });
}

export type RuleAction = "block" | "direct";

/** One imported list. Its rules stay in the app's data directory, never in the profile. */
export interface RuleList {
  id: string;
  name: string;
  action: RuleAction;
  importedAt: number;
  count: number;
  enabled: boolean;
}

export type IgnoredBecause = "unsupported" | "needsDatabase" | "tooBroad" | "duplicate" | "overLimit";

export interface RuleImportOutcome {
  cancelled: boolean;
  list: RuleList | null;
  accepted: number;
  ignored: Partial<Record<IgnoredBecause, number>>;
}

export interface RuleMatch {
  /** null is the tunnel. */
  action: RuleAction | null;
  rule: string | null;
}

export async function ruleLists(): Promise<RuleList[]> {
  if (!isDesktopRuntime()) return [];
  return invoke("rule_lists");
}

export async function importRuleList(action: RuleAction): Promise<RuleImportOutcome> {
  requireDesktop();
  return invoke("rule_list_import", { action });
}

export async function setRuleListEnabled(id: string, enabled: boolean): Promise<void> {
  requireDesktop();
  return invoke("rule_list_set_enabled", { id, enabled });
}

export async function deleteRuleList(id: string): Promise<void> {
  requireDesktop();
  return invoke("rule_list_delete", { id });
}

/** How many entries of a rules box are rules, and the ones that are not. */
export async function checkRules(text: string): Promise<{ count: number; invalid: string[] }> {
  requireDesktop();
  return invoke("rule_check", { text });
}

/** Which rule a destination meets, worked out from the rules alone: no lookup. */
export async function matchRule(destination: string, block: string, direct: string): Promise<RuleMatch> {
  requireDesktop();
  return invoke("rule_match", { destination, block, direct });
}

// ------------------------------------------------------------ FilterNet diag

export interface NetworkPreFlightHint {
  quicBlocked: boolean;
  sniResetConfirmed: boolean;
  antiFragTrap: boolean;
  tlsIntercepted: boolean;
  dnsPoisoned: boolean;
  httpsRrStripped: boolean;
  workingEvasions: string[];
  bestEvasionMethod: string;
  bestEchDns: string;
  ispVerdict: string;
  elapsedMs: number;
}

export interface DiagSummary {
  verdict: string;
  healthScore: number;
  censorshipSeverity: string;
  headlineEn: string;
  headlineFa: string;
  findingsEn: string[];
  findingsFa: string[];
  bestEvasionMethod: string;
  recommendedDns: string;
  quicBlocked: boolean;
  sniResetConfirmed: boolean;
  antiFragTrap: boolean;
  dnsPoisoned: boolean;
  httpsRrStripped: boolean;
}

export interface DiagRecommendation {
  key: string;
  title: string;
  detail: string;
  action: string;
  value: string;
}

export interface NetworkDiagState {
  status: "idle" | "running" | "done" | "cancelled" | "error";
  percent: number;
  stage: string;
  label: string;
  error: string | null;
  summary: DiagSummary | null;
  recommendations: DiagRecommendation[];
  preFlight: NetworkPreFlightHint | null;
  htmlReport: string | null;
  runId: number;
}

export async function startNetworkDiag(
  region: "auto" | "ir" | "global",
  quick: boolean,
  redactIps: boolean,
  lang: "en" | "fa",
): Promise<number> {
  requireDesktop();
  return invoke("start_network_diag", { region, quick, redactIps, lang });
}

export async function pollNetworkDiag(): Promise<NetworkDiagState> {
  requireDesktop();
  return invoke("poll_network_diag");
}

export async function cancelNetworkDiag(): Promise<boolean> {
  requireDesktop();
  return invoke("cancel_network_diag");
}

export async function clearNetworkDiag(): Promise<void> {
  requireDesktop();
  return invoke("clear_network_diag");
}

export async function saveHtmlReport(contents: string, filename: string): Promise<string> {
  requireDesktop();
  return invoke("save_html_report", { contents, filename });
}
