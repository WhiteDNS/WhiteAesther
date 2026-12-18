import { type ReactNode, useEffect, useState } from "react";
import { Check, ChevronRight, FileText, Gauge, Globe, Lock, Plug, Power, Radar, Search, ShieldAlert, ShieldCheck, X, Zap, type LucideIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { AUTOMATIC_NODE, type ExitInfo, chainStatus, exitInfo, speedTest } from "@/core/api";
import { useLanguage, useT } from "@/core/useT";
import { ExitFlag, countryName, hasFlag } from "./ExitFlag";
import { ConnectOrb, type OrbState } from "./ConnectOrb";
import { Sparkline } from "./Sparkline";
import { type Sample, summarise } from "./latency";
import { CARRY_OPTIONS, type CarryMode, carryDetail, describeCarry } from "./carry";
import type { ConnectionProfile, CoreProbe, CoreSnapshot } from "@/types";

interface SimpleProps {
  snapshot: CoreSnapshot;
  profile: ConnectionProfile;
  probe: CoreProbe;
  carry: CarryMode;
  latency: Sample[];
  onCarry: (mode: CarryMode) => void;
  onToggle: () => void;
  /** Whether the Advanced curtain is drawn back over the middle panel. */
  advancedOpen: boolean;
  onAdvanced: (open: boolean) => void;
  advanced: ReactNode;
  onRetryStealth: () => void;
  onReport: () => void;
  onProfile: (patch: Partial<ConnectionProfile>) => void;
  onToast: (title: string, message: string, error?: boolean) => void;
  /** Opens the exit chain's node list. */
  onOpenChain: () => void;
}

/** Where traffic leaves, and which node of the second hop carries it. */
interface Carrying {
  address: string;
  /** What the exit group is on: a node, or the fastest-node group. */
  node: string | null;
  auto: string | null;
}

const BUSY = new Set(["starting", "scanning", "connecting", "reconnecting"]);

/**
 * The address traffic actually leaves this machine on.
 *
 * The tunnel's SOCKS port until a second hop is running, and the hop's listener
 * after that. Everything the screen says about "point apps here" and everything
 * it measures has to follow this, or it describes a route nothing is taking.
 */
function useCarrying(snapshot: CoreSnapshot): Carrying {
  const [chain, setChain] = useState<{ address: string | null; node: string | null; auto: string | null }>(
    { address: null, node: null, auto: null },
  );
  const live = snapshot.state === "connected";

  useEffect(() => {
    const none = { address: null, node: null, auto: null };
    if (!live) {
      setChain(none);
      return;
    }
    let disposed = false;
    const read = () => {
      void chainStatus()
        .then((status) => {
          if (disposed) return;
          setChain(status.running ? { address: status.address, node: status.node, auto: status.auto } : none);
        })
        .catch(() => { if (!disposed) setChain(none); });
    };
    read();
    // The hop can be switched on from the Advanced screen while this one is
    // mounted, and the answer here changes the moment it is.
    const timer = window.setInterval(read, 4_000);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [live]);

  return { ...chain, address: chain.address ?? snapshot.socksAddress };
}

export function Simple(props: SimpleProps) {
  const { snapshot, probe } = props;
  const t = useT();
  const carrying = useCarrying(snapshot);
  const carryAddress = carrying.address;
  const busy = BUSY.has(snapshot.state);
  const failed = snapshot.state === "error";
  const live = snapshot.state === "connected";

  const { advancedOpen, onAdvanced } = props;
  useEffect(() => {
    if (!advancedOpen) return;
    const close = (event: KeyboardEvent) => {
      // A dialog on top (the settings search) owns Escape for itself.
      if (event.key === "Escape" && !document.querySelector('[role="dialog"]')) onAdvanced(false);
    };
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [advancedOpen, onAdvanced]);

  const orbState: OrbState = live ? "live" : busy ? "working" : failed ? "failed" : "idle";
  const caption = live
    ? t("Connected")
    : busy
      ? t("Searching")
      : failed
        ? t("Stopped")
        : t("Tap to connect");

  return (
    <div className="flex h-full min-h-0 flex-col overflow-y-auto">
      <div aria-hidden className="pointer-events-none sticky top-0 z-20 h-0 shrink-0 overflow-visible">
        <div className="scroll-progress-bar h-[2px] w-full origin-left bg-gradient-to-r from-primary/40 via-primary to-primary/70 rtl:origin-right" />
      </div>
      {/* Keep the panels at their content height on short windows so the carry
          picker follows them in the scroll area instead of covering settings. */}
      <div className="flex min-h-fit flex-1 shrink-0 flex-col gap-3.5 px-4 pt-4 lg:flex-row lg:gap-4 lg:px-6 lg:pt-5">
        <button
          type="button"
          aria-expanded={props.advancedOpen}
          onClick={() => props.onAdvanced(!props.advancedOpen)}
          className={[
            "surface order-1 flex h-10 w-full shrink-0 flex-row items-center justify-center gap-2 rounded-xl border px-3 transition-colors lg:h-auto lg:w-10 lg:flex-col lg:gap-3 lg:px-0",
            "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
            props.advancedOpen ? "border-primary/55 bg-primary/[0.09] text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground",
          ].join(" ")}
        >
          <ChevronRight
            className={[
              "size-4 transition-transform",
              props.advancedOpen ? "-rotate-90 lg:rotate-180 lg:rtl:rotate-0" : "rotate-90 lg:rotate-0 lg:rtl:rotate-180",
            ].join(" ")}
          />
          <span className="text-[13px] font-semibold lg:rotate-180 lg:[writing-mode:vertical-rl]">{t("Advanced settings")}</span>
        </button>

        {/* The curtain slides in from the tab's side and covers only this panel,
            so the connect box stays in reach while settings are open. */}
        <div
          className={[
            "relative flex min-w-0 flex-1 flex-col gap-3.5 overflow-hidden",
            props.advancedOpen ? "order-2" : "order-3 lg:order-2",
          ].join(" ")}
        >
          <div className={props.advancedOpen ? "hidden min-w-0 flex-1 flex-col gap-3.5 lg:flex" : "flex min-w-0 flex-1 flex-col gap-3.5"}>
            {live ? <Connected {...props} carryAddress={carryAddress} carrying={carrying} /> : null}
            {busy ? <Searching {...props} /> : null}
            {failed ? <Failed {...props} /> : null}
            {!live && !busy && !failed ? <Idle {...props} /> : null}
          </div>
          <div
            inert={!props.advancedOpen}
            className={[
              "overflow-hidden rounded-xl border bg-background transition-transform duration-300 ease-out",
              "lg:absolute lg:inset-0 lg:block lg:h-auto lg:min-h-0",
              props.advancedOpen
                ? "block h-[min(70vh,640px)] min-h-[420px] lg:translate-x-0"
                : "hidden lg:-translate-x-[105%] lg:rtl:translate-x-[105%]",
            ].join(" ")}
          >
            {props.advanced}
          </div>
        </div>

        <aside
          className={[
            "flex w-full shrink-0 flex-col items-center justify-center rounded-xl border px-5 py-6 transition-[width] duration-300 ease-out lg:px-0 lg:py-0",
            props.advancedOpen ? "order-3 lg:w-[300px]" : "order-2 lg:order-3 lg:w-[340px] xl:w-[386px]",
            live ? "bg-[radial-gradient(120%_80%_at_50%_30%,hsl(var(--primary)/0.055),transparent_70%)]" : "",
            busy ? "bg-[radial-gradient(120%_80%_at_50%_30%,hsl(var(--warning)/0.05),transparent_70%)]" : "",
          ].join(" ")}
        >
          <ConnectOrb
            state={orbState}
            caption={caption}
            disabled={!probe.available && !live && !busy}
            onClick={props.onToggle}
          />
          <Headline {...props} carryAddress={carryAddress} />
          {live && snapshot.postQuantum !== null && snapshot.postQuantum !== undefined &&
            (snapshot.transport === "masque-h2" || snapshot.transport === "masque-h3") && (
            <div className={`mx-3 mt-2 flex items-center gap-2 rounded-full border px-3 py-1.5 text-center text-xs font-medium ${snapshot.postQuantum ? "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200" : "text-muted-foreground"}`}>
              <ShieldCheck aria-hidden="true" size={15} className="shrink-0" />
              {snapshot.postQuantum ? t("Protected by post-quantum encryption") : t("Standard TLS · Post-quantum inactive")}
            </div>
          )}
          <Actions {...props} />
        </aside>
      </div>

      <div className="shrink-0 px-4 pb-4 pt-4 lg:px-6 lg:pb-5">
        <CarryPicker carry={props.carry} onCarry={props.onCarry} carryAddress={carryAddress} />
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ the panel

function Headline({ snapshot, carry, probe, carryAddress }: SimpleProps & { carryAddress: string }) {
  const t = useT();
  const live = snapshot.state === "connected";
  const busy = BUSY.has(snapshot.state);
  const failed = snapshot.state === "error";

  const title = live
    ? t("You're through")
    : busy
      ? t("Testing paths out")
      : failed
        ? t("Nothing got out")
        : t("Ready when you are");
  const detail = live
    ? `${transportName(snapshot.transport)} · ${describeCarry(carry, carryAddress, t)}`
    : busy
      ? (snapshot.statusMessage ?? t("Testing paths out of this network."))
      : failed
        ? (snapshot.lastError ?? t("Every path was refused."))
        : probe.available
          ? t("WhiteAesther finds a route that works here.")
          : probe.message;

  return (
    <div className="mt-4 max-w-[320px] px-4 text-center">
      <div className="text-[23px] font-bold leading-tight tracking-tight">{title}</div>
      {/* Engine messages and errors arrive in English whatever the reader
          chose, and English punctuation in a right-to-left paragraph lands at
          the wrong end. dir="auto" reads the direction off the text itself. */}
      <p dir="auto" className="mt-1.5 line-clamp-3 text-[13px] leading-snug text-muted-foreground">
        {detail}
      </p>
    </div>
  );
}

/**
 * Runs a real download through the tunnel and keeps the figure on the button.
 *
 * Disabled while it runs, because a second download competing with the first
 * would make both of them read slow.
 */
function SpeedTest({ onToast }: Pick<SimpleProps, "onToast">) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<number | null>(null);

  return (
    <Button
      variant="outline"
      className="h-9 px-4"
      disabled={busy}
      onClick={async () => {
        setBusy(true);
        try {
          const { mbps, seconds } = await speedTest();
          setResult(mbps);
          onToast(t("Speed test"), `${mbps.toFixed(1)} Mbps down, over ${seconds.toFixed(1)} s.`);
        } catch (error) {
          setResult(null);
          onToast(t("Speed test failed"), error instanceof Error ? error.message : String(error), true);
        } finally {
          setBusy(false);
        }
      }}
    >
      <Gauge className={busy ? "animate-spin" : undefined} />
      {busy ? t("Measuring…") : result == null ? t("Speed test") : `${result.toFixed(1)} Mbps`}
    </Button>
  );
}

function Actions({ snapshot, probe, onToggle, onRetryStealth, onToast }: SimpleProps) {
  const t = useT();
  const live = snapshot.state === "connected";
  const busy = BUSY.has(snapshot.state);
  const failed = snapshot.state === "error";

  if (busy)
    return (
      <Button variant="outline" className="mt-5 h-9 px-7" onClick={onToggle}>
        {t("Stop")}
      </Button>
    );
  if (live)
    return (
      <div className="mt-5 flex flex-wrap justify-center gap-2.5">
        <Button variant="outline" className="h-9 px-5" onClick={onToggle}>
          <Power />
          {t("Disconnect")}
        </Button>
        <SpeedTest onToast={onToast} />
      </div>
    );
  if (failed)
    return (
      <Button className="mt-5 h-9 px-5" onClick={onRetryStealth}>
        <Zap />
        {t("Try again with Stealth")}
      </Button>
    );
  return (
    <>
      <Button size="lg" className="mt-5 h-11 px-11 text-[14.5px]" onClick={onToggle} disabled={!probe.available}>
        <Zap className="size-[17px]" />
        {probe.available ? t("Connect") : t("Aether core not found")}
      </Button>
      <p className="mt-2.5 text-[11px] text-muted-foreground">
        {t("or press")} <Kbd>Ctrl</Kbd> <Kbd>Enter</Kbd>
      </p>
    </>
  );
}

function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="rounded border bg-muted px-1.5 py-0.5 font-sans text-[10px] font-semibold text-foreground">
      {children}
    </kbd>
  );
}

// -------------------------------------------------------------------- content

function Connected({
  snapshot,
  profile,
  latency,
  onProfile,
  carryAddress,
  carrying,
  onOpenChain,
}: SimpleProps & { carryAddress: string; carrying: Carrying }) {
  const t = useT();
  const summary = summarise(latency);
  const shown = summary.last ?? snapshot.latencyMs;

  return (
    <>
      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <Tile label={t("Edge")} value={snapshot.endpoint ?? "—"} />
        <Tile label={t("Transport")} value={transportName(snapshot.transport)} plain />
        <Tile label={t("Latency")} value={shown == null ? "—" : `${Math.round(shown)} ms`} good />
        <Uptime startedAt={snapshot.startedAt} />
      </div>

      <Card className="flex flex-1 flex-col p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
          <div className="min-w-0">
            <h3 className="text-[13px] font-semibold">{t("Round-trip through the tunnel")}</h3>
            <p className="mt-0.5 text-[11.5px] text-muted-foreground">
              {t("Measured every 5 s through the tunnel. Last 80 seconds.")}
            </p>
          </div>
          <div className="flex shrink-0 gap-3.5 text-end">
            <Figure label={t("min")} value={summary.min == null ? "—" : Math.round(summary.min)} />
            <Figure label={t("avg")} value={summary.avg == null ? "—" : Math.round(summary.avg)} />
            <Figure label={t("max")} value={summary.max == null ? "—" : Math.round(summary.max)} />
            <Figure
              label={t("loss")}
              value={`${Math.round(summary.loss * 100)}%`}
              tone={summary.loss > 0 ? "bad" : "good"}
            />
          </div>
        </div>
        <div className="mt-3 flex flex-1 items-end">
          {latency.length ? (
            <Sparkline history={latency} height={280} />
          ) : (
            <div className="grid h-full w-full place-items-center text-[12.5px] text-muted-foreground">
              {t("Taking the first measurement…")}
            </div>
          )}
        </div>
        {/* The sparkline draws oldest to newest left to right regardless of
            language, so its axis must not mirror with the rest of the page. */}
        <div
          dir="ltr"
          className="mt-1.5 flex justify-between font-mono text-[10.5px] text-muted-foreground"
        >
          <span>-80s</span>
          <span>-60s</span>
          <span>-40s</span>
          <span>-20s</span>
          <span>{t("now")}</span>
        </div>
      </Card>

      {profile.chain.enabled ? (
        <Card className="surface px-3.5 py-1">
          <ExitNode profile={profile} carrying={carrying} onOpen={onOpenChain} />
        </Card>
      ) : null}

      <ExitCard carryAddress={carryAddress} />

      <Card className="flex flex-col gap-3 p-3.5 md:flex-row md:items-center md:gap-3.5">
        <Toggle
          icon={Plug}
          label={t("Keep me connected")}
          help={t("Reconnect automatically if the route drops")}
          checked={profile.autoReconnect}
          onChange={(autoReconnect) => onProfile({ autoReconnect })}
        />
        <div className="h-px w-full shrink-0 bg-border md:h-8 md:w-px" />
        <Toggle
          icon={Lock}
          label={t("Block traffic if the tunnel drops")}
          help={
            profile.killSwitch
              ? t("Apps fail closed. Disconnect to put the proxy back.")
              : t("Apps fail closed instead of leaking")
          }
          checked={profile.killSwitch}
          onChange={(killSwitch) => onProfile({ killSwitch })}
        />
      </Card>
    </>
  );
}

/**
 * The address the rest of the internet sees.
 *
 * The Edge tile shows which Cloudflare gateway the tunnel connects *to*, which
 * people read as the address they appear *from* -- they are not the same, and
 * WARP is explicit that it does not move you to another country. Showing the
 * real exit address settles that question instead of leaving it to guesswork.
 */
/** Enough attempts to outlast a second hop loading its nodes. */
const EXIT_TRIES = 4;
const RETRY_AFTER_MS = 2_500;

function ExitCard({ carryAddress }: { carryAddress: string }) {
  const t = useT();
  const language = useLanguage();
  const [info, setInfo] = useState<ExitInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Keyed on where traffic is carried, so switching a second hop on or off
  // re-reads rather than leaving the previous route's address on screen.
  //
  // Retried, because the first read lands while the route is still settling: a
  // second hop answers its own port the moment it starts but cannot carry
  // anything until its nodes have loaded, and a single attempt turned that
  // half-second into a permanent error on a connection that was fine.
  useEffect(() => {
    let disposed = false;
    let timer = 0;
    setInfo(null);
    setError(null);

    const attempt = (left: number) => {
      void exitInfo()
        .then((next) => { if (!disposed) setInfo(next); })
        .catch((reason) => {
          if (disposed) return;
          if (left > 0) {
            timer = window.setTimeout(() => attempt(left - 1), RETRY_AFTER_MS);
            return;
          }
          setError(reason instanceof Error ? reason.message : String(reason));
        });
    };
    attempt(EXIT_TRIES - 1);

    return () => { disposed = true; window.clearTimeout(timer); };
  }, [carryAddress]);

  // Through a hop, warp is off by definition and says nothing about whether the
  // route is good. Judging it by warp painted a working chain as a leak.
  const good = info ? (info.chained || info.warp) : false;

  return (
    <Card className="flex items-center gap-3.5 p-3.5">
      {info && hasFlag(info.country) ? (
        <ExitFlag country={info.country} />
      ) : (
        <div
          className={[
            "grid size-[34px] shrink-0 place-items-center rounded-lg",
            good ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
          ].join(" ")}
        >
          <Globe className="size-[17px]" />
        </div>
      )}
      <div className="min-w-0 flex-1">
        <div className="text-[12.5px] font-semibold">{t("What websites see")}</div>
        <div dir="auto" className="mt-0.5 truncate text-[11.5px] text-muted-foreground">
          {error
            ? error
            : info
              ? (
                <>
                  <span className="font-medium text-foreground">{countryName(info.country, language)}</span>
                  {` · ${info.ip}${info.colo ? ` · via ${info.colo}` : ""}`}
                </>
              )
              : t("Checking…")}
        </div>
      </div>
      {info ? (
        <span
          className={[
            "shrink-0 rounded-md border px-2 py-1 text-[11px] font-semibold",
            good
              ? "border-primary/30 bg-primary/[0.11] text-primary"
              : "border-warning/40 bg-warning/[0.11] text-warning",
          ].join(" ")}
        >
          {info.chained
            ? t("Through your node")
            : info.warp
              ? t("Through the tunnel")
              : t("Not through the tunnel")}
        </span>
      ) : null}
    </Card>
  );
}

function Toggle({
  icon: Icon,
  label,
  help,
  checked,
  onChange,
}: {
  icon: LucideIcon;
  label: string;
  help: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="flex min-w-0 flex-1 items-center gap-3">
      <div
        className={[
          "grid size-[30px] shrink-0 place-items-center rounded-lg",
          checked ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
        ].join(" ")}
      >
        <Icon className="size-[15px]" />
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-[12.5px] font-semibold">{label}</div>
        <div className="mt-px truncate text-[11px] text-muted-foreground">{help}</div>
      </div>
      <Switch checked={checked} onCheckedChange={onChange} />
    </div>
  );
}

function Searching({ snapshot }: SimpleProps) {
  const t = useT();
  const attempt = snapshot.attempt;
  return (
    <Card className="flex flex-1 flex-col p-4 sm:p-5">
      <h3 className="text-[13px] font-semibold">{t("What it is trying")}</h3>
      <Progress className="mt-3" value={attempt > 0 ? Math.min(90, attempt * 12) : 25} />
      <div className="mt-4 flex flex-col">
        <Step done icon={<Check className="size-3.5" />} label={t("Device identity ready")} />
        {attempt > 0 ? (
          <Step
            icon={<X className="size-3.5" />}
            label={`${snapshot.transport === "masque-h2" ? "MASQUE H3" : "MASQUE H2"} — ${t("no reply")}`}
          />
        ) : null}
        <Step
          active
          icon={<Radar className="size-3.5" />}
          label={`${transportName(snapshot.transport)} — ${t("testing gateways")}`}
        />
      </div>
      {/* Only the Aether engine alternates MASQUE transports; other carriers report their own name. */}
      {!["psiphon", "tor", "worker"].includes(snapshot.transport ?? "") ? (
        <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-primary/25 bg-primary/[0.06] p-2.5">
          <Search className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span className="min-w-0 flex-1 break-words text-[12px] leading-relaxed text-muted-foreground">
            {t("Retries alternate the two MASQUE transports on their own. Nothing to do.")}
          </span>
        </div>
      ) : null}
      {attempt > 0 ? (
        <p className="mt-auto pt-3 text-[12px] text-muted-foreground">
          {t("Attempt")} {attempt} {t("of")} {snapshot.maxAttempts}.
        </p>
      ) : null}
    </Card>
  );
}

function Step({
  icon,
  label,
  done,
  active,
}: {
  icon: React.ReactNode;
  label: string;
  done?: boolean;
  active?: boolean;
}) {
  return (
    <div className="flex items-center gap-2.5 border-b py-2.5 last:border-b-0">
      <span
        className={[
          "grid size-6 shrink-0 place-items-center rounded-full",
          done ? "bg-primary/15 text-primary" : active ? "bg-warning/15 text-warning" : "bg-muted text-muted-foreground",
        ].join(" ")}
      >
        {icon}
      </span>
      <span className={`min-w-0 flex-1 break-words text-[13px] ${done || active ? "" : "text-muted-foreground"}`}>{label}</span>
    </div>
  );
}

/**
 * Which node of the second hop carries traffic, and the way to the list.
 *
 * The live pick while connected, so "Automatic node" names what it chose; the
 * saved choice otherwise.
 */
function ExitNode({ profile, carrying, onOpen }: { profile: ConnectionProfile; carrying: Carrying | null; onOpen: () => void }) {
  const t = useT();
  const value = carrying
    ? carrying.node === AUTOMATIC_NODE
      ? `${t("Automatic node")} · ${carrying.auto ?? "…"}`
      : (carrying.node ?? "—")
    : (profile.chain.node ?? t("Automatic node"));
  return (
    <button
      type="button"
      onClick={onOpen}
      className="flex w-full items-center justify-between gap-4 border-b py-2 text-start last:border-b-0 hover:text-primary"
    >
      <span className="text-[12.5px] text-muted-foreground">{t("Exit node")}</span>
      <span className="flex min-w-0 items-center gap-1">
        <span className="truncate font-mono text-[12.5px]">{value}</span>
        <ChevronRight className="size-3.5 shrink-0 text-muted-foreground rtl:rotate-180" />
      </span>
    </button>
  );
}

function Idle({ snapshot, profile, onOpenChain }: SimpleProps) {
  const t = useT();
  return (
    <Card className="flex flex-1 flex-col p-4 sm:p-5">
      <h3 className="text-[13px] font-semibold">{t("What will happen")}</h3>
      <p className="mt-0.5 text-[11.5px] text-muted-foreground">
        {t("The route is found for you. These are the settings it will start from.")}
      </p>
      <div className="mt-3.5 flex flex-col">
        <Fact label={t("Protocol")} value={transportName(snapshot.transport ?? "masque-h2")} />
        <Fact label={t("Search depth")} value={t(profile.scanMode)} />
        <Fact
          label={t("Addresses")}
          value={profile.ipFamily === "both" ? t("IPv4 and IPv6") : profile.ipFamily === "v6" ? t("IPv6 only") : t("IPv4 only")}
        />
        <Fact
          label={t("Gateway")}
          value={
            profile.endpointMode === "automatic" ? t("found automatically") : (profile.peer ?? t("pinned"))
          }
        />
        <Fact label={t("Local proxy")} value={profile.socksAddress} />
        {profile.chain.enabled ? <ExitNode profile={profile} carrying={null} onOpen={onOpenChain} /> : null}
      </div>
      <p className="mt-auto pt-3 text-[12px] text-muted-foreground">
        {t("Retries try other connection methods automatically, up to")} {snapshot.maxAttempts}{" "}
        {t("attempts.")}
      </p>
    </Card>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b py-2 last:border-b-0">
      <span className="shrink-0 text-[12.5px] text-muted-foreground">{label}</span>
      <span className="tabular truncate font-mono text-[12.5px]">{value}</span>
    </div>
  );
}

function Failed({ onReport, onAdvanced }: SimpleProps) {
  const t = useT();
  return (
    <Card className="flex flex-1 flex-col p-4 sm:p-5">
      <Alert variant="warning">
        <ShieldAlert />
        <AlertTitle>{t("Three things to try, in order")}</AlertTitle>
        <AlertDescription>
          <div className="mt-1.5 flex flex-col gap-1">
            <span>
              <b className="text-foreground">1</b>&nbsp; {t("Switch search depth to")}{" "}
              <b className="text-foreground">{t("Stealth")}</b> — {t("quieter probing, slower to connect")}
            </span>
            <span>
              <b className="text-foreground">2</b>&nbsp; {t("Set addresses to")}{" "}
              <b className="text-foreground">{t("IPv4 only")}</b> {t("if this network handles IPv6 badly")}
            </span>
            <span>
              <b className="text-foreground">3</b>&nbsp; {t("Turn obfuscation up to")}{" "}
              <b className="text-foreground">{t("Aggressive")}</b>
            </span>
          </div>
        </AlertDescription>
      </Alert>
      <div className="mt-auto flex flex-wrap gap-2 pt-4">
        <Button variant="outline" className="flex-1" onClick={onReport}>
          <FileText />
          {t("Build a report")}
        </Button>
        <Button variant="ghost" onClick={() => onAdvanced(true)}>
          {t("Open Advanced")}
        </Button>
      </div>
    </Card>
  );
}

// --------------------------------------------------------------------- pieces

function Tile({ label, value, plain, good }: { label: string; value: string; plain?: boolean; good?: boolean }) {
  return (
    <Card className="surface min-w-0 p-3">
      <div className="text-[10px] font-bold uppercase tracking-[0.09em] text-muted-foreground">{label}</div>
      <div
        className={[
          "mt-1 truncate text-[16px] font-semibold",
          plain ? "" : "tabular font-mono",
          good ? "text-primary" : "",
        ].join(" ")}
      >
        {value}
      </div>
    </Card>
  );
}

/** Ticks in its own component so the rest of the page does not re-render every second. */
function Uptime({ startedAt }: { startedAt: number | null }) {
  const [, setTick] = useState(0);
  useEffect(() => {
    if (startedAt == null) return;
    const timer = window.setInterval(() => setTick((value) => value + 1), 1_000);
    return () => window.clearInterval(timer);
  }, [startedAt]);
  return <Tile label="Uptime" value={formatUptime(startedAt)} />;
}

function Figure({ label, value, tone }: { label: string; value: string | number; tone?: "good" | "bad" }) {
  return (
    <div>
      <div className="text-[10px] font-bold uppercase tracking-[0.09em] text-muted-foreground">{label}</div>
      <div
        className={[
          "tabular mt-0.5 font-mono text-[13px]",
          tone === "good" ? "text-primary" : tone === "bad" ? "text-warning" : "",
        ].join(" ")}
      >
        {value}
      </div>
    </div>
  );
}

function CarryPicker({
  carry,
  onCarry,
  carryAddress,
}: Pick<SimpleProps, "carry" | "onCarry"> & { carryAddress: string }) {
  const t = useT();
  return (
    <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
      {CARRY_OPTIONS.map((option) => {
        const active = carry === option.id;
        const Icon = option.icon;
        return (
          <button
            key={option.id}
            type="button"
            disabled={option.disabled}
            aria-pressed={active}
            onClick={() => onCarry(option.id)}
            title={option.disabled ? option.disabledReason : undefined}
            className={[
              "surface flex items-start gap-3 rounded-xl border p-3.5 text-start transition-colors",
              "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
              option.disabled
                ? "cursor-not-allowed opacity-40"
                : active
                  ? "border-primary/55 bg-primary/[0.09] ring-1 ring-primary/30"
                  : "hover:bg-accent",
            ].join(" ")}
          >
            <div
              className={[
                "grid size-8 shrink-0 place-items-center rounded-[9px]",
                active ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
              ].join(" ")}
            >
              <Icon className="size-[17px]" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5">
                <span className="text-[13.5px] font-semibold">{t(option.title)}</span>
                {active ? <Check className="size-3.5 text-primary" /> : null}
              </div>
              <div className="mt-0.5 text-[11.5px] leading-snug text-muted-foreground">
                {option.disabled
                  ? option.disabledReason
                  : carryDetail(option, carryAddress, t)}
              </div>
            </div>
          </button>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------------- utils

export function formatUptime(startedAt: number | null): string {
  if (startedAt == null) return "—";
  const seconds = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;
  return `${hours}:${String(minutes).padStart(2, "0")}:${String(rest).padStart(2, "0")}`;
}

const TRANSPORT_NAMES: Record<string, string> = {
  "masque-h2": "MASQUE H2",
  "masque-h3": "MASQUE H3",
  wireguard: "WireGuard",
  "warp-in-warp": "WARP in WARP",
  "masque-in-masque": "MASQUE in MASQUE",
  "wireguard-over-masque-h2": "WireGuard over MASQUE H2",
  "wireguard-over-masque-h3": "WireGuard over MASQUE H3",
  // A carrier other than Aether reports its own name as the transport.
  psiphon: "Psiphon",
  tor: "Tor",
  worker: "Cloudflare Worker",
};

export function transportName(value: CoreSnapshot["transport"]): string {
  return TRANSPORT_NAMES[value ?? ""] ?? "MASQUE";
}
