import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowUpCircle, BadgeCheck, Search, ShieldAlert, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Advanced } from "@/features/Advanced";
import { AetherProfiles } from "@/features/AetherProfiles";
import { LIBRARY_KEY, activeProfile, applyProfile as applyAetherProfile, loadLibrary, type ProfileLibrary } from "@/core/aetherProfiles";
import { Simple } from "@/features/Simple";
import { type CarryMode, carryFromProfile } from "@/features/carry";
import { SAMPLE_MS, type Sample, append } from "@/features/latency";
import { CommandPalette } from "@/features/CommandPalette";
import type { SectionId } from "@/features/settingsIndex";
import logo from "@/assets/logo.png";
import { type Release, checkForUpdate, dismiss as dismissUpdate } from "@/core/updates";
import { applyLanguage, getLanguage, setLanguage } from "@/core/i18n";
import { useLanguage, useT } from "@/core/useT";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  getCoreLogs, getCoreStatus, isDesktopRuntime, loadProfile, probeCore, probeLatency, runtimeInfo,
  NEEDS_ADMINISTRATOR, fullTunnelIsPermitted, restartAsAdministrator, resumingFullTunnel,
  raceCarriers, saveProfile as persistProfile, setFullTunnel, setSystemProxy, startCore, stopCore,
  subscribeCore,
  subscribeTrayActions,
} from "@/core/api";
import { profileForWinner } from "@/core/winner";
import { endpointError, withNormalizedEndpoint } from "@/core/endpoint";
import { engineSettingsApply } from "@/types";
import {
  DEFAULT_PROFILE, IDLE_SNAPSHOT, type ConnectionProfile, type CoreLogEvent, type CoreProbe,
  type CoreSnapshot,
} from "@/types";

const ACTIVE = new Set(["starting", "scanning", "connecting", "connected", "reconnecting"]);
const MODE_KEY = "whiteaesther.mode";
// Supplied by vite.config from package.json, or overridden by CI. No fallback
// version here on purpose: a wrong number in the footer is worse than a missing
// one, because it is the first thing a bug report quotes.
const appVersion = import.meta.env.VITE_APP_VERSION || "unknown";

type Mode = "simple" | "advanced";
type Toast = { title: string; message: string; error?: boolean };

export default function App() {
  const [mode, setMode] = useState<Mode>(
    () => (localStorage.getItem(MODE_KEY) as Mode | null) ?? "simple",
  );
  const [profile, setProfile] = useState<ConnectionProfile>(DEFAULT_PROFILE);
  const [aetherLibrary, setAetherLibrary] = useState(loadLibrary);
  const [aetherProfilesOpen, setAetherProfilesOpen] = useState(false);
  const [snapshot, setSnapshot] = useState<CoreSnapshot>(IDLE_SNAPSHOT);
  const [probe, setProbe] = useState<CoreProbe>({
    available: false, path: null, version: null, message: "Checking core…",
  });
  const [logs, setLogs] = useState<CoreLogEvent[]>([]);
  const [runtime, setRuntime] = useState("Desktop shell");
  const [toast, setToast] = useState<Toast | null>(null);
  const [latency, setLatency] = useState<Sample[]>([]);
  const [palette, setPalette] = useState(false);
  const [jumpTo, setJumpTo] = useState<{ section: SectionId; at: number } | null>(null);
  /** A published release newer than this build, once one has been noticed. */
  const [update, setUpdate] = useState<Release | null>(null);

  const t = useT();
  const language = useLanguage();
  const desktop = isDesktopRuntime();

  // The stored preference has to reach the document as well as the components:
  // direction is a document property, and nothing below can set it.
  useEffect(() => {
    applyLanguage(language);
  }, [language]);
  const imported = useMemo(() => activeProfile(aetherLibrary), [aetherLibrary]);
  const effective = useMemo(() => withNormalizedEndpoint(applyAetherProfile(profile, imported)), [profile, imported]);
  function changeAetherLibrary(next: ProfileLibrary) {
    localStorage.setItem(LIBRARY_KEY, JSON.stringify(next));
    setAetherLibrary(next);
  }

  const notify = useCallback((title: string, message: string, error?: boolean) => {
    setToast({ title, message, error });
  }, []);
  const showError = useCallback(
    (error: unknown) => notify(t("Action failed"), error instanceof Error ? error.message : String(error), true),
    [notify, t],
  );

  useEffect(() => {
    localStorage.setItem(MODE_KEY, mode);
  }, [mode]);
  // Stable, because the curtain's Escape listener re-subscribes when it changes.
  const setAdvanced = useCallback((open: boolean) => setMode(open ? "advanced" : "simple"), []);

  useEffect(() => {
    let disposed = false;
    let unsubscribe: (() => void) | undefined;
    void (async () => {
      if (!desktop) {
        setRuntime("Browser preview");
        setProbe({ available: false, path: null, version: null, message: "Open the desktop app to control Aether." });
        return;
      }
      try {
        // Subscribe first, then settle the rest independently: with Promise.all, one rejection
        // (loadProfile throws on any stored profile that fails validation) skipped subscribeCore
        // too, leaving the app blind to a running core for the whole session.
        unsubscribe = await subscribeCore(
          (next) => { if (!disposed) setSnapshot(next); },
          (batch) => { if (!disposed) setLogs((current) => [...current, ...batch].slice(-1000)); },
        );
        if (disposed) return;
        const [info, saved, current, history] = await Promise.allSettled([runtimeInfo(), loadProfile(), getCoreStatus(), getCoreLogs()]);
        if (disposed) return;
        if (info.status === "fulfilled") setRuntime(`${info.value.os} · ${info.value.arch}`);
        if (saved.status === "fulfilled") setProfile(saved.value);
        if (current.status === "fulfilled") setSnapshot(current.value);
        if (history.status === "fulfilled") setLogs(history.value);
        if (saved.status === "rejected") showError(saved.reason);
        setProbe(await probeCore(saved.status === "fulfilled" ? saved.value : DEFAULT_PROFILE));
      } catch (error) {
        if (!disposed) showError(error);
      }
    })();
    return () => { disposed = true; unsubscribe?.(); };
  }, [desktop, showError]);

  useEffect(() => {
    if (!toast) return;
    const timeout = window.setTimeout(() => setToast(null), 4_000);
    return () => window.clearTimeout(timeout);
  }, [toast]);

  // The round-trip series behind the status chart. Only runs while a tunnel is
  // up, and the history is thrown away on disconnect: samples from the previous
  // route say nothing about the next one.
  useEffect(() => {
    if (!desktop || snapshot.state !== "connected") {
      setLatency([]);
      return;
    }
    let disposed = false;
    let timer = 0;

    const sample = async () => {
      try {
        const value = await probeLatency();
        if (!disposed) setLatency((history) => append(history, value));
      } catch {
        // A probe that throws is a probe that failed; the gap in the chart says
        // so, and a toast for every five seconds of a bad route would be noise.
        if (!disposed) setLatency((history) => append(history, null));
      }
      if (!disposed) timer = window.setTimeout(() => void sample(), SAMPLE_MS);
    };
    void sample();

    return () => {
      disposed = true;
      window.clearTimeout(timer);
    };
  }, [desktop, snapshot.state]);

  // The elevated copy is started with a flag saying why, and it says so rather
  // than acting on it. Connecting is the one thing this app must never decide
  // for someone: a tunnel that comes up on its own is a tunnel nobody asked
  // for, on a network where that can be the wrong thing to have done.
  const resumedRef = useRef(false);
  useEffect(() => {
    if (!desktop || resumedRef.current) return;
    void resumingFullTunnel().then((resuming) => {
      if (!resuming || resumedRef.current) return;
      resumedRef.current = true;
      notify(
        t("Restarted with permission"),
        t("Full tunnel is ready. Press Connect when you want it."),
      );
    });
  }, [desktop, notify]);

  // A wish for full tunnel outlives the launch that made it, so an ordinary
  // start routinely has it switched on with no permission to honour it. Asking
  // then -- once, on the way in -- is what makes the app get the permission by
  // itself instead of quietly running without the thing it says it is doing.
  const askedRef = useRef(false);
  useEffect(() => {
    if (!desktop || askedRef.current || !profile.fullTunnel) return;
    askedRef.current = true;
    void fullTunnelIsPermitted()
      .then((permitted) => {
        if (!permitted) setElevationPrompt(true);
      })
      .catch(() => {
        // Not knowing is not a reason to interrupt anyone.
      });
  }, [desktop, profile.fullTunnel]);

  // Asked on the way in, and again the moment a tunnel comes up. On the
  // networks this app exists for, GitHub is not reachable until then -- so the
  // first attempt is expected to fail and the second is the one that answers.
  // Failure is silent either way: nobody needs telling that a version check did
  // not happen.
  useEffect(() => {
    if (!desktop) return;
    let disposed = false;
    void checkForUpdate(appVersion, snapshot.state === "connected").then((release) => {
      if (!disposed && release) setUpdate(release);
    });
    return () => {
      disposed = true;
    };
  }, [desktop, snapshot.state]);

  /** Everything Connect does from idle: the checks, the search, the start. */
  const connect = useCallback(async () => {
    // Refused here, with the reason beside it, rather than as a search that never ends.
    if (engineSettingsApply(effective)) {
      const problem = endpointError(effective.endpointMode, effective.peer ?? "", effective.ipFamily);
      if (problem) throw new Error(t(problem));
    }
    const latest = await probeCore(effective);
    setProbe(latest);
    if (!latest.available) throw new Error(latest.message);

    // Connect finds a way out rather than trying one. Almost nobody opens
    // Advanced: they press this button, and if it does not connect they stop
    // using the app — they do not go looking for a carrier picker they have
    // never heard of to discover that Psiphon would have worked here.
    //
    // The race says so on screen while it runs, so the minutes it can take on
    // a hard network are minutes of something visibly happening.
    let chosen = effective;
    if (effective.autoRoute) {
      const report = await raceCarriers(effective);
      if (report.cancelled) return;
      if (report.winner) chosen = profileForWinner(effective, report.winner);
      // No winner is not a reason to refuse to try. The configured carrier
      // still gets its ordinary attempt, with the supervisor's own retries
      // and a real error at the end of them — which is more use to somebody
      // than a search that shrugs.
    }
    setSnapshot(await startCore(chosen));
  }, [effective, t]);

  const toggleConnection = useCallback(async () => {
    try {
      if (ACTIVE.has(snapshot.state)) {
        setSnapshot(await stopCore());
        notify("Disconnected", "The core stopped cleanly.");
        return;
      }
      await connect();
    } catch (error) {
      showError(error);
    }
  }, [snapshot.state, connect, notify, showError]);

  // Settings the running engine read at start and cannot change in place: when
  // one changes mid-session the connection is made again with the new value.
  // Bumped by Advanced when an imported rule list is added, toggled or deleted.
  const [ruleListsVersion, setRuleListsVersion] = useState(0);
  // The routing rules too, once typing has paused: a reconnect per keystroke
  // would drop the connection a dozen times for one edit.
  const routingKey = JSON.stringify([
    effective.routeBlock,
    effective.routeDirect,
    effective.routesFile,
    effective.routeSniff,
    effective.bypassIranSites,
  ]);
  const [settledRouting, setSettledRouting] = useState(routingKey);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettledRouting(routingKey), 1500);
    return () => window.clearTimeout(timer);
  }, [routingKey]);
  const restartKey = `${effective.ipFamily}|${ruleListsVersion}|${settledRouting}|${JSON.stringify(aetherLibrary.selected)}`;
  const lastRestartKey = useRef(restartKey);
  useEffect(() => {
    if (lastRestartKey.current === restartKey) return;
    lastRestartKey.current = restartKey;
    if (!desktop || !ACTIVE.has(snapshot.state)) return;
    void (async () => {
      try {
        setSnapshot(await stopCore());
        notify(t("Reconnecting"), t("The connection is starting again with the changed setting."));
        await connect();
      } catch (error) {
        showError(error);
      }
    })();
    // Only a change of the key restarts; the rest is read when it does.
  }, [restartKey]);

  // Held in a ref so the listeners below never need re-registering. Depending on
  // the callback itself tore down and rebuilt a Tauri listener over IPC on every
  // keystroke, and re-bound the shortcut handler on every render.
  const toggleRef = useRef(toggleConnection);
  useEffect(() => {
    toggleRef.current = toggleConnection;
  }, [toggleConnection]);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        void toggleRef.current();
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPalette(true);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!desktop) return;
    let disposed = false;
    let unsubscribe: (() => void) | undefined;
    void subscribeTrayActions((action) => {
      if (disposed) return;
      if (action === "open-diagnostics") setMode("advanced");
      else if (action === "restore-proxy") {
        void stopCore()
          .then((next) => {
            setSnapshot(next);
            notify("Connection restored", "Your system proxy has been put back.");
          })
          .catch(showError);
      } else void toggleRef.current();
    })
      .then((cleanup) => { if (disposed) cleanup(); else unsubscribe = cleanup; })
      .catch(showError);
    return () => { disposed = true; unsubscribe?.(); };
  }, [desktop, notify, showError]);

  const saveProfile = useCallback(async () => {
    try {
      if (!desktop) {
        localStorage.setItem("whiteaesther-profile", JSON.stringify(profile));
      } else {
        const saved = await persistProfile(withNormalizedEndpoint(profile));
        // The response owns only the draft submitted by this Save. Any edit
        // creates a new object, including clearing a field or changing a secret.
        setProfile((current) => current !== profile ? current : ({
          ...saved,
          accessClientSecret: current.accessClientSecret,
          accessToken: current.accessToken,
        }));
      }
      notify("Profile saved", "Settings are stored locally on this device.");
    } catch (error) {
      showError(error);
    }
  }, [desktop, profile, notify, showError]);

  /**
   * A switch flipped on the Simple screen has to survive the session, so this
   * writes through to disk rather than only to state. The supervisor reads the
   * live session's copy, so both halves are kept in step.
   */
  const applyProfile = useCallback(
    (patch: Partial<ConnectionProfile>) => {
      setProfile((current) => {
        const next = { ...current, ...patch };
        if (desktop) {
          void persistProfile(withNormalizedEndpoint(next)).catch(showError);
        }
        return next;
      });
    },
    [desktop, showError],
  );

  const carry: CarryMode = carryFromProfile(profile.systemProxy, profile.fullTunnel);
  /** Set when full tunnel was asked for without the permission it needs. */
  const [elevationPrompt, setElevationPrompt] = useState(false);
  const setCarry = useCallback(
    (next: CarryMode) => {
      const wantsSystem = next === "system";
      const wantsTun = next === "tun";
      applyProfile({ systemProxy: wantsSystem, fullTunnel: wantsTun });
      // The screen offers this choice while connected, so it has to take effect
      // then, rather than only at the next connect.
      if (!desktop || !ACTIVE.has(snapshot.state)) return;

      // Order matters on the way in and on the way out. Turning the device on
      // before dropping the system proxy would leave the machine pointed at a
      // listener that is about to be replaced; turning it off after would leave
      // a moment with neither carrying anything.
      const apply = wantsTun
        ? setSystemProxy(false).then(() => setFullTunnel(true))
        : setFullTunnel(false).then(() => setSystemProxy(wantsSystem));

      void apply
        .then((applied) => {
          if (wantsTun && !applied) {
            // The device is the one carry mode the system itself can refuse.
            // Leaving the choice looking selected would have the screen
            // claiming a captured machine that is not.
            applyProfile({ fullTunnel: false });
            notify(
              "Full tunnel did not start",
              "The network device could not be created. Try Whole machine instead.",
              true,
            );
            return;
          }
          if (wantsTun) {
            notify("Full tunnel", "Every app on this machine is going through the tunnel.");
          } else if (wantsSystem && applied) {
            notify("Whole machine", "Your system proxy now follows the active route.");
          } else if (next === "app") {
            notify("This app only", "Your system proxy has been put back.");
          }
        })
        .catch((error) => {
          // Creating a network device needs permission this copy was not
          // started with. That is not a failure to report and walk away from:
          // it is a thing the app can go and get, so it offers to. The choice
          // stays selected across the restart, because the restart is how it
          // gets honoured.
          if (wantsTun && String(error).includes(NEEDS_ADMINISTRATOR)) {
            setElevationPrompt(true);
            return;
          }
          if (wantsTun) applyProfile({ fullTunnel: false });
          showError(error);
        });
    },
    [applyProfile, desktop, snapshot.state, notify, showError],
  );

  const retryStealth = useCallback(async () => {
    const next: ConnectionProfile = { ...profile, scanMode: "stealth" };
    setProfile(next);
    try {
      setSnapshot(await startCore(withNormalizedEndpoint(applyAetherProfile(next, imported))));
    } catch (error) {
      showError(error);
    }
  }, [profile, imported, showError]);

  return (
    <div className="flex h-full flex-col bg-background">
      <header className="flex h-[56px] shrink-0 items-center justify-between gap-3 border-b bg-[linear-gradient(180deg,hsl(var(--card-top)),hsl(var(--card)))] px-4 shadow-[inset_0_1px_0_hsl(0_0%_100%/0.03)] lg:px-6">
        <div className="flex shrink-0 items-center gap-2.5">
          <img src={logo} alt="" className="size-[26px] rounded-[7px]" />
          <span className="text-[14.5px] font-semibold tracking-tight">WhiteAesther</span>
        </div>
        <div className="flex shrink-0 items-center gap-2.5">
          <Button variant="outline" size="sm" onClick={() => setAetherProfilesOpen(true)}>
            {t("Aether profiles")}{imported && <bdi className="ms-1 hidden max-w-36 truncate sm:block"> · {imported.name}</bdi>}
          </Button>
          <button
            type="button"
            onClick={() => setPalette(true)}
            className="flex h-8 items-center gap-1.5 rounded-lg border bg-muted px-2.5 text-[12px]
              text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none
              focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Search className="size-[13px]" />
            <span>{t("Search settings")}</span>
            <kbd className="hidden rounded border bg-secondary px-1.5 py-0.5 text-[10px] font-semibold text-foreground sm:inline">
              Ctrl K
            </kbd>
          </button>
          {/* Two languages, so a toggle rather than a menu: one press, and the
              label is always the language you would get, not the one you have. */}
          <Button
            variant="ghost"
            size="sm"
            aria-label={t("Language")}
            className="h-8 px-2.5 text-[12px] font-semibold"
            onClick={() => setLanguage(getLanguage() === "fa" ? "en" : "fa")}
          >
            {language === "fa" ? "EN" : "\u0641\u0627"}
          </Button>
        </div>
      </header>

      {update ? (
        <div className="flex shrink-0 items-center gap-3 border-b border-primary/30 bg-primary/[0.08] px-4 py-2.5 lg:px-6">
          <ArrowUpCircle className="size-4 shrink-0 text-primary" />
          <div className="min-w-0 flex-1">
            <div className="text-[12.5px] font-semibold text-primary">
              WhiteAesther {update.version} {t("is available")}
            </div>
            <div className="truncate text-[11.5px] text-muted-foreground">
              {t("You are running")} {appVersion}. {t("Opening this takes you to the download page.")}
            </div>
          </div>
          <Button
            size="sm"
            onClick={() => {
              // Opened in the real browser, not in this window: downloading an
              // installer inside the app's own webview is not something it is
              // built to do.
              void openUrl(update.url).catch(showError);
            }}
          >
            {t("Get it")}
          </Button>
          <Button
            variant="ghost"
            size="icon"
            aria-label={t("Dismiss this update")}
            onClick={() => {
              // Remembered against this version only, so waving one away does
              // not silence the next.
              dismissUpdate(update.version);
              setUpdate(null);
            }}
          >
            <X className="size-4" />
          </Button>
        </div>
      ) : null}

      {snapshot.blocking ? (
        <div className="flex shrink-0 items-center gap-3 border-b border-warning/30 bg-warning/[0.09] px-4 py-2.5 lg:px-6">
          <ShieldAlert className="size-4 shrink-0 text-warning" />
          <div className="min-w-0 flex-1">
            <div className="text-[12.5px] font-semibold text-warning">{t("Traffic is blocked, not broken")}</div>
            <div className="truncate text-[11.5px] text-muted-foreground">
              {snapshot.statusMessage ??
                t("The tunnel is down and your system proxy still points at it, so nothing leaves in the clear.")}
            </div>
          </div>
          <Button
            size="sm"
            variant="outline"
            className="shrink-0"
            onClick={async () => {
              try {
                setSnapshot(await stopCore());
                notify(t("Connection restored"), t("Your system proxy has been put back."));
              } catch (error) {
                showError(error);
              }
            }}
          >
            {t("Restore my connection")}
          </Button>
        </div>
      ) : null}

      <main className="min-h-0 flex-1">
        <Simple
          snapshot={snapshot}
          profile={profile}
          probe={probe}
          carry={carry}
          latency={latency}
          onCarry={setCarry}
          onToggle={() => void toggleConnection()}
          advancedOpen={mode === "advanced"}
          onAdvanced={setAdvanced}
          onRetryStealth={() => void retryStealth()}
          onReport={() => setMode("advanced")}
          onProfile={applyProfile}
          onToast={notify}
          onOpenChain={() => {
            setMode("advanced");
            setJumpTo({ section: "chain", at: Date.now() });
          }}
          advanced={
            <Advanced
              profile={profile}
              onChange={setProfile}
              snapshot={snapshot}
              probe={probe}
              logs={logs}
              runtime={runtime}
              appVersion={appVersion}
              onSave={() => void saveProfile()}
              onToast={notify}
              jumpTo={jumpTo}
              onRuleListsChanged={() => setRuleListsVersion((version) => version + 1)}
            />
          }
        />
      </main>

      <AetherProfiles open={aetherProfilesOpen} onClose={() => setAetherProfilesOpen(false)}
        library={aetherLibrary} onChange={changeAetherLibrary} manual={profile} />
      <CommandPalette
        open={palette}
        onClose={() => setPalette(false)}
        onPick={(section) => {
          setMode("advanced");
          setJumpTo({ section, at: Date.now() });
        }}
      />

      <Credits engineVersion={probe.version} />

      {elevationPrompt ? (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 grid place-items-center bg-background/80 p-6"
        >
          <div className="w-full max-w-[440px] rounded-xl border bg-popover p-5 shadow-xl">
            <div className="text-[15px] font-semibold">Full tunnel needs permission</div>
            <p className="mt-2 text-[13px] leading-relaxed text-muted-foreground">
              Capturing every application means creating a network device, and Windows only lets an
              administrator do that. WhiteAesther can restart itself with that permission and pick up
              where it left off — you will see one Windows prompt.
            </p>
            <p className="mt-2 text-[12.5px] leading-relaxed text-muted-foreground">
              Your connection will drop for a moment while it restarts.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setElevationPrompt(false);
                  // The switch was never honoured, so it must not stay looking
                  // as though it was.
                  applyProfile({ fullTunnel: false });
                }}
              >
                Not now
              </Button>
              <Button
                size="sm"
                onClick={() => {
                  setElevationPrompt(false);
                  void restartAsAdministrator().catch((error) => {
                    // Refusing the Windows prompt lands here. Nothing was torn
                    // down, so the only thing to undo is the choice itself.
                    applyProfile({ fullTunnel: false });
                    notify(
                      "Full tunnel not started",
                      String(error).includes("refused")
                        ? "Permission was refused, so nothing was changed."
                        : String(error),
                      true,
                    );
                  });
                }}
              >
                Restart with permission
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      {toast ? (
        <div
          role="status"
          className={[
            "fixed bottom-5 end-5 z-50 flex max-w-[420px] items-start gap-2.5 rounded-lg border bg-popover p-3.5 shadow-lg",
            toast.error ? "border-destructive/50" : "border-border",
          ].join(" ")}
        >
          <BadgeCheck className={toast.error ? "size-4 text-destructive" : "size-4 text-primary"} />
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-[13px] font-semibold">{toast.title}</span>
            <span className="break-words text-xs text-muted-foreground">{toast.message}</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

/**
 * Version, engine build, licence and source — the same facts the Android client
 * puts on its About screen. AGPL-3.0 obliges us to tell people where the source
 * for the build they are running lives, so this is not decoration.
 */
function Credits({ engineVersion }: { engineVersion: string | null }) {
  return (
    <footer className="flex h-[34px] shrink-0 items-center justify-between gap-4 overflow-hidden border-t bg-sidebar-foot px-4 text-[11.5px] text-muted-foreground lg:px-6">
      <div className="flex min-w-0 items-center gap-2.5">
        <img src={logo} alt="" className="size-3.5 shrink-0 rounded opacity-85" />
        <span className="shrink-0 whitespace-nowrap">
          WhiteAesther <b className="font-semibold text-foreground/70">{appVersion}</b>
        </span>
        <Rule className="hidden md:inline" />
        <span className="hidden truncate whitespace-nowrap md:inline">
          engine <span className="tabular font-mono">{engineVersion ?? "unavailable"}</span>
        </span>
        <Rule />
        <span className="shrink-0 whitespace-nowrap">AGPL-3.0</span>
        <Rule />
        <span title="github.com/WhiteDNS/WhiteAesther" className="min-w-0 truncate whitespace-nowrap font-mono">
          github.com/WhiteDNS/WhiteAesther
        </span>
      </div>
      <span className="hidden shrink-0 whitespace-nowrap lg:inline">Built on the Aether engine</span>
    </footer>
  );
}

function Rule({ className }: { className?: string }) {
  return <span className={["shrink-0 text-border-strong", className].filter(Boolean).join(" ")}>|</span>;
}
