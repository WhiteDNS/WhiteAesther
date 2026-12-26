import { useEffect, useRef, useState, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Ellipsis, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { normalizeEndpoint } from "@/core/endpoint";
import { isDesktopRuntime } from "@/core/api";
import { useLanguage, useT } from "@/core/useT";
import {
  activeProfile, parseProfile, profileLink, readSubscription, removeProfile, saveManual,
  type AetherProfile, type ProfileLibrary,
} from "@/core/aetherProfiles";
import type { ConnectionProfile } from "@/types";

const field = "w-full min-w-0 rounded-md border bg-background px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";
const countryCodes = "AT AU BE BR CA CH CZ DE DK ES FI FR GB HK ID IE IN IT JP KR LT NL NO PL RO RS SE SG UA US".split(" ");

export function AetherProfiles({ open, onClose, library, onChange, manual }: {
  open: boolean; onClose: () => void; library: ProfileLibrary;
  onChange: (next: ProfileLibrary) => void; manual: ConnectionProfile;
}) {
  const t = useT();
  const lang = useLanguage();
  const dialog = useRef<HTMLDialogElement>(null);
  const confirmation = useRef<HTMLElement>(null);
  const [input, setInput] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [menu, setMenu] = useState("");
  const [editing, setEditing] = useState<{ original?: string; draft: AetherProfile } | null>(null);
  const [deleteLink, setDeleteLink] = useState("");
  const [shared, setShared] = useState("");
  const active = activeProfile(library);
  const entries = [
    ...library.manual.map(link => ({ link, subscribed: false })),
    ...library.subscription.filter(link => !library.hidden.includes(link) && !library.manual.includes(link))
      .map(link => ({ link, subscribed: true })),
  ];
  const countries = [...new Set([...countryCodes, ...entries.flatMap(({ link }) => parseProfile(link)?.region || []), active?.region ?? ""])]
    .filter(Boolean).sort();
  const names = new Intl.DisplayNames(lang, { type: "region" });
  const country = (code: string) => code ? names.of(code) ?? code : t("Any country");

  useEffect(() => {
    const node = dialog.current;
    if (open && node && !node.open) node.showModal();
    if (!open && node?.open) node.close();
  }, [open]);

  useEffect(() => {
    confirmation.current?.scrollIntoView({ block: "nearest" });
  }, [deleteLink]);

  async function load(source: string) {
    if (busy) return;
    setBusy(true);
    setMessage("");
    try {
      const remote = /^https:\/\//i.test(source);
      const body = remote && isDesktopRuntime() ? await invoke<string>("fetch_aether_subscription", { source }) : source;
      const { links, skipped } = remote ? readSubscription(body) :
        { links: readSubscription(source).links, skipped: 0 };
      if (!links.length || (!remote && (!parseProfile(source) || links.length !== 1))) throw new Error();
      onChange(remote ? { ...library, source, subscription: links, hidden: source === library.source ? library.hidden : [] }
        : saveManual(library, links[0]));
      setInput("");
      setMessage(t("Profiles read") + " " + links.length + " · " + t("Skipped") + " " + skipped);
    } catch {
      setMessage(t("Invalid Aether subscription or link"));
    } finally {
      setBusy(false);
    }
  }

  function saveEdit(event: FormEvent) {
    event.preventDefault();
    if (!editing) return;
    const p = editing.draft;
    const endpoint = p.endpoint.trim() ? normalizeEndpoint(p.endpoint) : "";
    const parsed = endpoint !== null && p.name.trim() && parseProfile(profileLink({ ...p, endpoint, sni: p.sni.trim() }));
    if (!parsed) { setMessage(t("Check the profile fields")); return; }
    try {
      onChange(saveManual(library, profileLink(parsed), editing.original));
      setEditing(null);
      setMessage("");
    } catch {
      setMessage(t("The profile list is full"));
    }
  }

  async function share() {
    const p = active ?? (manual.protocol === "masque" && !manual.autoRoute && manual.carriers.first === "aether" &&
      [null, "psiphon"].includes(manual.carriers.second) ? parseProfile(profileLink({
        name: manual.name || "Aether", endpoint: manual.endpointMode === "automatic" ? "" : normalizeEndpoint(manual.peer ?? "") ?? "",
        transport: manual.masqueTransport, scan: manual.scanMode, ip: manual.ipFamily, sni: manual.masqueSni ?? "",
        opener: manual.masqueOpener ?? "auto", fingerprint: "", psiphon: manual.carriers.second === "psiphon",
        region: manual.psiphon.egressRegion, fragment: manual.fragmentClientHello, ech: manual.ech === "auto",
      })) : null);
    if (!p) { setMessage(t("Choose an Aether profile to share")); return; }
    const link = profileLink(p);
    setShared(link);
    try {
      await navigator.clipboard.writeText(link);
      setMessage(t("Profile link copied"));
    } catch {
      setMessage(t("Copy the profile link below"));
    }
  }

  const changeDraft = (patch: Partial<AetherProfile>) => {
    if (editing) setEditing({ ...editing, draft: { ...editing.draft, ...patch } });
  };

  return (
    <dialog ref={dialog} onCancel={event => { event.preventDefault(); onClose(); }}
      aria-labelledby="aether-profiles-title"
      className="max-h-[85vh] w-[min(96vw,42rem)] overflow-y-auto rounded-xl border bg-card p-4 text-foreground shadow-xl backdrop:bg-black/60 sm:p-5">
      <header className="mb-4 flex items-center justify-between gap-3">
        <h2 id="aether-profiles-title" className="text-lg font-semibold">{t("Aether profiles")}</h2>
        <Button variant="ghost" size="icon" aria-label={t("Close")} onClick={onClose}><X className="size-4" /></Button>
      </header>
      <form className="flex min-w-0 flex-wrap items-end gap-2" onSubmit={event => { event.preventDefault(); void load(input.trim()); }}>
        <label className="min-w-48 flex-1 text-sm">
          {t("HTTPS subscription or aether:// link")}
          <input className={field} dir="ltr" autoComplete="off" value={input} maxLength={4096}
            disabled={busy} onChange={event => setInput(event.target.value)} />
        </label>
        <Button type="submit" disabled={busy || !input.trim()}>
          {t(busy ? "Importing…" : library.source && /^https:/i.test(input.trim()) ? "Replace subscription" : "Import profiles")}
        </Button>
      </form>
      <fieldset disabled={busy} className="min-w-0">
        <div className="my-3 flex flex-wrap gap-2">
          {library.source && <Button variant="outline" onClick={() => void load(library.source)}>{t("Refresh subscription")}</Button>}
          {library.hidden.length > 0 && <Button variant="outline" onClick={() => onChange({ ...library, hidden: [] })}>{t("Restore hidden profiles")}</Button>}
          {active && <Button variant="outline" onClick={() => { setShared(""); onChange({ ...library, selected: null }); }}>{t("Use manual settings")}</Button>}
          <Button variant="outline" onClick={() => void share()}>{t("Share profile link")}</Button>
        </div>
        {message && <p role="status" className="my-2 text-sm">{message}</p>}
        {shared && <input className={field} dir="ltr" aria-label={t("Share profile link")} value={shared} readOnly onFocus={event => event.target.select()} />}
        {active && (
          <section className="my-3 space-y-2 rounded-lg border p-3 text-sm">
            <p className="break-words font-medium">{t("Selected profile")} · <bdi>{active.name}</bdi></p>
            {active.fingerprint && active.fingerprint !== "chrome" && <p className="text-muted-foreground">{t("WhiteAesther uses its own TLS fingerprint.")}</p>}
            {active.psiphon && <label className="block">{t("Psiphon exit country")}
              <select className={field} value={active.region} onChange={event => {
                if (library.selected) onChange({ ...library, selected: { ...library.selected, region: event.target.value } });
                setShared("");
              }}>
                <option value="">{country("")}</option>
                {countries.map(code => <option key={code} value={code}>{country(code)}</option>)}
              </select>
            </label>}
          </section>
        )}
        <ul className="space-y-2">
          {entries.map(({ link, subscribed }) => {
            const p = parseProfile(link);
            if (!p) return null;
            const selected = library.selected?.link === link;
            return <li key={link} className={"overflow-hidden rounded-lg border " + (selected ? "border-primary bg-primary/10" : "bg-background")}>
              <div className="flex min-w-0 items-center">
                <button type="button" aria-pressed={selected} className="min-w-0 flex-1 px-3 py-2 text-start focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                  onClick={() => { setShared(""); setMenu(""); onChange({ ...library, selected: { link } }); }}>
                  <span className="block break-words text-sm font-medium"><bdi>{p.name}</bdi></span>
                  <span className="block text-xs text-muted-foreground">
                    {p.transport.toUpperCase()} · {p.psiphon ? country(p.region) + " · " : ""}{t(subscribed ? "Subscription" : "Manual")}
                  </span>
                </button>
                <Button variant="ghost" size="icon" className="me-1 shrink-0 text-foreground" aria-expanded={menu === link}
                  aria-label={t("Profile actions") + " " + p.name} onClick={() => setMenu(menu === link ? "" : link)}>
                  <Ellipsis className="size-5" />
                </Button>
              </div>
              {menu === link && <div className="flex flex-wrap gap-2 border-t p-2">
                <Button size="sm" variant="outline" onClick={() => {
                  setMenu(""); setMessage("");
                  setEditing({ original: subscribed ? undefined : link, draft: subscribed ? { ...p, name: p.name.slice(0, 130) + " " + t("(copy)") } : p });
                }}>{t(subscribed ? "Copy and edit" : "Edit profile")}</Button>
                <Button size="sm" variant="outline" onClick={() => {
                  setMenu("");
                  if (subscribed) onChange(removeProfile(library, link, true));
                  else setDeleteLink(link);
                }}>{t(subscribed ? "Hide profile" : "Delete profile")}</Button>
              </div>}
            </li>;
          })}
        </ul>
        {deleteLink && <section ref={confirmation} className="mt-3 space-y-2 rounded-lg border p-3 text-sm" aria-label={t("Delete profile")}>
          <p>{t("Delete profile")} · <bdi>{parseProfile(deleteLink)?.name}</bdi></p>
          <div className="flex gap-2">
            <Button size="sm" variant="destructive" onClick={() => { onChange(removeProfile(library, deleteLink, false)); setDeleteLink(""); }}>{t("Delete profile")}</Button>
            <Button size="sm" variant="outline" onClick={() => setDeleteLink("")}>{t("Cancel")}</Button>
          </div>
        </section>}
      </fieldset>
      {editing && <form onSubmit={saveEdit} className="sticky bottom-0 mt-3 grid gap-2 rounded-lg border bg-background p-3 text-sm sm:grid-cols-2" aria-label={t("Edit profile")}>
        <label>{t("Profile name")}<input autoFocus required className={field} maxLength={160} value={editing.draft.name} onChange={event => changeDraft({ name: event.target.value })} /></label>
        <label>{t("Endpoint (IP:port)")}<input dir="ltr" className={field} value={editing.draft.endpoint} onChange={event => changeDraft({ endpoint: event.target.value })} /></label>
        <label>SNI<input dir="ltr" className={field} value={editing.draft.sni} onChange={event => changeDraft({ sni: event.target.value })} /></label>
        <label>{t("Transport")}<select className={field} value={editing.draft.transport} onChange={event => changeDraft({ transport: event.target.value as AetherProfile["transport"] })}>
          <option value="auto">{t("Automatic")}</option><option value="h2">H2</option><option value="h3">H3</option>
        </select></label>
        {editing.draft.psiphon && <label>{t("Psiphon exit country")}<select className={field} value={editing.draft.region}
          onChange={event => changeDraft({ region: event.target.value })}>
          <option value="">{country("")}</option>{countries.map(code => <option key={code} value={code}>{country(code)}</option>)}
        </select></label>}
        {message && <p role="status" className="sm:col-span-2">{message}</p>}
        <div className="flex flex-wrap gap-2 sm:col-span-2">
          <Button type="submit" disabled={busy}>{t("Save profile")}</Button>
          <Button type="button" variant="outline" onClick={() => { setEditing(null); setMessage(""); }}>{t("Cancel")}</Button>
        </div>
      </form>}
    </dialog>
  );
}
