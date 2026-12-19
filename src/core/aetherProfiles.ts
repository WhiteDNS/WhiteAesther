import { DEFAULT_PROFILE, type ConnectionProfile } from "../types.ts";
import { normalizeEndpoint } from "./endpoint.ts";

export type AetherProfile = {
  name: string; endpoint: string; transport: "auto" | "h2" | "h3";
  scan: ConnectionProfile["scanMode"]; ip: ConnectionProfile["ipFamily"]; sni: string;
  opener: "auto" | "stun" | "quic-v2" | "off"; fingerprint: string;
  psiphon: boolean; region: string; fragment: boolean; ech: boolean;
};

export type ProfileLibrary = {
  manual: string[]; subscription: string[]; hidden: string[]; source: string;
  selected: { link: string; region?: string } | null;
};

export const EMPTY_LIBRARY: ProfileLibrary = { manual: [], subscription: [], hidden: [], source: "", selected: null };
export const LIBRARY_KEY = "whiteaesther.aetherProfiles";
const fields = new Set("protocol transport scan ip sni opener fingerprint psiphon psiphon_mode region fragment ech".split(" "));
const scans = ["turbo", "balanced", "thorough", "stealth", "verified", "ironclad"] as const;
const transports = ["auto", "h2", "h3"] as const;
const openers = ["auto", "stun", "quic-v2", "off"] as const;
const ips = ["v4", "v6", "both"] as const;

export function parseProfile(input: string): AetherProfile | null {
  try {
    if (input.length > 4096) return null;
    const url = new URL(input.trim());
    if (url.protocol !== "aether:" || !url.hostname || url.username || url.password ||
        (url.pathname && url.pathname !== "/")) return null;
    const p = url.searchParams;
    if ([...p.keys()].some(key => !fields.has(key) || p.getAll(key).length !== 1)) return null;
    const endpoint = url.hostname === "auto" && !url.port ? "" :
      normalizeEndpoint(url.hostname + ":" + (url.port || "443"));
    const transport = transports.find(value => value === (p.get("transport") ?? "auto"));
    const scan = scans.find(value => value === (p.get("scan") ?? "balanced"));
    const opener = openers.find(value => value === (p.get("opener") ?? "auto"));
    const family = (p.get("ip") ?? "both").toLowerCase();
    const aliases: Record<string, string> = { dual: "both", "4": "v4", "6": "v6", ipv4: "v4", ipv6: "v6" };
    const ip = ips.find(value => value === (aliases[family] ?? family));
    if (p.get("protocol") !== "masque" || endpoint === null || !transport || !scan || !opener || !ip ||
        (endpoint && ip !== "both" && endpoint.startsWith("[") !== (ip === "v6"))) return null;
    const sni = p.get("sni") ?? "";
    if (sni && (sni.length > 253 || !sni.split(".").every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s)))) return null;
    const fingerprint = p.get("fingerprint") ?? "";
    if (fingerprint && !/^[a-z0-9-]{1,40}$/.test(fingerprint)) return null;
    if (![null, "off", "chain"].includes(p.get("psiphon")) || ![null, "auto"].includes(p.get("psiphon_mode"))) return null;
    const psiphon = p.get("psiphon") === "chain";
    const region = (p.get("region") ?? "").toUpperCase().replace(/^ANYCOUNTRY$/, "");
    if (region && (!psiphon || !/^[A-Z]{2}$/.test(region))) return null;
    if (!["fragment", "ech"].every(key => [null, "0", "1"].includes(p.get(key)))) return null;
    const name = decodeURIComponent(url.hash.slice(1)).trim() || "Aether";
    if (name.length > 160 || /[\u0000-\u001f\u007f-\u009f]/.test(name)) return null;
    return { name, endpoint, transport, scan, ip, sni, opener, fingerprint, psiphon, region,
      fragment: p.get("fragment") === "1", ech: p.get("ech") === "1" };
  } catch {
    return null;
  }
}

export function profileLink(p: AetherProfile): string {
  const params = new URLSearchParams({ protocol: "masque", transport: p.transport, scan: p.scan, ip: p.ip });
  if (p.sni) params.set("sni", p.sni);
  if (p.opener !== "auto") params.set("opener", p.opener);
  if (p.fingerprint) params.set("fingerprint", p.fingerprint);
  if (p.fragment) params.set("fragment", "1");
  if (p.ech) params.set("ech", "1");
  if (p.psiphon) {
    params.set("psiphon", "chain");
    params.set("psiphon_mode", "auto");
    if (p.region) params.set("region", p.region);
  }
  return "aether://" + (p.endpoint || "auto") + "?" + params + "#" + encodeURIComponent(p.name);
}

export function readSubscription(raw: string): { links: string[]; skipped: number } {
  if (raw.length > 524288) throw new Error("Invalid Aether subscription or link");
  let body = raw.trim();
  if (!body.includes("://")) {
    body = new TextDecoder().decode(Uint8Array.from(atob(body.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/")),
      char => char.charCodeAt(0)));
  }
  const lines = body.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith("#"));
  if (lines.length > 256) throw new Error("Invalid Aether subscription or link");
  const parsed = lines.map(parseProfile).filter(p => p !== null);
  return { links: [...new Set(parsed.map(profileLink))], skipped: lines.length - parsed.length };
}

export function applyProfile(base: ConnectionProfile, p: AetherProfile | null): ConnectionProfile {
  if (!p) return base;
  const defaults = DEFAULT_PROFILE;
  return {
    ...base, protocol: "masque", masqueTransport: p.transport === "auto" ? defaults.masqueTransport : p.transport,
    masqueOpener: p.opener, masqueNat64: null, masqueHandshakeVia: null, scanMode: p.scan, ipFamily: p.ip,
    endpointMode: p.endpoint ? "custom-only" : "automatic", peer: p.endpoint || null, h2Peer: null,
    masqueSni: p.sni || null, masqueSniPool: "", profileRetry: false, recoveryBase: null,
    fragmentClientHello: p.fragment, fragmentSize: defaults.fragmentSize, fragmentDelay: defaults.fragmentDelay,
    fragmentSni: defaults.fragmentSni, helloShape: "", ech: p.ech ? "auto" : null,
    echResolver: null, echDomain: null, tlsGroups: null, tlsCiphers: null, tls13Ciphers: null,
    tlsKeyShares: null, tlsSigalgs: null, tlsCertCompression: null, tlsAlps: null, tlsTrustAnchors: null,
    tlsServerPadding: null, disableGrease: false, enableGreaseSigalgs: false, enableEchGrease: false,
    disableOcspStapling: false, disableSct: false, disableSessionTicket: false, disableExtensionPermutation: false,
    enrollAddress: null, apiHost: null, apiSni: null, upstreamProxy: "",
    team: null, accessToken: null, accessEmail: null, accessClientId: null, accessClientSecret: null, gateway: false,
    autoRoute: false, carriers: { first: "aether", second: p.psiphon ? "psiphon" : null },
    psiphon: { egressRegion: p.region }, chain: { ...base.chain, enabled: false },
  };
}

export function activeProfile(library: ProfileLibrary): AetherProfile | null {
  const p = library.selected && parseProfile(library.selected.link);
  if (!p) return null;
  const region = library.selected?.region;
  return p.psiphon && typeof region === "string" && /^([A-Z]{2})?$/.test(region) ? { ...p, region } : p;
}

export function loadLibrary(): ProfileLibrary {
  try {
    const saved = JSON.parse(localStorage.getItem(LIBRARY_KEY) ?? "null") as Partial<ProfileLibrary> | null;
    if (!saved) return EMPTY_LIBRARY;
    const links = (list: unknown) => Array.isArray(list)
      ? list.slice(0, 256).filter((v): v is string => typeof v === "string" && !!parseProfile(v)) : [];
    return { manual: links(saved.manual), subscription: links(saved.subscription), hidden: links(saved.hidden),
      source: typeof saved.source === "string" ? saved.source : "",
      selected: typeof saved.selected?.link === "string" && parseProfile(saved.selected.link) ? saved.selected : null };
  } catch {
    return EMPTY_LIBRARY;
  }
}

export function saveManual(library: ProfileLibrary, link: string, original?: string): ProfileLibrary {
  const manual = [...new Set(original ? library.manual.map(old => old === original ? link : old) : [...library.manual, link])];
  if (manual.length > 256) throw new Error("The profile list is full");
  return { ...library, manual, selected: original && library.selected?.link === original ? { link } : library.selected };
}

export function removeProfile(library: ProfileLibrary, link: string, subscribed: boolean): ProfileLibrary {
  return { ...library,
    manual: subscribed ? library.manual : library.manual.filter(old => old !== link),
    hidden: subscribed ? [...new Set([...library.hidden, link])] : library.hidden,
    selected: library.selected?.link === link ? null : library.selected };
}
