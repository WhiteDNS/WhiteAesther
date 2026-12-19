import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { DEFAULT_PROFILE } from "../types.ts";
import { EMPTY_LIBRARY, activeProfile, applyProfile, parseProfile, profileLink, readSubscription, removeProfile, saveManual } from "./aetherProfiles.ts";

const link = "aether://192.0.2.2:1701?protocol=masque&transport=h3&sni=Chess.com&opener=stun&psiphon=chain&psiphon_mode=auto&region=DE#Test";

test("a selected subscription uses its transport, endpoint and country without carrying secrets", () => {
  const p = parseProfile(link)!;
  assert.deepEqual(parseProfile(profileLink(p)), p);
  const selected = { link, region: "NL" };
  const base = { ...DEFAULT_PROFILE, accessToken: "secret", upstreamProxy: "private" };
  const effective = applyProfile(base, activeProfile({ ...EMPTY_LIBRARY, selected }));
  assert.equal(effective.peer, "192.0.2.2:1701");
  assert.equal(effective.masqueTransport, "h3");
  assert.equal(effective.masqueOpener, "stun");
  assert.equal(effective.psiphon.egressRegion, "NL");
  assert.deepEqual(effective.carriers, { first: "aether", second: "psiphon" });
  assert.equal(effective.autoRoute, false);
  assert.equal(effective.accessToken, null);
  assert.equal(base.accessToken, "secret");
  assert.equal(parseProfile(link.replace("#", "&warp_private_key=secret#")), null);
});

test("subscription plain and base64 import, local copy/edit/delete and hiding", () => {
  const p = parseProfile(link)!;
  const raw = link + "\nss://skip";
  const imported = readSubscription(raw);
  assert.deepEqual(readSubscription(Buffer.from(raw).toString("base64")), imported);
  assert.equal(imported.skipped, 1);
  const copy = profileLink({ ...p, name: "Copy" });
  const edit = profileLink({ ...p, name: "Edit" });
  const lib = saveManual({ ...EMPTY_LIBRARY, subscription: [link], selected: { link } }, copy);
  const hidden = removeProfile(saveManual(lib, edit, copy), link, true);
  assert.deepEqual(hidden.subscription, [link]);
  assert.deepEqual(hidden.hidden, [link]);
  assert.equal(hidden.selected, null);
  assert.deepEqual(removeProfile(hidden, edit, false).manual, []);
});

test("parses the public guide subscription", { skip: !process.env.WHITEAESTHER_TEST_WINDOWS_SUB }, () => {
  const result = readSubscription(readFileSync(process.env.WHITEAESTHER_TEST_WINDOWS_SUB!, "utf8"));
  assert.equal(result.links.length, 56);
  assert.equal(result.skipped, 0);
  assert.equal(result.links.filter(v => parseProfile(v)?.psiphon).length, 54);
});
