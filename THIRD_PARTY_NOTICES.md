# Third-party notices

WhiteAesther is distributed with, and builds on, the software below. Each remains under its own
licence, and those licences are not superseded by WhiteAesther's.

## Aether

The connection engine. WhiteAesther ships the `aether` executable inside its installers and runs it
to connect, and in a reporting mode to populate the endpoint picker.

- Original creator: [CluvexStudio](https://github.com/CluvexStudio), with the Aether contributors
- Upstream: <https://github.com/CluvexStudio/Aether> — version 2.4.0
- Creator's Telegram channel and support information: <https://t.me/CluvexStudio>
- The build used here: the shared Android core in <https://github.com/WhiteDNS/WhiteAestherMobile>
  at the immutable revision and source paths in `core-source.json`, with checksum-verified desktop
  adapters for reporting, identity compatibility, process locks, stacks and persistent listeners.
- Licence: GNU Affero General Public License v3.0 — see `LICENSE`, also installed as
  `licenses/whiteaesther-AGPL-3.0.txt`
- Copyright: the Aether authors

Because WhiteAesther is built around Aether and distributes it, WhiteAesther is treated as a
derivative work and is licensed AGPL-3.0. Its complete source is public at <https://github.com/WhiteDNS/WhiteAesther>.

### BoringSSL build dependency

The core uses Boring/tokio-boring 5.3 and the shared Android project's patched boring-sys 5.3.
The source includes its post-quantum group compatibility patches and Windows/NASM build fixes.
Source and original licences are under `native/third-party/boring-sys-5.3` in the pinned
repository, copied to `third-party/boring-sys` by the desktop build. No Android NDK runtime
library is packaged.

### Trademark

"Aether", the Aether logo and its branding are trademarks of CluvexStudio and the Aether project,
and are **not** covered by the AGPL-3.0 grant. Use of the name in the WhiteDNS fork is by written
permission from the Aether maintainers, conditional on that repository remaining public. See
`TRADEMARK.md` in the Aether repository.

WhiteAesther is not an official Aether product and is not endorsed by the Aether project. Problems
with WhiteAesther should be reported to WhiteDNS, not to the Aether maintainers.

## mihomo

The second hop behind the Exit chain feature. WhiteAesther ships the `mihomo` executable inside its
installers and drives it over its local control API; the two are separate programs communicating
over documented interfaces, and no mihomo code is linked into WhiteAesther.

- Upstream: <https://github.com/MetaCubeX/mihomo>
- The build shipped here: release `v1.19.30`, downloaded unmodified by `scripts/stage-chain.mjs`,
  which refuses to stage an asset whose SHA-256 is not the one pinned in that script — so
  "unmodified" is checked at build time rather than asserted here. The Windows x86-64 binary we
  ship is `6ac25fcb26afe8e1bea24b6e6e80805bf884a33232d12e2d78dfa0b6c529ac14`; the digests for the
  other five targets are in `DIGESTS` in the same script.
- Corresponding source: <https://github.com/MetaCubeX/mihomo/tree/v1.19.30>
- Licence: GNU General Public License v3.0 — the full text is in `licenses/mihomo-GPL-3.0.txt`,
  copied verbatim from that tag and installed alongside the binary
- Copyright: the mihomo authors

**Read the licence from the tag, not from the repository's front page.** The default branch of
`MetaCubeX/mihomo` is `main`, which carries an unrelated project under an MIT licence
("Copyright 2023 KT") — and GitHub's licence API reports *that* file, so the repository shows as
MIT at a glance. The proxy core lives on the `Meta` branch and its releases, and `LICENSE` at
`v1.19.30` is the GNU GPL v3. The build we distribute is GPL-3.0.

Because mihomo is conveyed as a separate executable rather than linked, its licence does not extend
to WhiteAesther's own source, which remains AGPL-3.0. GPL-3.0 still obliges us to pass the licence
on with the binary and to say where its source is; both are above.

## psiphon-tunnel-core

The Psiphon carrier. WhiteAesther ships the `psiphon-tunnel-core` console client inside its
installers and drives it as a child process, reading its JSON notice stream and routing traffic
into the SOCKS5 listener it produces. The two are separate programs communicating over documented
interfaces, and no Psiphon code is linked into WhiteAesther.

- Upstream: <https://github.com/Psiphon-Labs/psiphon-tunnel-core>
- The build shipped here: **built from source**, not downloaded. Psiphon publishes no console-client
  executable — its releases carry only `Psiphon-Android-Library.zip`, `Psiphon-Client-Library.zip`
  and `Psiphon-iOS-Library.zip` — so `scripts/stage-psiphon.mjs` compiles `./ConsoleClient` from the
  pinned revision `v2.0.44` with `CGO_ENABLED=0 go build -trimpath`.
- Corresponding source: <https://github.com/Psiphon-Labs/psiphon-tunnel-core/tree/v2.0.44>
- Licence: GNU General Public License v3.0 — the full text is in
  `licenses/psiphon-tunnel-core-GPL-3.0.txt`, copied verbatim from that tag and installed alongside
  the binary
- Copyright: Psiphon Inc.

Because we build and distribute this binary rather than merely fetching one, GPL-3.0's source
obligation is ours to meet: the revision above is the exact source of what we ship, and the build
command is recorded here and in the staging script so anyone can reproduce it.

`PropagationChannelId` and `SponsorId` are set to the all-Fs and all-1s placeholders that appear in
tunnel-core's own tests and in open-source clients that have not been issued their own. They are not
credentials and authenticate nothing; they identify who distributed a client so Psiphon can plan
capacity. Ours are therefore indistinguishable from every other unattributed client.

### The bootstrap server list

`psiphon_server_entries.txt` is the embedded list tunnel-core bootstraps from — one hex-encoded
server entry per line. Psiphon publishes it only inside their own clients, so it is fetched from a
third-party mirror (`mbm110/MSN-GUARD`) pinned to a revision and verified against a SHA-256 before
it is staged. The digest guarantees the file cannot change under us; it does not guarantee the
entries are Psiphon's.

What guarantees the entries are Psiphon's is the signature on each one: tunnel-core verifies it
against `ServerEntrySignaturePublicKey`, which WhiteAesther now configures. Psiphon ships that key
only inside its own clients; ours is the value used by open-source clients with the same placeholder
IDs (Oblivion, MSN-GUARD, Aether_Desktop), and it is checked rather than trusted: it validates all 430
entries in this list, and `scripts/stage-psiphon.mjs` refuses to stage a list it does not validate.


## Xray-core

The Cloudflare Worker carrier. WhiteAesther ships the `xray` executable inside its installers and
drives it as a child process that opens a SOCKS5 listener on loopback. No Xray code is linked into
WhiteAesther.

- Upstream: <https://github.com/XTLS/Xray-core>
- The build shipped here: **built from source** by `scripts/stage-xray.mjs` at the module revision
  pinned in `native/xray/go.mod` (`v1.260327.1-0.20261031132019-a4a3dff5b20c`, locked by
  `native/xray/go.sum`), with `CGO_ENABLED=0 go build -trimpath`. One file is changed:
  `transport/internet/browser_dialer/dialer.go`, so the Browser Dialer page and its WebSocket accept
  only their own loopback origin instead of any origin.
- Licence: Mozilla Public License 2.0 — the full text is in `licenses/xray-core-MPL-2.0.txt`, copied
  from that revision and installed alongside the binary
- Copyright: XTLS and Project X contributors

## BPB Worker script

`src-tauri/assets/worker.js` is the script WhiteAesther deploys to the user's own Cloudflare account.
It is adapted from `bia-pain-bache/BPB-VPN` `worker/worker.js` at commit
`381df1270e3b81feaa7a878603ae049cf79a560f`. It started as the WhiteAestherMobile 1.15.1 asset and
has since been changed so that no failure inside the handler surfaces as Cloudflare error 1101.
It runs on Cloudflare, not on this machine.

- Upstream: <https://github.com/bia-pain-bache/BPB-VPN>
- Licence: GNU General Public License v3.0 only — the full text is in
  `licenses/bpb-worker-GPL-3.0.txt`

## Tor, and the lyrebird pluggable transport

The Tor carrier. WhiteAesther ships `tor` and `lyrebird` inside its installers and drives `tor` as a
child process over its loopback control port, routing traffic into the SOCKS5 listener it produces.
`tor` launches `lyrebird` itself when bridges are turned on. All are separate programs communicating
over documented interfaces, and none of their code is linked into WhiteAesther.

- Upstream: <https://gitlab.torproject.org/tpo/core/tor> and
  <https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird>
- The build shipped here: the **Tor Expert Bundle** `15.0.22`, downloaded unmodified by
  `scripts/stage-tor.mjs` and verified against the SHA-256 Tor publishes for it in
  `sha256sums-signed-build.txt` — so the check is against Tor's own number, not one we computed from
  bytes we happened to receive. The Windows x86-64 bundle we ship is
  `231dad6b9cb401a54c260db7046965ef04e4f72ff071b140d423fb5da281ab1e`; the digests for the other
  targets are in `BUNDLES` in that script.
- Corresponding source: <https://dist.torproject.org/torbrowser/15.0.22/> — note that Tor keeps only
  the current release there, so an older version named in a past build of this file will 404. The
  revision is still the record of what we shipped; `gitlab.torproject.org/tpo/core/tor` has the
  source for every version.
- Licence: BSD 3-Clause. The full texts are in `licenses/tor-BSD-3-Clause.txt` and
  `licenses/lyrebird-BSD-3-Clause.txt`, copied out of that same archive rather than fetched
  separately — a licence file that can drift from the build it describes is worse than none.
- Copyright: The Tor Project, Inc., and contributors

The bundle also supplies `geoip`, `geoip6`, and `pt_config.json`. That last file carries **Tor's own
built-in bridge lists**, which is why WhiteAesther maintains none of its own: a hand-written list
rots between releases, and this one can only go stale when the bundle does.

Tor publishes no expert bundle for `windows-aarch64` or `linux-aarch64`. Builds for those targets
ship without the Tor carrier, and the application offers only the carriers it actually has.

## FilterNet

The offline network censorship diagnostics and pre-flight fingerprinting sidecar. WhiteAesther ships
the `filternet` executable inside its installers and runs it with remote region fetches disabled so
all probes rely strictly on bundled regional JSON definitions (`src-tauri/assets/filternet/`).

- Upstream: <https://github.com/v7lthronyx1/filternet> — version `2.5.1` (`0b0054c`)
- Licence: MIT License — the full text is in `licenses/filternet-MIT.txt`
- Copyright: Aiden Azad / V7lthronyx

## Iran routing lists

The lists behind "Iranian sites bypass the tunnel": the IP ranges allocated to Iran, and the
non-`.ir` domains hosted inside it. Compiled into the binary as plain text (see
`routing/` and `src-tauri/src/iran_routes.rs`) rather than fetched at runtime, because
fetching them would need the working connection they exist to make unnecessary.

- Upstream: <https://github.com/Chocolate4U/Iran-clash-rules>
- The snapshot shipped here: `ircidr.txt` and `ir-lite.txt` from the `release` branch, taken
  unmodified apart from a four-line provenance header, and refreshed by
  `scripts/update-iran-routes.mjs`
- Licence: GNU General Public License v3.0
- Copyright: the Iran-clash-rules contributors

These are data rather than code, and they are conveyed verbatim. WhiteAesther is AGPL-3.0, which
carries the same obligations GPL-3.0 asks of us here: the source of the lists is named above and
the app's own source stays public.

## Cloudflare WARP

WhiteAesther connects to Cloudflare's WARP and MASQUE infrastructure using the protocols Aether
implements. It is not affiliated with, endorsed by, or sponsored by Cloudflare, Inc. "Cloudflare"
and "WARP" are trademarks of Cloudflare, Inc.

## Bundled fonts

- **Inter** — SIL Open Font License 1.1, © The Inter Project Authors
- **IBM Plex Mono** — SIL Open Font License 1.1, © IBM Corp.

## Application dependencies

The Rust and JavaScript dependencies are recorded in `src-tauri/Cargo.lock` and `pnpm-lock.yaml`,
each under its own licence — predominantly MIT and Apache-2.0. Notable components include Tauri
(MIT/Apache-2.0), React (MIT), Radix UI (MIT), Tailwind CSS (MIT), shadcn/ui (MIT) and Lucide
(ISC).

Two are named separately because they are not MIT or Apache-2.0 and are compiled into the shipped
binary. `rustls` (Apache-2.0 OR ISC OR MIT) with its `ring` provider (Apache-2.0 AND ISC) is the TLS
client, present for exactly one request: asking Tor's circumvention service which bridges work in a
given country, which has to travel through whichever carrier is up. `webpki-roots`
(CDLA-Permissive-2.0) supplies the trust anchors for that request — Mozilla's CA set, pinned in the
build rather than read from the machine, so a root added to this computer cannot read a request made
through a carrier.
