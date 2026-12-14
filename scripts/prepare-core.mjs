import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const option = (name) => { const index = process.argv.indexOf(name); return index < 0 ? undefined : process.argv[index + 1]; };
const checkout = resolve(option("--checkout") ?? "aether-source");
const overlayCheckout = resolve(option("--overlay-checkout") ?? "aether-platform");
const destination = resolve(option("--destination") ?? "aether-core");
const manifest = JSON.parse(readFileSync(join(root, "core-source.json"), "utf8"));
if (existsSync(destination)) throw new Error("Core destination already exists; choose a new empty destination.");

function checkPath(path) {
  if (typeof path !== "string" || !path || isAbsolute(path) || path.split(/[\/]/).includes("..")) {
    throw new Error("Invalid core source path.");
  }
}

function archiveInto(checkout, revision, paths, directory) {
  for (const path of paths) checkPath(path);
  const git = (args) => execFileSync("git", args, { cwd: checkout, windowsHide: true, maxBuffer: 128 * 1024 * 1024 });
  if (!/^[a-f0-9]{40}$/.test(revision) || git(["rev-parse", "--verify", revision + "^{commit}"]).toString().trim() !== revision) {
    throw new Error("Missing the pinned Aether or platform overlay revision.");
  }
  mkdirSync(directory, { recursive: true });
  if (process.platform === "win32") {
    const env = { ...process.env, GIT_INDEX_FILE: directory + ".index" };
    const run = (args, options = {}) => execFileSync("git", [
      "-c", "core.symlinks=false", "-c", "core.autocrlf=false", ...args
    ], { cwd: checkout, env, windowsHide: true, maxBuffer: 128 * 1024 * 1024, ...options });
    run(["read-tree", revision]);
    const files = run(["ls-files", "-z", "--", ...paths]);
    if (!files.length) throw new Error("The pinned source selection is empty.");
    const prefix = directory.replaceAll(String.fromCharCode(92), "/") + "/";
    run(["checkout-index", "-z", "--stdin", "--prefix=" + prefix], { input: files });
    return;
  }
  const archive = directory + ".tar";
  writeFileSync(archive, git(["archive", "--format=tar", revision, "--", ...paths]));
  execFileSync("tar", ["-xf", archive, "-C", directory], { windowsHide: true });
}

const scratchRoot = resolve(tmpdir());
const scratch = mkdtempSync(join(scratchRoot, "aether-source-"));
try {
  const base = join(scratch, "upstream");
  const platform = join(scratch, "platform");
  archiveInto(checkout, manifest.revision, manifest.sourcePaths, base);
  archiveInto(overlayCheckout, manifest.overlaySource.revision, manifest.overlays.map(item => item.source), platform);
  cpSync(base, destination, { recursive: true });
  for (const overlay of manifest.overlays) {
    checkPath(overlay.destination);
    cpSync(join(platform, overlay.source), join(destination, overlay.destination), { recursive: true });
  }
  writeFileSync(join(destination, ".core-source.json"), JSON.stringify({ repository: manifest.repository, revision: manifest.revision }) + "\n");
  execFileSync(process.execPath, [join(root, "scripts/apply-core-patches.mjs"), destination], { stdio: "inherit", windowsHide: true });
  console.log("Prepared upstream Aether " + manifest.version + " at " + destination);
} finally {
  if (dirname(resolve(scratch)) !== scratchRoot || !basename(scratch).startsWith("aether-source-")) throw new Error("Unexpected temporary source directory");
  rmSync(scratch, { recursive: true, force: true });
}
