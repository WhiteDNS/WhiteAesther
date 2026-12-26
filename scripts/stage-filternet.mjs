/**
 * Builds the pure-Go FilterNet network diagnostics sidecar and stages it as a
 * Tauri external binary. Zero external Go dependencies and CGO_ENABLED=0, so
 * every desktop target cross-compiles cleanly with the Go toolchain alone.
 */
import { existsSync } from "node:fs";
import { chmod, mkdir, rename, rm } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const moduleDir = join(appRoot, "native", "filternet");
const option = (name) => {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
};

const GO_TARGETS = {
  "x86_64-pc-windows-msvc": { GOOS: "windows", GOARCH: "amd64" },
  "aarch64-pc-windows-msvc": { GOOS: "windows", GOARCH: "arm64" },
  "x86_64-apple-darwin": { GOOS: "darwin", GOARCH: "amd64" },
  "aarch64-apple-darwin": { GOOS: "darwin", GOARCH: "arm64" },
  "x86_64-unknown-linux-gnu": { GOOS: "linux", GOARCH: "amd64" },
  "aarch64-unknown-linux-gnu": { GOOS: "linux", GOARCH: "arm64" },
};

const target = option("--target") ?? process.env.CARGO_BUILD_TARGET ?? rustHost();
const goTarget = GO_TARGETS[target];
if (!goTarget) throw new Error(`No Go target is mapped for ${target}. Add it to GO_TARGETS.`);
const extension = target.includes("windows") ? ".exe" : "";
const binariesDir = join(appRoot, "src-tauri", "binaries");
const destination = join(binariesDir, `filternet-${target}${extension}`);
await mkdir(binariesDir, { recursive: true });

const goTmp = process.env.GOTMPDIR && existsSync(process.env.GOTMPDIR) ? process.env.GOTMPDIR : tmpdir();
const hostEnv = { ...process.env, GOTMPDIR: goTmp, GOTOOLCHAIN: process.env.GOTOOLCHAIN ?? "auto" };
delete hostEnv.GOOS;
delete hostEnv.GOARCH;

console.log(`Building FilterNet for ${target} (${goTarget.GOOS}/${goTarget.GOARCH})`);
const output = `${destination}.build`;
execFileSync(
  "go",
  ["build", "-trimpath", "-ldflags=-s -w -buildid=", "-o", output, "./cmd/filternet"],
  { cwd: moduleDir, stdio: "inherit", env: { ...hostEnv, ...goTarget, CGO_ENABLED: "0" } },
);
await rm(destination, { force: true });
await rename(output, destination);
if (!extension) await chmod(destination, 0o755);

if (rustHost() === target) {
  const printed = execFileSync(destination, ["--version"], { encoding: "utf8", windowsHide: true }).trim();
  if (!printed.startsWith("filternet ")) throw new Error(`Built FilterNet reports unexpected version: ${printed}`);
  console.log(`Verified ${printed}`);
}
console.log(`Staged FilterNet for ${target}`);
console.log(`  ${destination}`);

function rustHost() {
  const out = execFileSync("rustc", ["-vV"], { encoding: "utf8", windowsHide: true });
  const host = out.match(/^host:\s*(.+)$/m)?.[1]?.trim();
  if (!host) throw new Error("Could not determine the Rust host target");
  return host;
}
