#!/usr/bin/env bun
// Install ReClarity for REA. No hook and no agent settings are touched.
//   bun install.ts [--bin <dir>]   copy the shim `rea` before the real REA on PATH, and wrap the MCP launcher of REA
//   bun install.ts --check         report both; exit 1 when one is missing
//   bun install.ts --remove        take the shim and the wrap away: plain REA again
// The shim goes in a PATH folder that comes before the real REA (or `--bin`). A shell profile is never edited:
// when no such folder is writable, the shim goes to ~/.local/bin and the PATH line to add is printed.
// The MCP launchers come from `rea setup --dry-run --json` (REA's own report) and are changed with `rea mcp add --command`,
// so REA writes each client's file in its own format, with a backup. A wrapped launcher is `bun mcp-proxy.ts -- <original>`.
import { accessSync, chmodSync, constants, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";

const SKILL = resolve(import.meta.dir, "..");
const SHIM = join(SKILL, "bin", "rea");
const PROXY = join(SKILL, "scripts", "mcp-proxy.ts");
/** The same mark and state file as bin/rea, which runs as a copy and cannot import this file. */
const MARK = "reclarity-shim";
const STATE = join(homedir(), ".config", "reclarity", "install.json");

const isExe = (file: string): boolean => {
  try {
    accessSync(file, constants.X_OK);
    return statSync(file).isFile();
  } catch {
    return false;
  }
};
const isShim = async (file: string): Promise<boolean> => (await Bun.file(file).slice(0, 512).text()).includes(MARK);
const dirsOnPath = (): string[] => (process.env.PATH ?? "").split(delimiter).map((d) => resolve(d || "."));

/** Every `rea` on PATH, in PATH order. */
async function reasOnPath(): Promise<{ dir: string; file: string; shim: boolean }[]> {
  const found = [];
  for (const dir of dirsOnPath()) {
    const file = join(dir, "rea");
    if (isExe(file)) found.push({ dir, file, shim: await isShim(file) });
  }
  return found;
}

const isDir = (dir: string): boolean => {
  try {
    accessSync(dir, constants.W_OK);
    return statSync(dir).isDirectory();
  } catch {
    return false;
  }
};

interface Registration {
  client: string;
  command: string[];
  command_identity: string;
}
/** A wrapped launcher is `<bun> <mcp-proxy.ts> -- <original launcher>`. */
const proxied = (r: Registration): boolean => r.command.some((w) => w.endsWith("mcp-proxy.ts"));

/** The MCP registrations that REA reports. REA exits 1 when a registration needs a human; the report is on stdout all the same. */
function registrations(real: string): Registration[] {
  const p = Bun.spawnSync([real, "setup", "--dry-run", "--json"], { stdout: "pipe", stderr: "pipe" });
  const list = JSON.parse(p.stdout.toString())?.doctor?.identity?.registrations;
  if (!Array.isArray(list)) throw new Error("the report of `rea setup --dry-run --json` has no registrations");
  return list;
}

/** One launcher word for `rea mcp add --command`: bare when it is plain, else single-quoted. */
const word = (w: string): string => (/^[\w@%+=:,./-]+$/.test(w) ? w : `'${w.replaceAll("'", `'"'"'`)}'`);

/**
 * Register `command` for `client` through REA. Returns the error text, or `undefined` on success.
 * shortcut: the report says `claude_code` and `rea mcp add --agent` says `claude-code`; only the underscore/hyphen spelling is mapped,
 * so a client with a different id (`cline_vscode` is `cline`) is reported as not wrapped. Upgrade: read REA's own client table.
 */
function mcpAdd(real: string, client: string, command: string[]): string | undefined {
  let why = "";
  for (const id of new Set([client.replaceAll("_", "-"), client])) {
    const p = Bun.spawnSync([real, "mcp", "add", "--agent", id, "--command", command.map(word).join(" ")], { stdout: "pipe", stderr: "pipe" });
    if (p.exitCode === 0) return undefined;
    why = `${p.stderr.toString()}${p.stdout.toString()}`.trim().slice(0, 300);
  }
  return why;
}

const out: string[] = [];
const say = (line: string): void => void out.push(line);
const fail = (why: string): never => {
  console.error(why);
  process.exit(1);
};

const args = process.argv.slice(2);
const mode = args.includes("--check") ? "check" : args.includes("--remove") ? "remove" : "install";
const binArg = args.includes("--bin") ? resolve(args[args.indexOf("--bin") + 1] ?? fail("--bin needs a folder")) : undefined;
const found = await reasOnPath();
const real = found.find((f) => !f.shim)?.file;
if (!real) fail("No REA on PATH. Install REA first; ReClarity runs the real `rea` behind its shim.");
let state: { skill?: string; shim?: string } = {};
try {
  state = JSON.parse(readFileSync(STATE, "utf8"));
} catch {
  /* not installed */
}
let ok = true;

// 1. the shim
if (mode === "install") {
  const dirs = dirsOnPath();
  const realAt = dirs.indexOf(dirname(real!));
  const early = dirs.slice(0, realAt);
  const shimDir = binArg ?? found.find((f) => f.shim && early.includes(f.dir))?.dir ?? early.find(isDir) ?? join(homedir(), ".local", "bin");
  const dest = join(shimDir, "rea");
  if (existsSync(dest) && !(await isShim(dest))) fail(`${dest} exists and is not a ReClarity shim, so it was left alone. Choose another folder with --bin.`);
  mkdirSync(shimDir, { recursive: true });
  copyFileSync(SHIM, dest);
  chmodSync(dest, 0o755);
  mkdirSync(dirname(STATE), { recursive: true });
  writeFileSync(STATE, `${JSON.stringify({ skill: SKILL, shim: dest }, null, 2)}\n`);
  state = { skill: SKILL, shim: dest };
}
if (mode !== "remove") {
  const dest = state.shim;
  const now = await reasOnPath();
  if (!dest || !existsSync(dest)) {
    ok = false;
    say("shim: not installed");
  } else if (resolve(now[0]?.file ?? "") !== resolve(dest)) {
    ok = false;
    say(`shim: ${dest} is not first on PATH. Add this line to your shell profile: export PATH="${dirname(dest)}:$PATH"`);
  } else if (!readFileSync(dest).equals(readFileSync(SHIM)) || state.skill !== SKILL) {
    ok = false;
    say(`shim: ${dest} is first on PATH but it is not the one of this skill folder. Run install.ts again.`);
  } else say(`shim: ${dest} (first on PATH)`);
}

// 2. the MCP launchers
let regs: Registration[] = [];
try {
  regs = registrations(real!);
} catch (e) {
  ok = mode === "remove" ? ok : false;
  say(`mcp: the report of REA could not be read (${(e as Error).message})`);
}
for (const r of regs) {
  if (mode === "remove") {
    if (!proxied(r)) continue;
    const why = mcpAdd(real!, r.client, r.command.slice(r.command.indexOf("--") + 1));
    if (why) ok = false;
    say(`mcp: ${r.client} ${why ? `NOT restored: ${why}` : "restored"}`);
  } else if (proxied(r)) say(`mcp: ${r.client} wrapped`);
  else if (r.command_identity !== "owned") say(`mcp: ${r.client} is not a REA launcher that ReClarity can wrap (${r.command_identity}); left alone`);
  else if (mode === "check") {
    ok = false;
    say(`mcp: ${r.client} not wrapped`);
  } else {
    const why = mcpAdd(real!, r.client, [process.execPath, PROXY, "--", ...r.command]);
    if (why) ok = false;
    say(`mcp: ${r.client} ${why ? `NOT wrapped: ${why}` : "wrapped"}`);
  }
}
if (!regs.length) say("mcp: no REA MCP registration found (run `rea setup`, then this command again)");

// 3. remove: the shim goes last, because the unwrap above needs the real REA
if (mode === "remove") {
  for (const f of new Set([...found.filter((f) => f.shim).map((f) => f.file), ...(state.shim && existsSync(state.shim) && (await isShim(state.shim)) ? [state.shim] : [])])) {
    rmSync(f);
    say(`shim: ${f} removed`);
  }
  rmSync(STATE, { force: true });
}
console.log(out.join("\n"));
process.exit(ok ? 0 : 1);
