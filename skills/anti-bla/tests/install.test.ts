import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const SKILL = join(import.meta.dir, "..");
const INSTALL = join(SKILL, "scripts", "install.ts");
const PROXY = join(SKILL, "scripts", "mcp-proxy.ts");
const tmp = mkdtempSync(join(tmpdir(), "antibla-install-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/** A throwaway HOME and PATH: an empty folder in front, the fake REA behind it, and the folder of bun. Nothing of the host is touched. */
function machine(name: string) {
  const root = join(tmp, name);
  const [home, front, reaDir] = ["home", "front", "rea-bin"].map((d) => join(root, d)) as [string, string, string];
  for (const d of [home, front, reaDir]) mkdirSync(d, { recursive: true });
  const fake = join(reaDir, "rea");
  copyFileSync(join(import.meta.dir, "fixtures", "fake-rea.ts"), fake);
  chmodSync(fake, 0o755);
  const claude = join(home, ".claude.json");
  writeFileSync(claude, JSON.stringify({ mcpServers: { rea: { command: "node", args: ["/abs/rea.mjs", "mcp"] } } }));
  const env = { HOME: home, PATH: `${front}:${reaDir}:${dirname(process.execPath)}:/usr/bin:/bin`, FAKE_LOG: join(root, "calls") };
  const install = (...args: string[]) => {
    const p = Bun.spawnSync(["bun", INSTALL, ...args], { env, stdout: "pipe", stderr: "pipe" });
    return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
  };
  const launcher = (): { command: string; args: string[] } => JSON.parse(readFileSync(claude, "utf8")).mcpServers.rea;
  return { home, front, install, launcher, state: join(home, ".config", "reclarity", "install.json"), claude };
}

describe("install.ts", () => {
  test("install finds the REA entry, wraps it, and puts the shim in the first folder on PATH; --check reports it", () => {
    const m = machine("full");
    expect(m.install("--check").code).toBe(1);

    const r = m.install();
    expect(r.out).toContain(`shim: ${join(m.front, "rea")} (first on PATH)`);
    expect(r.out).toContain("mcp: claude_code wrapped");
    expect(r.code).toBe(0);
    expect(existsSync(join(m.front, "rea"))).toBe(true);
    expect(JSON.parse(readFileSync(m.state, "utf8"))).toMatchObject({ skill: SKILL, shim: join(m.front, "rea") });
    expect(m.launcher()).toEqual({ command: process.execPath, args: [PROXY, "--", "node", "/abs/rea.mjs", "mcp"] });
    expect(existsSync(join(m.home, ".bashrc"))).toBe(false);

    const c = m.install("--check");
    expect(c.code).toBe(0);
    expect(c.out).toContain("shim:");
    expect(c.out).toContain("mcp: claude_code wrapped");
  });

  test("install twice wraps once", () => {
    const m = machine("twice");
    m.install();
    expect(m.install().code).toBe(0);
    expect(m.launcher().args.filter((a) => a === PROXY)).toHaveLength(1);
  });

  test("--remove puts the launcher back, takes the shim away, and --check then reports the missing shim", () => {
    const m = machine("remove");
    const before = readFileSync(m.claude, "utf8");
    m.install();
    const r = m.install("--remove");
    expect(r.code).toBe(0);
    expect(r.out).toContain("mcp: claude_code restored");
    expect(r.out).toContain(`shim: ${join(m.front, "rea")} removed`);
    expect(existsSync(join(m.front, "rea"))).toBe(false);
    expect(existsSync(m.state)).toBe(false);
    expect(m.launcher()).toEqual(JSON.parse(before).mcpServers.rea);
    expect(m.install("--check").out).toContain("shim: not installed");
    expect(m.install("--remove").code).toBe(0);
  });

  test("a `rea` that is not a ReClarity shim in the shim folder is left alone", () => {
    const m = machine("foreign");
    writeFileSync(join(m.front, "rea"), "#!/bin/sh\necho mine\n");
    const r = m.install();
    expect(r.code).toBe(1);
    expect(r.out).toContain("is not a ReClarity shim, so it was left alone");
    expect(readFileSync(join(m.front, "rea"), "utf8")).toBe("#!/bin/sh\necho mine\n");
    expect(m.launcher().command).toBe("node");
  });

  test("no REA on PATH: exit 1 with a message", () => {
    const m = machine("no-rea");
    rmSync(join(dirname(m.front), "rea-bin", "rea"));
    const r = m.install();
    expect(r.code).toBe(1);
    expect(r.out).toContain("No REA on PATH");
  });
});
