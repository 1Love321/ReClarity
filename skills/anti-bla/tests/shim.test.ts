import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { FIXTURES, readFixture } from "./fixtures/make.ts";

const SKILL = join(import.meta.dir, "..");
const sandboxWorks = !!Bun.which("bwrap") && Bun.spawnSync(["bwrap", "--ro-bind", "/", "/", "true"]).exitCode === 0;
const tmp = mkdtempSync(join(tmpdir(), "antibla-shim-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

// The installed form: the shim is copied into a folder before the folder with the fake REA. The state file in a throwaway HOME names the skill folder.
const [shimDir, reaDir, home, noHome] = ["shim-bin", "rea-bin", "home", "no-home"].map((d) => join(tmp, d)) as [string, string, string, string];
for (const d of [shimDir, reaDir, join(home, ".config", "reclarity"), noHome]) mkdirSync(d, { recursive: true });
copyFileSync(join(SKILL, "bin", "rea"), join(shimDir, "rea"));
copyFileSync(join(import.meta.dir, "fixtures", "fake-rea.ts"), join(reaDir, "rea"));
for (const d of [shimDir, reaDir]) chmodSync(join(d, "rea"), 0o755);
writeFileSync(join(home, ".config", "reclarity", "install.json"), JSON.stringify({ skill: SKILL }));

const record = (name: string): string => join(FIXTURES, "rea-record", name);
const PLAIN = record("plain.json");
const LIMITED = record("limited.json");

/** A folder with a package.json that names the entry. */
function app(name: string, main: string): string {
  const dir = join(tmp, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "main.js"), main);
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name, main: "main.js" }));
  return dir;
}

let n = 0;
/** One call of the shim. `calls` are the paths that the fake REA was asked to analyze. */
function rea(args: string[], env: Record<string, string>, opts: { home?: string; path?: string } = {}) {
  const log = join(tmp, `calls-${n++}`);
  const p = Bun.spawnSync([join(shimDir, "rea"), ...args], {
    env: { PATH: opts.path ?? `${shimDir}:${reaDir}:${dirname(process.execPath)}:/usr/bin:/bin`, HOME: opts.home ?? home, FAKE_LOG: log, ...env },
    stdout: "pipe",
    stderr: "pipe",
  });
  return { stdout: p.stdout, stderr: p.stderr.toString(), code: p.exitCode, calls: existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [] };
}
const analyze = (dir: string) => ["analyze-javascript-application", dir];

describe("the rea shim", () => {
  test("clear: the stdout and the exit code of REA pass through, REA runs one time, and the shim adds no line", () => {
    const dir = app("clear-app", readFixture("main.js").toString());
    const r = rea(analyze(dir), { FAKE_OUT: PLAIN });
    expect(r.code).toBe(0);
    expect(r.stdout.equals(readFileSync(PLAIN))).toBe(true);
    expect(r.calls).toEqual([dir]);
    expect(r.stderr).toContain("fake rea stderr");
    expect(r.stderr).not.toContain("[reclarity]");
  });

  test("a 20 MB output passes through byte for byte", () => {
    const big = join(tmp, "big.out");
    writeFileSync(big, Buffer.alloc(20 << 20, "x"));
    const r = rea(analyze(app("big-app", readFixture("main.js").toString())), { FAKE_OUT: big, FAKE_EXIT: "1" });
    expect(r.code).toBe(1);
    expect(r.stdout.equals(readFileSync(big))).toBe(true);
  });

  test("limited-real: a limit in the output of a build that is not hardened. One run, the output as it is, and the line names the limit", () => {
    const dir = app("limited-app", readFixture("main.js").toString());
    const r = rea(analyze(dir), { FAKE_OUT: LIMITED });
    expect(r.code).toBe(0);
    expect(r.stdout.equals(readFileSync(LIMITED))).toBe(true);
    expect(r.calls).toEqual([dir]);
    expect(r.stderr).toContain("[reclarity] limited-real: REA status limited (alias-selections, primitive-bytes, primitive-candidates)");
  });

  test("limited-real with a refusal: the exit code 1 of REA stays, and the line names the variable and its value", () => {
    const r = rea(analyze(app("refusal-app", readFixture("main.js").toString())), { FAKE_OUT: record("refusal.toon"), FAKE_EXIT: "1" });
    expect(r.code).toBe(1);
    expect(r.stdout.equals(readFileSync(record("refusal.toon")))).toBe(true);
    expect(r.calls).toHaveLength(1);
    expect(r.stderr).toContain("set REA_ASAR_MAX_HEADER_BYTES=17769592");
  });

  describe.skipIf(!sandboxWorks)("a hardened build", () => {
    const bla = (name: string): string => app(name, readFixture("main.bla.js").toString());

    test("REA runs two times, the second on the clean copy; its stdout and exit code are the answer, and the copy is deleted", () => {
      const dir = bla("hardened-app");
      const r = rea(analyze(dir), { FAKE_OUT: LIMITED, FAKE_CLEAN: PLAIN, FAKE_CLEAN_EXIT: "0" });
      expect(r.calls).toHaveLength(2);
      expect(r.calls[0]).toBe(dir);
      expect(r.calls[1]).toMatch(/reclarity-rea-.*\/work\/a-clean$/);
      expect(existsSync(r.calls[1]!)).toBe(false);
      expect(r.code).toBe(0);
      expect(r.stdout.equals(readFileSync(PLAIN))).toBe(true);
      expect(r.stderr).toMatch(/\[reclarity\] hardened: \d+ declarations, \d+ tests, \d+ branches and \d+ bytes removed; the program output is equal .*; REA read the clean copy\n/);
    });

    test("REA fails on the clean copy and shows no limit: the first output and exit code are the answer", () => {
      const r = rea(analyze(bla("broken-copy-app")), { FAKE_OUT: LIMITED, FAKE_CLEAN: "/dev/null", FAKE_CLEAN_EXIT: "2" });
      expect(r.calls).toHaveLength(2);
      expect(r.code).toBe(0);
      expect(r.stdout.equals(readFileSync(LIMITED))).toBe(true);
      expect(r.stderr).toContain("REA failed on the clean copy, so this is the output for the original");
    });

    test("RECLARITY=off: plain REA, one run, no line", () => {
      const r = rea(analyze(bla("off-app")), { FAKE_OUT: LIMITED, FAKE_CLEAN: PLAIN, RECLARITY: "off" });
      expect(r.calls).toHaveLength(1);
      expect(r.stdout.equals(readFileSync(LIMITED))).toBe(true);
      expect(r.stderr).not.toContain("[reclarity]");
    });

    test("ReClarity cannot load (no state file, no skill folder next to the copy): the first output is the answer, and the line says why", () => {
      const r = rea(analyze(bla("no-skill-app")), { FAKE_OUT: LIMITED, FAKE_CLEAN: PLAIN }, { home: noHome });
      expect(r.calls).toHaveLength(1);
      expect(r.code).toBe(0);
      expect(r.stdout.equals(readFileSync(LIMITED))).toBe(true);
      expect(r.stderr).toContain("[reclarity] error:");
    });
  });

  test("other commands, options and missing paths run plain REA with the same arguments and exit code", () => {
    expect(rea(["--version"], { FAKE_EXIT: "3" }).code).toBe(3);
    const missing = join(tmp, "no-such-dir");
    const r = rea(analyze(missing), { FAKE_OUT: LIMITED, FAKE_CLEAN: PLAIN });
    expect(r.calls).toEqual([missing]);
    expect(r.stdout.equals(readFileSync(LIMITED))).toBe(true);
    expect(r.stderr).not.toContain("[reclarity]");
    const flag = rea(["analyze-javascript-application", "--help"], { FAKE_OUT: LIMITED });
    expect(flag.calls).toEqual(["--help"]);
  });

  test("no real REA on PATH: exit 127 with a message, and the shim does not start itself", () => {
    const r = rea(analyze(tmp), {}, { path: `${shimDir}:${dirname(process.execPath)}:/usr/bin:/bin` });
    expect(r.code).toBe(127);
    expect(r.stderr).toContain("no other `rea` on PATH");
  });
});
