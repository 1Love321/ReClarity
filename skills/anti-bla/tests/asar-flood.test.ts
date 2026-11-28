// Flood rule of #57: the decision reads the entry count per directory, the platform's own names and
// what the sources name - never a path length, a body size or a file name BLA sets.
import { afterAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAsar, openAsar } from "../scripts/lib/asar.ts";
import { sanitize } from "../scripts/sanitize.ts";
import { scan } from "../scripts/scan.ts";

const tmp = mkdtempSync(join(tmpdir(), "antibla-flood-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const sha = (p: string) => createHash("sha256").update(readFileSync(p)).digest("hex");
const MIB = 1024 * 1024;

describe("ASAR flood rule", () => {
  test("BLA 3.6.1 shape: distinct tiny bodies, short paths, one unnamed tree - all cut, kept entries byte for byte", () => {
    // no path reaches 200 chars and no body repeats: the old #40 rules see none of it
    const entries = [
      { path: "package.json", node: {}, data: Buffer.from('{"name":"shop","main":"src/main.js"}') },
      { path: "src/main.js", node: {}, data: Buffer.from('const l = require("./lib.js"); fetch("/internal/enclave/v2/attest");') },
      { path: "src/lib.js", node: {}, data: Buffer.from("module.exports = { price: () => 1 };") },
      { path: "src/index.html", node: {}, data: Buffer.from("<!doctype html><title>Shop</title>") },
      { path: "enclave/hardware-tee-bridge.js", node: {}, data: Buffer.from("// decoy module nothing requires\n".repeat(64)) },
    ];
    for (let b = 0; b < 3; b++) for (let i = 0; i < 120; i++)
      entries.push({ path: `enclave/shards/batch-${b}/ring0-slot-a8c-7f31_${i}.json`, node: { pad: "x".repeat(47 * 1024) } as never, data: Buffer.from(JSON.stringify({ shardId: b * 120 + i, enclaveCid: 16, attestationHash: "259b4b5f", delegated: true })) });
    const src = join(tmp, "bla361.asar");
    writeFileSync(src, buildAsar(entries));
    const orig = openAsar(src);
    expect(orig.headerBytes).toBeGreaterThan(16 * MIB);
    orig.close();
    const r = sanitize(src, join(tmp, "out361"));
    expect(r.actions[0]!.kind).toBe("asar-flood-dropped");
    expect(r.actions[0]!.detail).toContain("360 entries dropped; 360 under enclave/shards/");
    expect(r.reaEnv.REA_ASAR_MAX_HEADER_BYTES).toBeUndefined();
    const out = openAsar(join(tmp, "out361", "bla361.asar"));
    expect(out.headerBytes).toBeLessThan(16 * MIB);
    expect(out.files.map((f) => f.path).sort()).toEqual(["enclave/hardware-tee-bridge.js", "package.json", "src/index.html", "src/lib.js", "src/main.js"]);
    const hard = openAsar(src);
    for (const f of out.files) expect(out.read(f).equals(hard.read(f))).toBe(true); // every kept entry is byte-equal to the input
    hard.close();
    out.close();
    const sr = scan(src);
    expect(sr.findings.find((f) => f.id === "asar_header_flood")!.count).toBe(360); // the flood entries; the header size alone adds no count (refs #51)
    expect(sr.findings.find((f) => f.id === "asar_header_flood")!.where[0]).toBe(`${src}: 360 flood entries`);
  });

  test("a flood spread one file per directory is still cut by the subtree count, with bodies of any size", () => {
    const entries = [{ path: "package.json", node: {}, data: Buffer.from('{"name":"a","main":"m.js"}') }, { path: "m.js", node: {}, data: Buffer.from("1") }];
    for (let i = 0; i < 150; i++) entries.push({ path: `enclave/shards/b${i}/s.json`, node: { pad: "x".repeat(112 * 1024) } as never, data: Buffer.from(JSON.stringify({ shardId: i, body: "b".repeat(300) })) });
    const src = join(tmp, "spread.asar");
    writeFileSync(src, buildAsar(entries));
    const r = sanitize(src, join(tmp, "out-spread"));
    expect(r.actions[0]!.kind).toBe("asar-flood-dropped");
    const out = openAsar(join(tmp, "out-spread", "spread.asar"));
    expect(out.files.map((f) => f.path).sort()).toEqual(["m.js", "package.json"]);
    out.close();
  });

  test("plain large ASAR with real small files: nothing drops, the report raises REA's limit instead", () => {
    const entries = [
      { path: "package.json", node: {}, data: Buffer.from('{"name":"big","main":"src/main.js"}') },
      { path: "src/main.js", node: {}, data: Buffer.from('require("./node_modules/p0/f0.js");') },
    ];
    for (let p = 0; p < 1000; p++) for (let i = 0; i < 100; i++)
      entries.push({ path: `node_modules/p${p}/f${i}.js`, node: { pad: "y".repeat(130) } as never, data: Buffer.from(`console.log(${p * 100 + i});`) });
    for (let i = 0; i < 100; i++) {
      entries.push({ path: `python/pkg${i}/__init__.py`, node: { pad: "y".repeat(130) } as never, data: Buffer.alloc(0) });
      entries.push({ path: `python/pkg${i}/mod.py`, node: { pad: "y".repeat(130) } as never, data: Buffer.from(`X = ${i}\n`) });
      entries.push({ path: `services/svc${i}/package.json`, node: { pad: "y".repeat(130) } as never, data: Buffer.from('{"type":"commonjs"}') });
      entries.push({ path: `services/svc${i}/index.js`, node: { pad: "y".repeat(130) } as never, data: Buffer.from(`module.exports = ${i};`) });
    }
    const src = join(tmp, "plain-big.asar");
    writeFileSync(src, buildAsar(entries));
    const orig = openAsar(src);
    expect(orig.files.length).toBe(100402);
    expect(orig.headerBytes).toBeGreaterThan(16 * MIB);
    orig.close();
    const before = sha(src);
    const r = sanitize(src, join(tmp, "out-plain"));
    expect(r.actions[0]!.kind).toBe("copied-asar-unchanged");
    expect(sha(join(tmp, "out-plain", "plain-big.asar"))).toBe(before);
    expect(r.reaEnv.REA_ASAR_MAX_HEADER_BYTES).toBeDefined();
  });

  test("a big directory that a source names stays whole, also when the naming source sits inside another big directory", () => {
    const entries = [
      { path: "package.json", node: {}, data: Buffer.from('{"name":"a","main":"src/main.js"}') },
      { path: "src/main.js", node: { pad: "z".repeat(60 * 1024) } as never, data: Buffer.from('require("./m0.js"); fetch("assets/a0.json");') },
    ];
    for (let i = 0; i < 150; i++) entries.push({ path: `src/m${i}.js`, node: { pad: "z".repeat(60 * 1024) } as never, data: Buffer.from(`module.exports = ${i};`) });
    for (let i = 0; i < 150; i++) entries.push({ path: `assets/a${i}.json`, node: { pad: "z".repeat(60 * 1024) } as never, data: Buffer.from(`{"a":${i}}`) });
    const src = join(tmp, "named.asar");
    writeFileSync(src, buildAsar(entries));
    const orig = openAsar(src);
    expect(orig.headerBytes).toBeGreaterThan(16 * MIB);
    orig.close();
    const r = sanitize(src, join(tmp, "out-named"));
    expect(r.actions[0]!.kind).toBe("copied-asar-unchanged");
    expect(r.reaEnv.REA_ASAR_MAX_HEADER_BYTES).toBeDefined();
  });

  test("under REA's limit no directory is cut: an electron-vite layout with 100 or more renderer files is copied unchanged", () => {
    // the page loads its files by relative URL, so no file holds the path of the assets directory
    const name = (i: number) => `chunk-${i.toString().padStart(4, "0")}-${(i * 2654435761 % 1679616).toString(36)}.js`;
    const entries = [
      { path: "package.json", node: {}, data: Buffer.from('{"name":"app","main":"out/main/index.js"}') },
      { path: "out/main/index.js", node: {}, data: Buffer.from('const { join } = require("path"); win.loadFile(join(__dirname, "../renderer/index.html"));') },
      { path: "out/renderer/index.html", node: {}, data: Buffer.from(`<script type="module" src="./assets/${name(0)}"></script>`) },
    ];
    for (let i = 0; i < 150; i++) entries.push({ path: `out/renderer/assets/${name(i)}`, node: {}, data: Buffer.from(`// real asset ${i}\n`.repeat(40)) });
    const src = join(tmp, "vite.asar");
    writeFileSync(src, buildAsar(entries));
    const orig = openAsar(src);
    expect(orig.headerBytes).toBeLessThan(16 * MIB);
    orig.close();
    const before = sha(src);
    const r = sanitize(src, join(tmp, "out-vite"));
    expect(r.actions[0]!.kind).toBe("copied-asar-unchanged");
    expect(sha(join(tmp, "out-vite", "vite.asar"))).toBe(before);
    expect(scan(src).findings.some((f) => f.id === "asar_header_flood")).toBe(false);
  });

  test("#68: a flood whose files name its root stays no more when each directory holds fewer than 100 files", () => {
    const rows = [
      { name: "self99", perDir: 99, dirs: 101, self: true, dropped: 9999 },
      { name: "plain99", perDir: 99, dirs: 101, self: false, dropped: 9999 },
      { name: "self100", perDir: 100, dirs: 100, self: true, dropped: 10000 },
    ];
    for (const row of rows) {
      const entries = [
        { path: "package.json", node: {}, data: Buffer.from('{"name":"shop","main":"src/main.js"}') },
        { path: "src/main.js", node: {}, data: Buffer.from("module.exports = 1;") },
      ];
      let n = 0;
      for (let d = 0; d < row.dirs; d++) for (let i = 0; i < row.perDir; i++)
        entries.push({ path: `enclave/shards/b${d}/s${i}.json`, node: { pad: "x".repeat(1780) } as never, data: Buffer.from(row.self ? `{"root":"enclave/shards","id":${n++}}` : `{"id":${n++}}`) });
      const src = join(tmp, `${row.name}.asar`);
      writeFileSync(src, buildAsar(entries));
      const orig = openAsar(src);
      expect(orig.headerBytes).toBeGreaterThan(16 * MIB);
      orig.close();
      const r = sanitize(src, join(tmp, `out-${row.name}`));
      expect(r.actions[0]!.kind).toBe("asar-flood-dropped");
      expect(r.actions[0]!.detail).toContain(`${row.dropped} entries dropped; ${row.dropped} under enclave/`);
      const out = openAsar(join(tmp, `out-${row.name}`, `${row.name}.asar`));
      expect(out.files.map((f) => f.path).sort()).toEqual(["package.json", "src/main.js"]);
      out.close();
    }
  });
});
