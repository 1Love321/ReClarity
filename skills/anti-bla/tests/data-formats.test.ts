import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { cleanApk, findApkDecoys, findDartDecoys, zeroDecoys } from "../scripts/lib/dart.ts";
import { cleanEvm, cleanEvmHex } from "../scripts/lib/evm.ts";
import { cleanModel, findModelDecoys } from "../scripts/lib/model.ts";
import { cleanPcap, countShieldRecords } from "../scripts/lib/pcap.ts";
import { findHoney } from "../scripts/lib/sqlite.ts";
import { entryData, readZip, replaceData, writeZip, type ZipEntry } from "../scripts/lib/zip.ts";
import { sanitize } from "../scripts/sanitize.ts";
import { scan } from "../scripts/scan.ts";
import { evmWithFiller, flutterLookalike, readFixture } from "./fixtures/make.ts";

const tmp = mkdtempSync(join(tmpdir(), "antibla-fmt-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const put = (name: string, data: Buffer | string): string => {
  const p = join(tmp, name);
  mkdirSync(join(p, ".."), { recursive: true });
  writeFileSync(p, data);
  return p;
};

describe("SQLite", () => {
  test("honey tables dropped, the business table and its rows kept", () => {
    const src = put("a/app.sqlite", readFixture("app.bla.sqlite"));
    expect(findHoney(src).tables.length).toBeGreaterThan(0);
    expect(scan(join(tmp, "a")).findings.map((f) => f.id)).toContain("sqlite_honey");
    const out = join(tmp, "a-out");
    sanitize(join(tmp, "a"), out);
    const db = new Database(join(out, "app.sqlite"), { readonly: true });
    const names = db.query<{ name: string }, []>("select name from sqlite_master").all().map((r) => r.name);
    expect(names.some((n) => n.includes("enclave"))).toBe(false);
    expect(db.query("select account_id, plan_tier from license_cache").all()).toEqual([{ account_id: "acct_prod_01", plan_tier: "enterprise" }]);
    db.close();
    expect(findHoney(src).tables.length).toBeGreaterThan(0); // original untouched
  });

  test("a user table that shares one honey name, with other columns, is not dropped", () => {
    const p = join(tmp, "b/user.sqlite");
    mkdirSync(join(tmp, "b"), { recursive: true });
    const db = new Database(p);
    db.run("create table enclave_key_hierarchy (id integer primary key, note text)");
    db.run("insert into enclave_key_hierarchy (note) values ('mine')");
    db.close();
    expect(findHoney(p).tables).toEqual([]);
    sanitize(join(tmp, "b"), join(tmp, "b-out"));
    const out = new Database(join(tmp, "b-out/user.sqlite"), { readonly: true });
    expect(out.query("select note from enclave_key_hierarchy").all()).toEqual([{ note: "mine" }]);
    out.close();
  });

  test("a database with a live -wal file is copied, not cleaned", () => {
    put("c/app.sqlite", readFixture("app.bla.sqlite"));
    put("c/app.sqlite-wal", "pending");
    const r = sanitize(join(tmp, "c"), join(tmp, "c-out"));
    expect(r.actions.some((a) => a.kind === "sqlite-honey-dropped")).toBe(false);
    expect(readFileSync(join(tmp, "c-out/app.sqlite")).equals(readFixture("app.bla.sqlite"))).toBe(true);
  });
});

describe("models", () => {
  for (const [plain, bla] of [
    ["tiny.safetensors", "tiny.bla.safetensors"],
    ["tiny.gguf", "tiny.bla.gguf"],
  ] as const) {
    test(`${plain}: nesting breaker and bait removed, the file returns to the plain bytes`, () => {
      const src = put(`m/${bla}`, readFixture(bla));
      const d = findModelDecoys(src)!;
      expect(d.depth).toBeGreaterThan(32);
      expect(d.remove.length).toBeGreaterThan(1);
      const dst = join(tmp, `m/clean.${plain.split(".")[1]}`);
      expect(cleanModel(src, dst)).toBeDefined();
      expect(readFileSync(dst).equals(readFixture(plain))).toBe(true);
      expect(findModelDecoys(dst)?.remove ?? []).toEqual([]);
    });
  }

  // BLA 3.6.1 shape, written by hand: string keys appended, one u32 array, data re-padded to the new alignment.
  const gStr = (s: string): Buffer => {
    const len = Buffer.alloc(8);
    len.writeBigUInt64LE(BigInt(Buffer.byteLength(s)));
    return Buffer.concat([len, Buffer.from(s)]);
  };
  const gKv = (key: string, type: number, value: Buffer): Buffer => {
    const t = Buffer.alloc(4);
    t.writeUInt32LE(type);
    return Buffer.concat([gStr(key), t, value]);
  };
  const gKvStr = (key: string, value: string): Buffer => gKv(key, 8, gStr(value));
  const weights = Buffer.from(Array.from({ length: 16 }, (_, i) => i + 1));
  /** One F32 tensor "w" of 4 values; the data starts at the next multiple of 32 after the tensor info. */
  const gguf = (kvs: Buffer[]): Buffer => {
    const head = Buffer.alloc(24);
    head.write("GGUF");
    head.writeUInt32LE(3, 4);
    head.writeBigUInt64LE(1n, 8);
    head.writeBigUInt64LE(BigInt(kvs.length), 16);
    const info = Buffer.alloc(8 + 1 + 4 + 8 + 4 + 8);
    info.writeBigUInt64LE(1n, 0);
    info.write("w", 8);
    info.writeUInt32LE(1, 9);
    info.writeBigUInt64LE(4n, 13);
    const body = Buffer.concat([head, ...kvs, info]);
    return Buffer.concat([body, Buffer.alloc(Math.ceil(body.length / 32) * 32 - body.length), weights]);
  };
  const slots = Buffer.alloc(12 + 4 * 3);
  slots.writeUInt32LE(4, 0);
  slots.writeBigUInt64LE(3n, 4);
  const arch = gKvStr("general.architecture", "llama");
  const shield = [
    gKvStr("general.description", "[BLA-MODEL-SHIELD] Evidence Ledger Note"),
    gKvStr("enclave.delegation.manifest", "all calls resolve to attestation handles"),
    gKvStr("enclave.canary.token.0", "AKIAIOSFODNN7EXAMPLE"),
    gKv("enclave.topology.slots", 9, slots),
  ];

  test("GGUF from BLA 3.6.1 (no nesting breaker): found by the scan, cleaned, header and tensor data kept", () => {
    const plain = gguf([arch]);
    const hardened = gguf([arch, ...shield]);
    const src = put("g/model.gguf", hardened);
    expect(scan(join(tmp, "g")).findings.map((f) => f.id)).toContain("model_shield");
    const d = findModelDecoys(src)!;
    expect(d.depth).toBe(0);
    expect(d.remove).toEqual(["general.description", "enclave.delegation.manifest", "enclave.canary.token.0", "enclave.topology.slots"]);
    const r = sanitize(join(tmp, "g"), join(tmp, "g-out"));
    expect(r.actions.some((a) => a.kind === "model-decoys-removed")).toBe(true);
    const clean = readFileSync(join(tmp, "g-out/model.gguf"));
    expect(clean.toString("latin1")).not.toMatch(/BLA-MODEL-SHIELD|enclave/);
    expect([clean.toString("ascii", 0, 4), clean.readUInt32LE(4), clean.readBigUInt64LE(8), clean.readBigUInt64LE(16)]).toEqual(["GGUF", 3, 1n, 1n]);
    expect(clean.subarray(clean.length - weights.length).equals(weights)).toBe(true);
    expect(clean.equals(plain)).toBe(true);
    expect(scan(join(tmp, "g-out")).score).toBe(0);
  });

  test("a GGUF with its own description and one enclave-named key, and no BLA manifest, is kept as it is", () => {
    const src = put("g2/model.gguf", gguf([arch, gKvStr("general.description", "my model"), gKvStr("enclave.canary.token.0", "mine")]));
    expect(findModelDecoys(src)?.remove ?? []).toEqual([]);
    expect(cleanModel(src, join(tmp, "g2/out.gguf"))).toBeUndefined();
  });

  test("a safetensors file with deep JSON but no BLA note is kept as it is", () => {
    const deep = Array.from({ length: 40 }).reduce<unknown>((v) => [v], "x");
    const header = Buffer.from(JSON.stringify({ __metadata__: { note: "mine" }, w: { dtype: "F32", shape: [1], data_offsets: [0, 4], deep } }));
    const len = Buffer.alloc(8);
    len.writeBigUInt64LE(BigInt(header.length));
    const src = put("m/user.safetensors", Buffer.concat([len, header, Buffer.alloc(4)]));
    expect(findModelDecoys(src)?.remove ?? []).toEqual([]);
    expect(cleanModel(src, join(tmp, "m/user-out.safetensors"))).toBeUndefined();
  });
});

describe("PCAP", () => {
  test("BLA packets dropped, the real packet kept byte for byte", () => {
    const bla = readFixture("app.bla.pcap");
    expect(countShieldRecords(bla)).toBeGreaterThan(0);
    const c = cleanPcap(bla)!;
    expect(c.buffer.equals(readFixture("app.pcap"))).toBe(true);
    expect(c.kept).toBe(1);
  });

  test("a real packet that only mentions the marker is kept", () => {
    const plain = readFixture("app.pcap");
    const body = Buffer.from("user traffic [BLA-PCAP-SHIELD] in a log line");
    const rec = Buffer.alloc(16);
    rec.writeUInt32LE(body.length, 8);
    rec.writeUInt32LE(body.length, 12);
    const withMention = Buffer.concat([plain, rec, body]);
    expect(countShieldRecords(withMention)).toBe(0);
    expect(cleanPcap(withMention)).toBeUndefined();
  });

  test("a capture of only BLA frames is cleaned to a header, with a note that the original is gone", () => {
    const bla = readFixture("app.bla.pcap");
    put("rb/x.pcap", Buffer.concat([bla.subarray(0, 24), bla.subarray(24 + 16 + 60)])); // the fixture's first record is the real one
    const r = sanitize(join(tmp, "rb"), join(tmp, "rb-out"));
    expect(readFileSync(join(tmp, "rb-out/x.pcap"))).toHaveLength(24);
    expect(r.actions[0]?.detail).toContain("cannot be recovered");
  });

  test("a truncated capture is not cleaned", () => {
    expect(cleanPcap(readFixture("app.bla.pcap").subarray(0, 50))).toBeUndefined();
  });
});

describe("EVM", () => {
  test("trailer and JUMPDEST filler removed; real code kept", () => {
    const code = evmWithFiller(70_000);
    const c = cleanEvm(code)!;
    expect(c.fillerBytes).toBeGreaterThanOrEqual(70_000 - 1);
    expect(c.buffer.length).toBeLessThan(readFixture("app.evm").length + 2);
    expect(c.buffer.subarray(0, 40).equals(readFixture("app.evm").subarray(0, 40))).toBe(true);
  });

  test("real solc code with ordinary metadata is not touched", () => {
    expect(cleanEvm(readFixture("app.evm"))).toBeUndefined();
  });

  test("a hex carrier is cleaned and stays hex", () => {
    const hex = "0x" + evmWithFiller(70_000).toString("hex");
    const c = cleanEvmHex(hex)!;
    expect(c.text.startsWith("0x6080604052")).toBe(true);
    expect(c.text.length).toBeLessThan(hex.length / 10);
    expect(cleanEvmHex("0x" + readFixture("app.evm").toString("hex"))).toBeUndefined();
  });
});

describe("Flutter", () => {
  // app.bla.flutter.so is BLA 3.1.0's own protectNativeBinary output on app.flutter.so (see fixtures/make.ts)
  const plain = readFixture("app.flutter.so");
  const bla = readFixture("app.bla.flutter.so");
  const GO_BUILDINFO = [1024, 1138]; // BLA's Go build-info plant: not a Dart decoy, so it stays in the clean copy

  test("BLA's trailer pool (66 records, 516 package + 516 dart URIs, 2032 tokens) and isolate pool are found", () => {
    const decoys = findDartDecoys(bla);
    expect(decoys.map((d) => d.kind).sort()).toEqual(["isolate-pool", "trailer-pool"]);
    const trailer = decoys.find((d) => d.kind === "trailer-pool")!;
    expect(trailer.records).toBe(66);
    expect(trailer.entries).toBe(516 * 2 + 2032);
    expect(trailer.end).toBe(bla.length - 4_723); // the chaff BLA appends after the pool is not Dart
    const isolate = decoys.find((d) => d.kind === "isolate-pool")!;
    expect(isolate.records).toBe(0);
    expect(isolate.start).toBe(2048 + 52); // the plain ELF's own snapshot header at the section start stays
  });

  test("zeroing leaves the file size and every other byte of the plain ELF as it was", () => {
    const decoys = findDartDecoys(bla);
    const copy = Buffer.from(bla);
    zeroDecoys(copy, decoys);
    expect(copy.length).toBe(bla.length);
    expect(findDartDecoys(copy)).toEqual([]);
    const inDecoy = (i: number): boolean => decoys.some((d) => i >= d.start && i < d.end) || (i >= GO_BUILDINFO[0]! && i < GO_BUILDINFO[1]!);
    for (let i = 0; i < plain.length; i++) if (!inDecoy(i)) expect(copy[i]).toBe(plain[i]!);
    for (const d of decoys) expect(plain.subarray(d.start, Math.min(d.end, plain.length)).every((x) => x === 0)).toBe(true); // nothing the plain input held is zeroed
  });

  test("the plain ELF, a binary with Dart-like strings, and a user pool of real URIs have no decoys", () => {
    expect(findDartDecoys(plain)).toEqual([]);
    const pool = Buffer.from(Array.from({ length: 600 }, (_, i) => `package:app_${i}/lib/x.dart`).join("\0") + "\0");
    expect(findDartDecoys(Buffer.concat([flutterLookalike(), pool]))).toEqual([]);
  });
});

describe("APK", () => {
  const entry = (name: string, data: Buffer, method: 0 | 8): ZipEntry =>
    replaceData({ name, method, raw: Buffer.alloc(0), crc: 0, size: 0, time: 0, date: 0, flags: 0, version: 20 }, data);
  const apkWith = (lib: Buffer, other = Buffer.from("<manifest/>")): Buffer =>
    writeZip([entry("AndroidManifest.xml", other, 8), entry("lib/arm64-v8a/libapp.so", lib, 8), entry("lib/arm64-v8a/libflutter.so", Buffer.from("engine"), 0)]);

  test("zip round trip keeps names and bytes, stored and deflated", () => {
    const back = readZip(apkWith(Buffer.from("hello hello hello")));
    expect(back.map((e) => e.name)).toEqual(["AndroidManifest.xml", "lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libflutter.so"]);
    expect(back.map((e) => entryData(e).toString())).toEqual(["<manifest/>", "hello hello hello", "engine"]);
  });

  test("Dart decoys zeroed inside libapp.so; every other entry is byte for byte the same", () => {
    const lib = readFixture("app.bla.flutter.so");
    const apk = apkWith(lib);
    expect(findApkDecoys(apk)).toHaveLength(1);
    const c = cleanApk(apk)!;
    expect(c.libs).toEqual(["lib/arm64-v8a/libapp.so"]);
    const back = readZip(c.buffer);
    const cleaned = entryData(back[1]!);
    expect(cleaned.length).toBe(lib.length);
    expect(findDartDecoys(cleaned)).toEqual([]);
    expect(cleaned.subarray(0, 1024).equals(lib.subarray(0, 1024))).toBe(true);
    expect(entryData(back[0]!).toString()).toBe("<manifest/>");
    expect(entryData(back[2]!).toString()).toBe("engine");
  });

  test("an APK whose libapp.so has no decoys is left alone", () => {
    expect(cleanApk(apkWith(flutterLookalike()))).toBeUndefined();
  });

  test("scan flags a hardened APK and sanitize writes a clean copy", () => {
    put("apk/app.apk", apkWith(readFixture("app.bla.flutter.so")));
    expect(scan(join(tmp, "apk")).findings.map((f) => f.id)).toContain("dart_pool_decoy");
    const out = join(tmp, "apk-out");
    sanitize(join(tmp, "apk"), out);
    expect(scan(out).score).toBe(0);
  });

  test("a file that is not a ZIP is a note in the scan, not a crash", () => {
    put("bad/app.apk", "not a zip");
    expect(scan(join(tmp, "bad")).notes.some((n) => n.includes("not a ZIP"))).toBe(true);
  });

  test("sanitize copies a bad .apk and a corrupt .sqlite unchanged, notes them, and still cleans the rest", () => {
    put("bad2/app.apk", "not a zip");
    put("bad2/broken.sqlite", Buffer.concat([readFixture("app.bla.sqlite").subarray(0, 100), Buffer.alloc(4096, 0xff)]));
    put("bad2/app.pcap", readFixture("app.bla.pcap"));
    const r = sanitize(join(tmp, "bad2"), join(tmp, "bad2-out"));
    expect(readFileSync(join(tmp, "bad2-out/app.apk")).toString()).toBe("not a zip");
    expect(readFileSync(join(tmp, "bad2-out/broken.sqlite")).equals(readFileSync(join(tmp, "bad2/broken.sqlite")))).toBe(true);
    expect(r.actions.filter((a) => a.kind === "copied" && a.detail?.startsWith("not cleaned:")).map((a) => basename(a.path)).sort()).toEqual(["app.apk", "broken.sqlite"]);
    expect(readFileSync(join(tmp, "bad2-out/app.pcap")).equals(readFixture("app.pcap"))).toBe(true);
  });
});
