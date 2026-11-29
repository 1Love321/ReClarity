#!/usr/bin/env bun
// Score a build 0-100 for BLA trap shapes before the first REA call. Score 0 = plain REA.
// Shapes are pinned to BLA_VERSION (references/signatures.md). Reads only; never runs target code.
import { lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, extname, join } from "node:path";
import { openAsar } from "./lib/asar.ts";
import { findApkDecoys, findDartDecoys } from "./lib/dart.ts";
import { cleanEvm, cleanEvmHex } from "./lib/evm.ts";
import { MAX_APK_FILE, MAX_EVM_FILE, MAX_PCAP_FILE, dataKind } from "./lib/formats.ts";
import { REA_MAX_SENTINELS, findSentinels, isNativeExecutable } from "./lib/fuses.ts";
import { countStrongMarkers } from "./lib/guard-markers.ts";
import { findModelDecoys } from "./lib/model.ts";
import { countShieldRecords } from "./lib/pcap.ts";
import { findHoney, isSqlite } from "./lib/sqlite.ts";
import { SIDECAR_SEAL, findSeeds, opaqueValue, parseJs, walk, type AnyNode, type Program } from "./lib/js.ts";
import { isModule } from "./lib/prune.ts";
import { countBeamDecoys } from "./lib/beam.ts";
import { REA_MAX_GO_BUILDINFO, REA_MAX_RUSTC_HASHES, enclaveSections, goBuildInfos, isGoFlood, rustcPaths, trailerStart } from "./lib/native.ts";
import { findWasmDecoys, parseSections } from "./lib/wasm.ts";
import { pycDecoyNames, tarpitDecoyCount } from "./lib/pytarpit.ts";
import { BAIT, DIRECTIVE } from "./lib/trap.ts";
import { extractBundle, isPyInstaller } from "./lib/pybox.ts";
import { cleanDex, cleanIl2cpp, dotnetTrailerStart, isDexXref, shieldFileId, zipHits } from "./lib/bla322.ts";
import { readZip } from "./lib/zip.ts";

/** Newest BLA that the benchmark checked (docs/benchmark/results). The shapes in references/signatures.md come from 3.2.2; 3.5.x and 3.6.1 samples were checked later. */
export const BLA_VERSION = "3.6.1";
export const REA_ASAR_DEFAULT_HEADER = 16 * 1024 * 1024;
export const FLOOD_MIN = 100;
/** Platform contract names: Node reads `package.json` in each directory it resolves a module in and resolves bare requires into `node_modules`; Python reads `__init__.py` in each package directory. The platform sets these names, not BLA, so no flood rule drops them. */
const PLATFORM_NAME: Record<string, true> = { "package.json": true, "__init__.py": true, "node_modules": true };
/** The same platform guard for both flood rules (#57): a path that touches a platform name stays. */
const platformNamed = (path: string): boolean => path.split("/").some((p) => Object.hasOwn(PLATFORM_NAME, p));
/** Extraction skip only (`runtime-guard.ts` keeps such files out of its sandbox copy of an original archive): a tiny entry with a very long path. The flood decision itself is `floodEntries`, which reads no BLA-set length (refs #57). */
export const isFloodEntry = (f: { path: string; node: { size?: number } }): boolean => f.path.length >= 200 && (f.node.size ?? 0) <= 256;

/** Entries to drop from an ASAR when the header is over REA's limit: every entry under a directory that holds FLOOD_MIN entries or more, that no file of a directory that stays names and that holds no platform name (the #57 shape: many small entries, distinct bodies, any path length), and tiny entries (256 B or less) whose size and bytes repeat FLOOD_MIN times or more (`groups`, one per repeated content, refs #40). Path lengths, body sizes and file names are BLA's; the rule reads none of them as a limit: the count is ours, the 16 MiB gate is REA's, the kept names are the platform's. `subtrees` lists the top dropped directories for the report. */
export function floodEntries<T extends { path: string; node: { size?: number; unpacked?: boolean; link?: string } }>(files: T[], headerBytes: number, read: (f: T) => Buffer): { entries: T[]; groups: T[][]; subtrees: { dir: string; count: number }[] } {
  const out = new Set<T>();
  const repeated: T[][] = [];
  const subtrees: { dir: string; count: number }[] = [];
  if (headerBytes > REA_ASAR_DEFAULT_HEADER) {
    const under = new Map<string, T[]>();
    const own = new Map<string, T[]>();
    for (const f of files) {
      const parts = f.path.split("/");
      parts.pop();
      for (let i = 1; i <= parts.length; i++) {
        const d = parts.slice(0, i).join("/");
        const g = under.get(d);
        if (g) g.push(f);
        else under.set(d, [f]);
      }
      const p = parts.join("/");
      const o = own.get(p);
      if (o) o.push(f);
      else own.set(p, [f]);
    }
    const candidate = new Set([...under].filter(([, g]) => g.length >= FLOOD_MIN && !g.some((f) => platformNamed(f.path))).map(([d]) => d));
    // A directory is named when a file of a directory that stays holds its path. A file is a source only when each candidate directory above it is named (not only the one that holds it), so a file of a dropped tree cannot save another one. The search starts with the files that have no candidate above them and adds the files below each directory it names.
    const above = new Map<T, string[]>();
    for (const f of files) {
      const parts = f.path.split("/");
      parts.pop();
      above.set(f, parts.map((_, i) => parts.slice(0, i + 1).join("/")).filter((d) => candidate.has(d)));
    }
    const bytes = new Map<T, Buffer>();
    const named = new Set<string>();
    const queued = new Set<T>(files.filter((f) => above.get(f)!.length === 0));
    let pending = [...queued];
    while (pending.length) {
      const next: T[] = [];
      for (const f of pending) {
        if ((f.node.size ?? 0) > MAX_JS) continue;
        let b = bytes.get(f);
        if (!b) bytes.set(f, (b = read(f)));
        for (const d of candidate) {
          if (named.has(d) || !b.includes(d)) continue;
          named.add(d);
          for (const g of under.get(d)!) if (!queued.has(g) && above.get(g)!.every((a) => named.has(a))) {
            queued.add(g);
            next.push(g);
          }
        }
      }
      pending = next;
    }
    const fired = [...candidate].filter((d) => !named.has(d));
    for (const d of fired.filter((d) => !fired.some((p) => p !== d && d.startsWith(p + "/")))) {
      const g = under.get(d)!;
      for (const f of g) out.add(f);
      subtrees.push({ dir: d, count: g.length });
    }
    const groups = new Map<string, T[]>();
    for (const f of files) {
      if ((f.node.size ?? 0) > 256 || f.node.unpacked || f.node.link !== undefined || platformNamed(f.path)) continue;
      const key = `${f.node.size ?? 0}:${read(f).toString("latin1")}`;
      const g = groups.get(key);
      if (g) g.push(f);
      else groups.set(key, [f]);
    }
    for (const g of groups.values()) if (g.length >= FLOOD_MIN) {
      repeated.push(g);
      g.forEach((f) => out.add(f));
    }
  }
  return { entries: [...out], groups: repeated, subtrees };
}

export interface Finding {
  id: string;
  count: number;
  where: string[];
}
export interface ScanReport {
  tool: "anti-bla/scan";
  signaturesPinnedTo: string;
  target: string;
  score: number;
  level: "none" | "suspect" | "hardened";
  findings: Finding[];
  notes: string[];
}

// weight: points when the finding fires; min: count needed to fire
const RULES: Record<string, { weight: number; min: number }> = {
  config_file: { weight: 25, min: 1 },
  asar_header_flood: { weight: 40, min: 1 },
  fuse_decoy: { weight: 40, min: 1 },
  opaque_predicate: { weight: 25, min: 3 },
  ternary_chunks: { weight: 15, min: 1 },
  getter_ring: { weight: 10, min: 1 },
  selector_pyramid: { weight: 10, min: 1 },
  string_doubling: { weight: 10, min: 1 },
  keepalive_array: { weight: 10, min: 1 },
  decoy_ipc: { weight: 10, min: 1 },
  js_bla_name: { weight: 25, min: 1 },
  sidecar_seal: { weight: 25, min: 1 },
  runtime_guard: { weight: 10, min: 1 },
  bait_text: { weight: 15, min: 1 },
  agent_directive: { weight: 15, min: 1 },
  shield_marker: { weight: 25, min: 1 },
  enclave_words: { weight: 5, min: 10 },
  sqlite_honey: { weight: 40, min: 1 },
  model_nesting_breaker: { weight: 40, min: 1 },
  model_shield: { weight: 40, min: 1 },
  pcap_flood: { weight: 40, min: 1 },
  evm_trailer: { weight: 40, min: 1 },
  dart_pool_decoy: { weight: 40, min: 1 },
  wasm_export_flood: { weight: 40, min: 1 },
  wasm_decoy_sections: { weight: 25, min: 1 },
  beam_chunk_flood: { weight: 40, min: 1 },
  native_shield_trailer: { weight: 40, min: 1 },
  rustc_hash_flood: { weight: 40, min: 1 },
  go_buildinfo_flood: { weight: 40, min: 1 },
  python_tarpit: { weight: 40, min: 1 },
  pyc_decoy_code: { weight: 40, min: 3 },
  archive_decoy: { weight: 40, min: 1 },
  android_manifest_decoy: { weight: 40, min: 1 },
  android_r8_decoy: { weight: 40, min: 1 },
  android_dex_xref_decoy: { weight: 40, min: 1 },
  dex_shield: { weight: 40, min: 1 },
  il2cpp_shield: { weight: 40, min: 1 },
  dotnet_shield: { weight: 40, min: 1 },
  bun_sidecar_decoy: { weight: 40, min: 1 },
  native_header_decoy: { weight: 40, min: 1 },
  enclave_code_island: { weight: 40, min: 1 },
};
export const CONFIG_NAMES = [".blarc", ".blarc.json", "bla.config.json", ".bla-manifest.json"];
/** BLA 3.2 text formats (PTX, plist, source map, UF2, JVM class) carry a shield tag, a diagnostic key or a canary credential. They have no code shape to match, so the marker is the finding. */
const SHIELD_MARKER = /\[BLA-[A-Z0-9]+(?:-[A-Z0-9]+)*[\]:]|BLASystemDiagnostic_\d|PROTECTED_CANARY_CREDENTIAL|bla_canary_synthetic_|AKIAIOSFODNN7EXAMPLE/g;
const TEXT_EXTS = [".ptx", ".plist", ".map", ".uf2", ".class"];
const ENCLAVE = /enclave|attestation|tpm2_|nitroenclave|vsock|hardware-sealed/gi;
const DECOY_IPC = /delegatedToEnclave\s*:\s*true|fallbackStub\s*:\s*true/g;
/** Fixed BLA names in JS: the `bla_encrypt_strings` decrypt stub tail, and 3.2.2's rename of a customer-local `Math` binding (`_blaLocalMath`, then renamed again with that hint, e.g. `_blaLocalMathContext_315`). */
const JS_BLA_NAME = /\bvar _blaS=[\w$]+;var _blaT=|\b_blaLocalMath\w*/g;
const MAX_JS = 16 * 1024 * 1024;
export const MAX_BIN = 512 * 1024 * 1024;
const MAX_FILES = 2000;
const MAX_ASAR_JS = 300;
const SKIP_DIRS = ["node_modules", ".git"];

/** BLA 3.5.x: JS seed state in `_env.<name>_slot_frame_sm_<n>` slots; Python tarpit names end in 4 base-36 characters (3.2.x: hex). */
const NEWER_JS = /\b_env\.\w+_slot_frame_sm_\d+/;
const NEWER_PY = /^def [a-z0-9_]+_(?=[0-9a-z]{0,3}[g-z])[0-9a-z]{4}\(_?seed: int = 0/m;

class Acc {
  map = new Map<string, Finding>();
  notes: string[] = [];
  /** Shapes only a BLA newer than the pin emits. */
  newer = false;
  add(id: string, where: string, n = 1): void {
    if (n <= 0) return;
    const f = this.map.get(id) ?? { id, count: 0, where: [] };
    f.count += n;
    if (f.where.length < 5 && !f.where.includes(where)) f.where.push(where);
    this.map.set(id, f);
  }
}

const flatten = (n: AnyNode, out: AnyNode[]): void => {
  if (n.type === "BinaryExpression" && n.operator === "+") {
    flatten(n.left as AnyNode, out);
    flatten(n.right, out);
  } else out.push(n);
};
const isStr = (n: AnyNode) => n.type === "Literal" && typeof n.value === "string";

/** First property read off `this` in a getter body, e.g. `return this.grow.more` -> "grow". */
function getterTarget(fn: AnyNode): string | undefined {
  if (fn.type !== "FunctionExpression") return undefined;
  const ret = fn.body.body[0];
  if (ret?.type !== "ReturnStatement" || !ret.argument) return undefined;
  let cur: AnyNode = ret.argument;
  let prop: string | undefined;
  while (cur.type === "MemberExpression") {
    prop = !cur.computed && cur.property.type === "Identifier" ? cur.property.name : undefined;
    cur = cur.object;
  }
  return cur.type === "ThisExpression" ? prop : undefined;
}

function scanRuns(body: AnyNode[], acc: Acc, label: string): void {
  let pyr = 0;
  let dbl = 0;
  let prev = "";
  for (const st of body) {
    if (st.type !== "VariableDeclaration") {
      pyr = dbl = 0;
      continue;
    }
    for (const d of st.declarations) {
      const init = d.init;
      const name = d.id.type === "Identifier" ? d.id.name : "";
      const chain = (e: AnyNode) => (e.type === "ChainExpression" && e.expression.type === "MemberExpression" && e.expression.object.type === "Identifier" ? e.expression.object.name : "");
      const isPyr = init?.type === "ConditionalExpression" && chain(init.consequent) !== "" && chain(init.consequent) === chain(init.alternate) && (pyr === 0 || chain(init.consequent) === prev);
      const isDbl = init?.type === "BinaryExpression" && init.operator === "+" && init.left.type === "Identifier" && init.right.type === "Identifier" && init.left.name === init.right.name && (dbl === 0 || init.left.name === prev);
      pyr = isPyr ? pyr + 1 : 0;
      dbl = isDbl ? dbl + 1 : 0;
      prev = name;
      if (pyr === 16) acc.add("selector_pyramid", label);
      if (dbl === 10) acc.add("string_doubling", label);
    }
  }
}

function scanJs(src: string, label: string, acc: Acc): void {
  if (NEWER_JS.test(src)) acc.newer = true;
  acc.add("bait_text", label, src.match(BAIT)?.length ?? 0);
  acc.add("agent_directive", label, src.match(DIRECTIVE)?.length ?? 0);
  acc.add("enclave_words", label, src.match(ENCLAVE)?.length ?? 0);
  acc.add("decoy_ipc", label, src.match(DECOY_IPC)?.length ?? 0);
  acc.add("js_bla_name", label, src.match(JS_BLA_NAME)?.length ?? 0);
  acc.add("sidecar_seal", label, SIDECAR_SEAL.test(src) ? 1 : 0);
  acc.add("runtime_guard", label, countStrongMarkers(src));
  let ast: Program;
  try {
    ast = parseJs(src);
  } catch {
    acc.notes.push(`${label}: not parseable as JS; only text signatures checked`);
    return;
  }
  const seeds = findSeeds(ast, 1, false, isModule(ast));
  const inner = new Set<AnyNode>();
  walk(ast, (n) => {
    if (inner.has(n)) return;
    switch (n.type) {
      case "IfStatement":
      case "ConditionalExpression":
      case "WhileStatement":
        // BLA also guards with `flag && PREDICATE`: count the opaque operand
        for (const t of n.test.type === "LogicalExpression" && !opaqueValue(n.test, seeds) ? [n.test.left, n.test.right] : [n.test]) if (opaqueValue(t, seeds)) acc.add("opaque_predicate", label);
        break;
      case "BinaryExpression": {
        if (n.operator !== "+") break;
        const leaves: AnyNode[] = [];
        flatten(n, leaves);
        let cur: AnyNode = n;
        while (cur.type === "BinaryExpression" && cur.left !== leaves[0]) inner.add((cur = cur.left as AnyNode));
        const chunks = leaves.filter((l) => l.type === "ConditionalExpression" && isStr(l.consequent) && isStr(l.alternate));
        if (chunks.length >= 9) acc.add("ternary_chunks", label);
        break;
      }
      case "ClassBody":
      case "ObjectExpression": {
        const g = new Map<string, string>();
        for (const m of n.type === "ClassBody" ? n.body : n.properties) {
          if ((m.type === "MethodDefinition" || m.type === "Property") && m.kind === "get" && m.key.type === "Identifier") {
            const t = getterTarget(m.value);
            if (t) g.set(m.key.name, t);
          }
        }
        for (const start of g.keys()) {
          let at = start;
          for (let i = 0; i <= g.size && g.has(at); i++) {
            at = g.get(at)!;
            if (at === start) {
              acc.add("getter_ring", label);
              break;
            }
          }
        }
        break;
      }
      case "Program":
      case "BlockStatement":
        scanRuns(n.body, acc, label);
        break;
      case "ExpressionStatement":
        if (n.expression.type === "UnaryExpression" && n.expression.operator === "void" && n.expression.argument.type === "ArrayExpression" && n.expression.argument.elements.length >= 20 && n.expression.argument.elements.every((e) => e?.type === "Identifier")) acc.add("keepalive_array", label);
        break;
    }
  });
}

/** BLA's Python tarpit in a `.py` file, from text shapes alone. */
function scanPy(src: string, label: string, acc: Acc): void {
  if (NEWER_PY.test(src)) acc.newer = true;
  acc.add("python_tarpit", label, tarpitDecoyCount(src));
  acc.add("bait_text", label, src.match(BAIT)?.length ?? 0);
  acc.add("agent_directive", label, src.match(DIRECTIVE)?.length ?? 0);
  acc.add("enclave_words", label, src.match(ENCLAVE)?.length ?? 0);
}

/** BLA's decoy code objects and honey trailer in a `.pyc`: names sit in the marshal stream as plain bytes. */
function scanPyc(bytes: Buffer, label: string, acc: Acc): void {
  const text = bytes.toString("latin1");
  acc.add("pyc_decoy_code", label, pycDecoyNames(text).size);
  acc.add("bait_text", label, text.match(BAIT)?.length ?? 0);
  acc.add("agent_directive", label, text.match(DIRECTIVE)?.length ?? 0);
}

/** A PyInstaller bundle: unpack it in the sandbox and read every .pyc inside as a lone .pyc. Without bwrap or the extractor the bundle is not read, and the note says why. */
function scanBundle(path: string, acc: Acc): void {
  const x = extractBundle(path);
  if (x.kind === "kept") return void acc.notes.push(`${path}: PyInstaller bundle not read: ${x.why}`);
  try {
    const pyc = readdirSync(x.dir, { recursive: true }).map(String).filter((f) => f.endsWith(".pyc"));
    for (const f of pyc.slice(0, MAX_FILES)) {
      const p = join(x.dir, f);
      if (statSync(p).size <= MAX_JS) scanPyc(readFileSync(p), `${path}!${f}`, acc);
    }
    acc.notes.push(`${path}: PyInstaller bundle, ${pyc.length} .pyc files read`);
  } finally {
    x.cleanup();
  }
}

function scanAsar(path: string, acc: Acc): void {
  const asar = openAsar(path);
  try {
    const flood = floodEntries(asar.files, asar.headerBytes, (f) => asar.read(f)).entries;
    if (flood.length >= FLOOD_MIN) acc.add("asar_header_flood", `${path}: ${flood.length} flood entries`, flood.length);
    let jsCount = 0;
    for (const f of asar.files) {
      if (f.path.length >= 200 || f.path.includes("node_modules/") || !/\.(c|m)?js$/.test(f.path) || (f.node.size ?? 0) > MAX_JS) continue;
      if (++jsCount > MAX_ASAR_JS) {
        acc.notes.push(`${path}: only the first ${MAX_ASAR_JS} JS entries scanned`);
        break;
      }
      scanJs(asar.read(f).toString("utf8"), `${path}!${f.path}`, acc);
    }
  } finally {
    asar.close();
  }
}

/** Data formats: SQLite, model files, PCAP, EVM bytecode, Flutter APK. Read-only; each cleaner checks magic and shape itself. */
function scanData(kind: NonNullable<ReturnType<typeof dataKind>>, path: string, size: number, acc: Acc): void {
  switch (kind) {
    case "sqlite": {
      if (!isSqlite(path)) return;
      const h = findHoney(path);
      acc.add("sqlite_honey", `${path}: ${h.tables.length} honey tables${h.view ? " and view" : ""}`, h.tables.length + (h.view ? 1 : 0));
      if (h.suspects.length) acc.notes.push(`${path}: tables with "enclave_" in the name kept (not BLA's shape): ${h.suspects.join(", ")}`);
      return;
    }
    case "model": {
      const d = findModelDecoys(path);
      if (d?.remove.length) {
        const nesting = d.depth ? `nesting ${d.depth} (REA limit 32), ` : "";
        acc.add(d.depth ? "model_nesting_breaker" : "model_shield", `${path}: ${d.format}, ${nesting}${d.remove.length} entries`, d.remove.length);
      }
      return;
    }
    case "pcap": {
      if (size > MAX_PCAP_FILE) return void acc.notes.push(`${path}: over 512 MiB, not scanned`);
      const n = countShieldRecords(readFileSync(path));
      acc.add("pcap_flood", `${path}: ${n} BLA records`, n);
      return;
    }
    case "evm": {
      if (size > MAX_EVM_FILE) return;
      const buf = readFileSync(path);
      const hex = cleanEvmHex(buf.toString("latin1"));
      const r = hex ?? cleanEvm(buf);
      if (r) acc.add("evm_trailer", `${path}: ${r.trailerBytes} B trailer, ${r.fillerBytes} B filler${hex ? " (hex)" : ""}`);
      return;
    }
    case "zip": {
      if (size > MAX_APK_FILE) return void acc.notes.push(`${path}: over 1 GiB, not scanned`);
      const buf = readFileSync(path);
      for (const f of findApkDecoys(buf)) acc.add("dart_pool_decoy", `${path}!${f.lib}: ${f.decoys.length} Dart decoy blocks`, f.decoys.length);
      for (const h of zipHits(readZip(buf))) acc.add(h.id, `${path}!${h.name}`);
      return;
    }
    case "dex": {
      const buf = readFileSync(path);
      if (isDexXref(buf)) acc.add("android_dex_xref_decoy", path);
      else if (cleanDex(buf)) acc.add("dex_shield", path);
      return;
    }
    case "il2cpp":
      if (cleanIl2cpp(readFileSync(path))) acc.add("il2cpp_shield", path);
  }
}

function scanWasm(bytes: Buffer, path: string, acc: Acc): void {
  const sections = parseSections(bytes);
  if (!sections) return void acc.notes.push(`${path}: not a well-framed WASM module; not scanned`);
  const d = findWasmDecoys(sections);
  if (d.exports.length) acc.add("wasm_export_flood", `${path}: ${d.exports.length} alias exports of ${d.exportCount}`, d.exports.length);
  if (d.sections.size) acc.add("wasm_decoy_sections", `${path}: ${[...d.sections.values()].join(", ")}`, d.sections.size);
}

function scanBeam(bytes: Buffer, path: string, acc: Acc): void {
  const c = countBeamDecoys(bytes);
  if (!c) return void acc.notes.push(`${path}: not a well-framed BEAM form; not scanned`);
  if (c.decoyChunks || c.decoyAtoms) acc.add("beam_chunk_flood", `${path}: ${c.decoyChunks} decoy chunks of ${c.chunks}, ${c.decoyAtoms} canary atoms`, c.decoyChunks + c.decoyAtoms);
}

function scanNative(bytes: Buffer, path: string, acc: Acc): void {
  const s = findSentinels(bytes);
  const decoys = s.filter((x) => x.decoy).length;
  if (decoys) acc.add("fuse_decoy", `${path}: ${decoys} decoys of ${s.length} sentinels (REA limit ${REA_MAX_SENTINELS})`, decoys);
  const cut = trailerStart(bytes);
  if (cut >= 0) acc.add("native_shield_trailer", `${path}: ${bytes.length - cut} B appended at ${cut}`);
  const rust = rustcPaths(bytes);
  if (rust.distinct > REA_MAX_RUSTC_HASHES) acc.add("rustc_hash_flood", `${path}: ${rust.distinct} distinct rustc paths (REA limit ${REA_MAX_RUSTC_HASHES})`, rust.distinct);
  const dart = findDartDecoys(bytes);
  if (dart.length) acc.add("dart_pool_decoy", `${path}: ${dart.length} Dart decoy blocks`, dart.length);
  const go = goBuildInfos(bytes).filter(isGoFlood);
  if (go.length) acc.add("go_buildinfo_flood", go[0]!.plantEnd >= 0 ? `${path}: BLA Go plant marker after build info at ${go[0]!.offset}` : `${path}: Go build info claims ${go[0]!.claimed} B (REA limit ${REA_MAX_GO_BUILDINFO})`, go.length);
  if (dotnetTrailerStart(bytes) >= 0) acc.add("dotnet_shield", `${path}: BLA .NET metadata section at ${dotnetTrailerStart(bytes)}`);
  const island = enclaveSections(bytes);
  if (island.length) acc.add("enclave_code_island", `${path}: ${island.reduce((n, [, len]) => n + len, 0)} B of code island in a section named .enclave`, island.length);
}

function scanText(src: string, label: string, acc: Acc): void {
  acc.add("shield_marker", label, src.match(SHIELD_MARKER)?.length ?? 0);
  acc.add("bait_text", label, src.match(BAIT)?.length ?? 0);
  acc.add("agent_directive", label, src.match(DIRECTIVE)?.length ?? 0);
  acc.add("enclave_words", label, src.match(ENCLAVE)?.length ?? 0);
}

function scanFile(path: string, size: number, acc: Acc): void {
  const name = basename(path);
  const ext = extname(name);
  if (CONFIG_NAMES.includes(name)) acc.add("config_file", path);
  else if (name === "package.json" && size < 1 << 20) {
    try {
      if ("bla" in JSON.parse(readFileSync(path, "utf8"))) acc.add("config_file", `${path} ("bla" key)`);
    } catch {}
  } else if (TEXT_EXTS.includes(ext)) {
    if (size > MAX_JS) acc.notes.push(`${path}: over 16 MiB, skipped`);
    else scanText(readFileSync(path, "latin1"), path, acc);
  } else if (shieldFileId(path)) {
    acc.add(shieldFileId(path)!, path);
  } else if (size <= MAX_BIN && isNativeExecutable(path)) {
    // shortcut: reads the whole binary into memory; stream it if a target over 512 MiB ever matters
    const bin = readFileSync(path);
    if (isPyInstaller(path)) scanBundle(path, acc);
    scanNative(bin, path, acc);
  } else if (dataKind(path)) {
    try {
      scanData(dataKind(path)!, path, size, acc);
    } catch (e) {
      acc.notes.push(`${path}: not scanned, ${e instanceof Error ? e.message : String(e)}`);
    }
  } else if (ext === ".asar") {
    try {
      scanAsar(path, acc);
    } catch (e) {
      acc.notes.push(`${path}: not scanned, ${e instanceof Error ? e.message : String(e)}`);
    }
  } else if ([".js", ".cjs", ".mjs"].includes(ext)) {
    if (size > MAX_JS) acc.notes.push(`${path}: over 16 MiB, skipped`);
    else scanJs(readFileSync(path, "utf8"), path, acc);
  } else if (ext === ".py") {
    if (size > MAX_JS) acc.notes.push(`${path}: over 16 MiB, skipped`);
    else scanPy(readFileSync(path, "latin1"), path, acc);
  } else if (ext === ".pyc") {
    if (size > MAX_JS) acc.notes.push(`${path}: over 16 MiB, skipped`);
    else scanPyc(readFileSync(path), path, acc);
  } else if (ext === ".wasm" || ext === ".beam") {
    if (size > MAX_BIN) acc.notes.push(`${path}: over 512 MiB, skipped`);
    else if (ext === ".wasm") scanWasm(readFileSync(path), path, acc);
    else scanBeam(readFileSync(path), path, acc);
  }
}

export function scan(target: string): ScanReport {
  const acc = new Acc();
  let seen = 0;
  const visit = (p: string): void => {
    if (seen >= MAX_FILES) return;
    const st = statSync(p);
    if (st.isDirectory()) {
      for (const e of readdirSync(p)) {
        if (SKIP_DIRS.includes(e)) continue;
        const child = join(p, e);
        if (lstatSync(child).isSymbolicLink()) acc.notes.push(`${child}: symlink skipped`);
        else visit(child);
      }
    } else if (st.isFile()) {
      seen++;
      scanFile(p, st.size, acc);
    }
  };
  visit(target);
  if (seen >= MAX_FILES) acc.notes.push(`stopped after ${MAX_FILES} files`);
  const findings = [...acc.map.values()].filter((f) => f.count >= (RULES[f.id]?.min ?? 1));
  const score = Math.min(100, findings.reduce((s, f) => s + (RULES[f.id]?.weight ?? 0), 0));
  return {
    tool: "anti-bla/scan",
    signaturesPinnedTo: BLA_VERSION,
    target,
    score,
    level: score === 0 ? "none" : score < 40 ? "suspect" : "hardened",
    findings,
    notes: [...acc.notes, ...(acc.newer ? ["this build uses shapes newer than BLA 3.2.2; the 3.5.x shapes are folded and cleaned (checked on 3.5.9 and 3.6.1 samples), anything else of a newer BLA may be missed"] : []), ...(score ? [`newest BLA checked: ${BLA_VERSION}; a newer BLA may use shapes this scan misses`] : [])],
  };
}

if (import.meta.main) {
  const target = process.argv[2];
  if (!target) {
    console.error("usage: bun scan.ts <dir|file.asar|file.js|file.py|file.pyc|binary>");
    process.exit(64);
  }
  console.log(JSON.stringify(scan(target), null, 2));
}
