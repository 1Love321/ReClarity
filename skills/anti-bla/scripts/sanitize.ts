#!/usr/bin/env bun
// Write a clean COPY of a build for REA: drop ASAR header flood, neutralize decoy fuse sentinels,
// cut BLA's native shield (Go, Rust, Flutter), drop WASM alias exports and BEAM decoy chunks, drop BLA config
// files, and clean the data formats (SQLite, models, PCAP, EVM, Dart pools). The original is never written.
// Code is never deleted here: logic that only looks like a decoy is handled by coverage.ts ("not run").
// The one exception is a .pyc: BLA's woven decoy code objects are provably unused there (nothing points at them), so they go. So is a tarpit that bytecode shows no one reads (lib/pycclean.py).
import { copyFileSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, truncateSync, writeFileSync, writeSync } from "node:fs";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { buildAsar, openAsar, type OpenAsar } from "./lib/asar.ts";
import { cleanApk, findDartDecoys, zeroDecoys } from "./lib/dart.ts";
import { cleanEvm, cleanEvmHex } from "./lib/evm.ts";
import { MAX_APK_FILE, MAX_EVM_FILE, MAX_PCAP_FILE, dataKind } from "./lib/formats.ts";
import { SENTINEL, findSentinels, isNativeExecutable } from "./lib/fuses.ts";
import { cleanModel } from "./lib/model.ts";
import { cleanPcap } from "./lib/pcap.ts";
import { cleanPyc, extractBundle, isPyInstaller } from "./lib/pybox.ts";
import { cleanClass } from "./lib/jvm.ts";
import { pycDecoyNames, tarpitDecoyCount } from "./lib/pytarpit.ts";
import { EMPTY_MAP, SHIELD_MARKER, cleanPlist, cleanPtx, cleanUf2, isBaitMap, mapRef } from "./lib/textfmt.ts";
import { dropHoney, isSqlite } from "./lib/sqlite.ts";
import { CONFIG_NAMES, FLOOD_MIN, MAX_BIN, REA_ASAR_DEFAULT_HEADER, floodEntries } from "./scan.ts";
import { BAIT, LURE } from "./lib/trap.ts";
import { cleanBeam } from "./lib/beam.ts";
import { REA_MAX_RUSTC_HASHES, enclaveSections, goBuildInfos, isGoFlood, rustcPaths, trailerStart } from "./lib/native.ts";
import { cleanWasm } from "./lib/wasm.ts";
import { cleanDex, cleanIl2cpp, cleanZip, dotnetTrailerStart, isDexXref, shieldFileId, zipHits } from "./lib/bla322.ts";
import { readZip } from "./lib/zip.ts";

export interface Action {
  kind: "dropped-config" | "asar-flood-dropped" | "fuse-decoys-zeroed" | "copied-asar-unchanged" | "pyc-decoys-dropped" | "pyc-kept-unchanged" | "pyinstaller-extracted" | "pyinstaller-kept-unchanged" | "copied" | "skipped-symlink" | "wasm-decoys-dropped" | "beam-decoys-dropped" | "native-trailer-cut" | "go-buildinfo-plant-zeroed" | "rustc-decoys-zeroed" | "dart-decoys-zeroed" | "apk-dart-decoys-zeroed" | "sqlite-honey-dropped" | "model-decoys-removed" | "pcap-flood-dropped" | "evm-trailer-removed" | "zip-shield-cleaned" | "dex-shield-cut" | "dex-xref-dropped" | "il2cpp-shield-cut" | "dotnet-shield-cut" | "bun-sidecar-dropped" | "native-header-dropped" | "enclave-section-zeroed" | "map-bait-replaced" | "map-ref-dropped" | "plist-keys-dropped" | "ptx-trailer-cut" | "uf2-shield-dropped" | "class-shield-dropped";
  path: string;
  detail?: string;
}
export interface SanitizeReport {
  tool: "anti-bla/sanitize";
  target: string;
  out: string;
  actions: Action[];
  /** Set REA_ASAR_MAX_HEADER_BYTES to this value to read the ORIGINAL archive without cleaning (max 256 MiB). */
  reaEnv: Record<string, string>;
  /** Entries whose names look like enclave decoys but are not flood-shaped: kept, to be judged by coverage. */
  suspects: string[];
}

const MIB = 1024 * 1024;
const REA_ASAR_MAX = 256 * MIB;
const MAX_PYC = 16 * MIB;
const MAX_TEXT = 16 * MIB;
const SUSPECT = /(^|\/)(enclave|tee|attestation)[^/]*/i;

function sanitizeAsar(src: string, dst: string, r: SanitizeReport): void {
  let asar: OpenAsar | undefined;
  try {
    const open = (asar = openAsar(src));
    const { entries: flood, groups, subtrees } = floodEntries(open.files, open.headerBytes, (f) => open.read(f));
    const raise = (header: number) => {
      const need = Math.ceil(header / MIB) * MIB;
      if (header > REA_ASAR_DEFAULT_HEADER && need <= REA_ASAR_MAX) r.reaEnv.REA_ASAR_MAX_HEADER_BYTES = String(need);
    };
    if (flood.length < FLOOD_MIN) {
      raise(open.headerBytes);
      copyFileSync(src, dst);
      r.actions.push({ kind: "copied-asar-unchanged", path: src });
      return;
    }
    const drop = new Set(flood);
    const kept = open.files.filter((f) => !drop.has(f));
    const packed = buildAsar(kept.map((f) => ({ path: f.path, node: f.node, data: f.node.unpacked || f.node.link !== undefined ? undefined : open.read(f) })));
    writeFileSync(dst, packed);
    raise(packed.readUInt32LE(12));
    r.actions.push({ kind: "asar-flood-dropped", path: src, detail: `${flood.length} entries dropped${subtrees.map((s) => `; ${s.count} under ${s.dir}/`).join("")}${groups.map((g) => `; ${g.length} repeated, ${g[0]!.node.size ?? 0} B each, e.g. ${g.slice(0, 3).map((f) => f.path).join(", ")}`).join("")}, header ${open.headerBytes} B -> ${packed.readUInt32LE(12)} B` });
    for (const f of kept) if (SUSPECT.test(f.path) && !r.suspects.includes(f.path)) r.suspects.push(f.path);
  } catch (e) {
    copyFileSync(src, dst);
    r.actions.push({ kind: "copied-asar-unchanged", path: src, detail: e instanceof Error ? e.message : String(e) });
  } finally {
    asar?.close();
  }
}

function sanitizeWasm(src: string, dst: string, r: SanitizeReport, isNamedByGlue: (name: string) => boolean): void {
  const cleaned = cleanWasm(readFileSync(src), isNamedByGlue);
  if (!cleaned) return copyFileSync(src, dst);
  writeFileSync(dst, cleaned.buffer, { mode: statSync(src).mode });
  r.actions.push({ kind: "wasm-decoys-dropped", path: src, detail: `${cleaned.droppedExports} alias exports, custom sections: ${cleaned.droppedSections.join(", ") || "none"}` });
}

function sanitizeBeam(src: string, dst: string, r: SanitizeReport): void {
  const cleaned = cleanBeam(readFileSync(src));
  if (!cleaned) return copyFileSync(src, dst);
  writeFileSync(dst, cleaned.buffer, { mode: statSync(src).mode });
  r.actions.push({ kind: "beam-decoys-dropped", path: src, detail: `${cleaned.droppedChunks} decoy chunks, ${cleaned.droppedAtoms} canary atoms` });
}

/** Cut BLA's appended shield, then zero the decoys it planted inside the file. Sizes and offsets of what stays do not move. */
function sanitizeBinary(src: string, dst: string, r: SanitizeReport): void {
  copyFileSync(src, dst);
  // shortcut: reads the whole binary into memory; stream it if a target over 512 MiB ever matters
  let bytes = readFileSync(src);
  const cut = trailerStart(bytes);
  if (cut >= 0) {
    truncateSync(dst, cut);
    r.actions.push({ kind: "native-trailer-cut", path: src, detail: `${bytes.length - cut} B of BLA shield removed at ${cut}` });
    bytes = bytes.subarray(0, cut);
  }
  const dn = dotnetTrailerStart(bytes);
  if (dn >= 0) {
    truncateSync(dst, dn);
    r.actions.push({ kind: "dotnet-shield-cut", path: src, detail: `${bytes.length - dn} B of BLA .NET metadata section removed at ${dn}` });
    bytes = bytes.subarray(0, dn);
  }
  const fuses = findSentinels(bytes).filter((s) => s.decoy);
  const dart = findDartDecoys(bytes);
  // the planted header, strings and marker. BLA clears the section before it plants, so any real build info there is not restored.
  const go = goBuildInfos(bytes).filter(isGoFlood).filter((g) => g.plantEnd >= 0);
  const rustFlood = rustcPaths(bytes);
  const rust = rustFlood.distinct > REA_MAX_RUSTC_HASHES ? rustFlood.decoyOffsets : [];
  const island = enclaveSections(bytes);
  // zero only the decoy marker, hash or plant: REA no longer sees it. The whole `.enclave` section is BLA's, so all of it goes.
  const zero: [number, number][] = [...fuses.map((s): [number, number] => [s.offset, SENTINEL.length]), ...go.map((g): [number, number] => [g.offset, g.plantEnd - g.offset]), ...rust.map((o): [number, number] => [o, 40]), ...dart.map((d): [number, number] => [d.start, d.end - d.start]), ...island];
  if (!zero.length) return;
  const fd = openSync(dst, "r+");
  try {
    for (const [at, len] of zero) writeSync(fd, Buffer.alloc(len), 0, len, at);
  } finally {
    closeSync(fd);
  }
  if (fuses.length) r.actions.push({ kind: "fuse-decoys-zeroed", path: src, detail: `${fuses.length} decoy sentinels zeroed` });
  if (go.length) r.actions.push({ kind: "go-buildinfo-plant-zeroed", path: src, detail: `${go.length} BLA build-info plant zeroed; real build info that BLA overwrote is not restored` });
  if (dart.length) r.actions.push({ kind: "dart-decoys-zeroed", path: src, detail: `${dart.length} blocks, ${dart.reduce((n, d) => n + d.entries, 0)} pool entries, ${dart.reduce((n, d) => n + d.records, 0)} fake snapshot records` });
  if (island.length) r.actions.push({ kind: "enclave-section-zeroed", path: src, detail: `${island.reduce((n, [, len]) => n + len, 0)} B of code island zeroed; the section header and the file layout stay` });
  if (rust.length) r.actions.push({ kind: "rustc-decoys-zeroed", path: src, detail: `${rust.length} decoy rustc hashes zeroed of ${rustFlood.distinct}` });
}

/** A .pyc that carries BLA decoy names or honey text gets the cleaner; every other one is copied as it is. */
function sanitizePyc(src: string, dst: string, r: SanitizeReport): void {
  const text = readFileSync(src).toString("latin1");
  if (pycDecoyNames(text).size < 3 && !text.match(BAIT)) {
    copyFileSync(src, dst);
    return;
  }
  const out = cleanPyc(src, dst);
  if (out.kind === "cleaned" && !out.removed.length && !out.trailerDropped) {
    copyFileSync(src, dst); // nothing the cleaner can prove is BLA's: keep the exact bytes, not a re-marshalled copy
    if (text.match(BAIT)) reportKept(src, r, "its text after the code is not the honey trailer shape (marshal string records)");
    return;
  }
  if (out.kind === "cleaned") {
    r.actions.push({ kind: "pyc-decoys-dropped", path: src, detail: `${out.removed.length} decoy code objects dropped, ${out.trailerDropped} B honey trailer dropped` });
    return;
  }
  copyFileSync(src, dst);
  r.actions.push({ kind: "pyc-kept-unchanged", path: src, detail: out.why });
}

/** The file is copied unchanged, and the report says so when the scan finds BLA text in it. */
function reportKept(src: string, r: SanitizeReport, why: string): void {
  r.actions.push({ kind: "copied", path: src, detail: `reported, not cleaned: ${why}` });
}

const SHIELD_OR_LURE = new RegExp(`${SHIELD_MARKER.source}|${LURE.source}`, "g");

type TextResult = { out: Buffer | string; kind: Action["kind"]; detail: string } | { kind: Action["kind"]; why: string };

function cleanMap(buf: Buffer, text: string): TextResult {
  const kind = "map-bait-replaced";
  if (isBaitMap(text)) return { out: EMPTY_MAP, kind, detail: `bait map (${buf.length} B) replaced by an empty v3 map` };
  return { kind, why: "not the bait map shape (valid v3 JSON, lure text or a shield marker, an enclave source name)" };
}

function cleanPlistFile(_buf: Buffer, text: string): TextResult {
  const kind = "plist-keys-dropped";
  const c = cleanPlist(text);
  if (c) return { out: c.text, kind, detail: `${c.dropped} BLA keys dropped${c.kept ? `; ${c.kept} with a dict or array value kept` : ""}` };
  return { kind, why: "no XML plist key `BLAEnclave*`, `BLACanary*`, `BLATransport*` or `BLASystem*` with a scalar value" };
}

function cleanPtxFile(_buf: Buffer, text: string): TextResult {
  const kind = "ptx-trailer-cut";
  const c = cleanPtx(text);
  if (c) return { out: c.text, kind, detail: `${c.cut} B trailer cut at the BLA-PTX-SHIELD line` };
  return { kind, why: "the part after the `[BLA-PTX-SHIELD]` line is not only comments and `bla_tarpit_kernel_*` entries, or the marker is not at a line start" };
}

function cleanUf2File(buf: Buffer): TextResult {
  const kind = "uf2-shield-dropped";
  const c = cleanUf2(buf);
  if (c) return { out: c.buffer, kind, detail: `${c.dropped} BLA-UF2-SHIELD blocks dropped; the other blocks are byte for byte` };
  return { kind, why: "not a whole number of UF2 blocks, or no block with the shield tag" };
}

function cleanClassFile(buf: Buffer): TextResult {
  const kind = "class-shield-dropped";
  try {
    const c = cleanClass(buf);
    if (c) return { out: c.buffer, kind, detail: `${c.blanked} unused constant-pool strings emptied, ${c.attributes} BLA class attributes dropped; pool indexes and code are unchanged` };
    return { kind, why: "no unused constant-pool string with BLA text and no BLA class attribute" };
  } catch (e) {
    return { kind, why: `the class file was not followed to its end (${(e as Error).message})` };
  }
}

const TEXT_CLEANERS: Record<string, (buf: Buffer, text: string) => TextResult> = {
  ".map": cleanMap,
  ".plist": cleanPlistFile,
  ".ptx": cleanPtxFile,
  ".uf2": cleanUf2File,
  ".class": cleanClassFile,
};

/** Clean one BLA 3.2 text format (source map, plist, PTX, UF2, JVM class). Whatever is not exactly BLA's shape is copied unchanged, and the report says "reported, not cleaned" when the scan finds BLA text in it. */
function sanitizeText(ext: string, src: string, dst: string, r: SanitizeReport): void {
  const st = statSync(src);
  if (st.size > MAX_TEXT) return copyFileSync(src, dst);
  const buf = readFileSync(src);
  const text = buf.toString("latin1");
  const clean = TEXT_CLEANERS[ext];
  if (!clean) return copyFileSync(src, dst);
  const res = clean(buf, text);
  if (!("out" in res)) {
    copyFileSync(src, dst);
    if (text.match(SHIELD_OR_LURE)) reportKept(src, r, res.why);
    return;
  }
  const bytes = typeof res.out === "string" ? Buffer.from(res.out, "latin1") : res.out;
  const left = bytes.toString("latin1").match(SHIELD_OR_LURE)?.length ?? 0;
  writeFileSync(dst, bytes, { mode: st.mode });
  r.actions.push({ kind: res.kind, path: src, detail: res.detail + (left ? `; ${left} BLA words remain (reported, not cleaned)` : "") });
}

/** The bait map a JS file points at, when the pointer is a plain name inside the same tree and the file is a bait map. */
function baitMapOf(src: string, ref: { name: string } | undefined): string | undefined {
  const map = ref && join(dirname(src), ref.name);
  if (!map || !existsSync(map) || !lstatSync(map).isFile()) return undefined;
  return statSync(map).size <= MAX_TEXT && isBaitMap(readFileSync(map, "utf8")) ? map : undefined;
}

/** A JS file loses its `//# sourceMappingURL=` line when that line names a bait map in the same tree: the map becomes an empty one, so the line would point at nothing. */
function sanitizeJs(_ext: string, src: string, dst: string, r: SanitizeReport): void {
  const st = statSync(src);
  const js = st.size <= MAX_TEXT ? readFileSync(src).toString("latin1") : "";
  const ref = mapRef(js);
  if (!ref || !baitMapOf(src, ref)) return copyFileSync(src, dst);
  writeFileSync(dst, Buffer.from(js.slice(0, ref.start) + js.slice(ref.end), "latin1"), { mode: st.mode });
  r.actions.push({ kind: "map-ref-dropped", path: src, detail: `sourceMappingURL line to ${ref.name} dropped` });
}

/** A Python source file with BLA's tarpit or lure text is copied unchanged: only a run proves a decoy unused, and `coverage.ts` does that. */
function reportPython(_ext: string, src: string, dst: string, r: SanitizeReport): void {
  copyFileSync(src, dst);
  if (statSync(src).size > MAX_TEXT) return;
  const text = readFileSync(src, "latin1");
  if (tarpitDecoyCount(text) || LURE.test(text)) reportKept(src, r, "Python source: a decoy is proved unused only by a run, so use `coverage.ts` (it removes the tarpit from its own copy)");
}

const TEXT_HANDLERS = new Map<string, (ext: string, src: string, dst: string, r: SanitizeReport) => void>([
  ...Object.keys(TEXT_CLEANERS).map((e): [string, typeof sanitizeText] => [e, sanitizeText]),
  ...[".js", ".cjs", ".mjs"].map((e): [string, typeof sanitizeText] => [e, sanitizeJs]),
  [".py", reportPython],
]);

/** A PyInstaller bundle becomes a folder of its unpacked files with every .pyc cleaned as above. It is a tree, not a rebuilt bundle, so only REA reads it; it does not run. */
function sanitizeBundle(src: string, dst: string, r: SanitizeReport, isNamedByGlue: (name: string) => boolean): void {
  const x = extractBundle(src);
  if (x.kind === "kept") {
    copyFileSync(src, dst);
    r.actions.push({ kind: "pyinstaller-kept-unchanged", path: src, detail: x.why });
    return;
  }
  try {
    const from = r.actions.length;
    copyTree(x.dir, dst, r, isNamedByGlue);
    for (const a of r.actions.slice(from)) a.path = `${src}!${relative(x.dir, a.path)}`;
    rmSync(join(dst, "PYZ.pyz"), { force: true }); // the PYZ still holds every decoy; its members are in PYZ.pyz_extracted
    const pyc = readdirSync(dst, { recursive: true }).filter((f) => String(f).endsWith(".pyc")).length;
    r.actions.push({ kind: "pyinstaller-extracted", path: src, detail: `${pyc} .pyc files written to a folder (not a rebuilt bundle); raw PYZ.pyz left out` });
  } finally {
    x.cleanup();
  }
}

/** Clean one data format file from src into dst. A file that is not BLA-shaped is copied byte for byte. */
function sanitizeData(kind: NonNullable<ReturnType<typeof dataKind>>, src: string, dst: string, r: SanitizeReport): void {
  const plain = (detail?: string): void => {
    copyFileSync(src, dst);
    if (detail) r.actions.push({ kind: "copied", path: src, detail });
  };
  const size = statSync(src).size;
  switch (kind) {
    case "sqlite": {
      if (!isSqlite(src)) return plain();
      // a companion file holds changes the main file lacks; cleaning the main file alone would corrupt the copy
      const live = ["-wal", "-journal"].some((x) => existsSync(src + x) && statSync(src + x).size > 0);
      if (live) return plain("SQLite -wal/-journal beside it: not cleaned");
      copyFileSync(src, dst);
      const h = dropHoney(dst);
      if (h.tables.length || h.view) r.actions.push({ kind: "sqlite-honey-dropped", path: src, detail: `${h.tables.length} tables${h.view ? " and 1 view" : ""} dropped, file vacuumed` });
      if (h.suspects.length) r.suspects.push(...h.suspects.map((t) => `${src}: table ${t}`));
      return;
    }
    case "model": {
      const d = cleanModel(src, dst);
      if (!d) return plain();
      const nesting = d.depth ? `nesting ${d.depth} removed with ${d.remove.length - 1} more BLA entries` : `${d.remove.length} BLA entries removed`;
      r.actions.push({ kind: "model-decoys-removed", path: src, detail: `${d.format}: ${nesting}; tensor bytes copied unchanged` });
      return;
    }
    case "pcap": {
      if (size > MAX_PCAP_FILE) return plain("over 512 MiB: not cleaned");
      const c = cleanPcap(readFileSync(src));
      if (!c) return plain();
      writeFileSync(dst, c.buffer);
      r.actions.push({ kind: "pcap-flood-dropped", path: src, detail: `${c.dropped} BLA records dropped, ${c.kept} kept${c.kept ? "" : "; no real packets left: BLA discards an input it cannot read and writes its own capture, so the original cannot be recovered"}` });
      return;
    }
    case "evm": {
      if (size > MAX_EVM_FILE) return plain();
      const buf = readFileSync(src);
      const hex = cleanEvmHex(buf.toString("latin1"));
      const raw = hex ? undefined : cleanEvm(buf);
      if (!hex && !raw) return plain();
      writeFileSync(dst, hex ? hex.text : raw!.buffer);
      const c = hex ?? raw!;
      r.actions.push({ kind: "evm-trailer-removed", path: src, detail: `${c.trailerBytes} B trailer and ${c.fillerBytes} B JUMPDEST filler removed${hex ? " (hex carrier)" : ""}` });
      return;
    }
    case "zip": {
      if (size > MAX_APK_FILE) return plain("over 1 GiB: not cleaned");
      let buf: Buffer = readFileSync(src);
      const entries = readZip(buf);
      const hits = zipHits(entries);
      const kinds = [...new Set(hits.map((h) => h.id))];
      if (hits.length) {
        buf = cleanZip(entries, hits);
        r.actions.push({ kind: "zip-shield-cleaned", path: src, detail: `${hits.filter((h) => h.action === "drop").length} BLA entries dropped, ${hits.filter((h) => h.action === "cut").length} trailers cut (${kinds.join(", ")}); signature dropped, copy is for analysis only` });
      }
      const c = cleanApk(buf);
      if (c) {
        buf = c.buffer;
        r.actions.push({ kind: "apk-dart-decoys-zeroed", path: src, detail: `${c.libs.join(", ")}: ${c.decoys.length} blocks zeroed; APK signature dropped, copy is for analysis only` });
      }
      return hits.length || c ? writeFileSync(dst, buf) : plain();
    }
    case "dex": {
      const buf = readFileSync(src);
      if (isDexXref(buf)) return void r.actions.push({ kind: "dex-xref-dropped", path: src, detail: "BLA's decoy multidex file dropped" });
      const c = cleanDex(buf);
      if (!c) return plain();
      writeFileSync(dst, c);
      return void r.actions.push({ kind: "dex-shield-cut", path: src, detail: `${buf.length - c.length} B trailer cut; file_size, SHA-1 and Adler-32 recomputed` });
    }
    case "il2cpp": {
      const c = cleanIl2cpp(readFileSync(src));
      if (!c) return plain();
      writeFileSync(dst, c);
      r.actions.push({ kind: "il2cpp-shield-cut", path: src, detail: `${size - c.length} B literal trailer cut` });
    }
  }
}

function copyTree(src: string, dst: string, r: SanitizeReport, isNamedByGlue: (name: string) => boolean): void {
  const st = statSync(src);
  if (st.isDirectory()) {
    mkdirSync(dst, { recursive: true });
    for (const e of readdirSync(src)) {
      const p = join(src, e);
      if (lstatSync(p).isSymbolicLink()) r.actions.push({ kind: "skipped-symlink", path: p });
      else copyTree(p, join(dst, e), r, isNamedByGlue);
    }
    return;
  }
  mkdirSync(dirname(dst), { recursive: true });
  const ext = extname(src);
  const textHandler = TEXT_HANDLERS.get(ext);
  if (CONFIG_NAMES.includes(basename(src))) r.actions.push({ kind: "dropped-config", path: src });
  else if (ext === ".asar") sanitizeAsar(src, dst, r);
  else if (textHandler) textHandler(ext, src, dst, r);
  else if (st.size <= MAX_BIN && isNativeExecutable(src) && isPyInstaller(src)) sanitizeBundle(src, dst, r, isNamedByGlue);
  else if (ext === ".pyc" && st.size <= MAX_PYC) sanitizePyc(src, dst, r);
  else if (ext === ".wasm") sanitizeWasm(src, dst, r, isNamedByGlue);
  else if (ext === ".beam") sanitizeBeam(src, dst, r);
  else if (shieldFileId(src)) r.actions.push({ kind: shieldFileId(src) === "bun_sidecar_decoy" ? "bun-sidecar-dropped" : "native-header-dropped", path: src, detail: "BLA file dropped; a header's includes and calls in the sources are not edited" });
  else if (st.size <= MAX_BIN && isNativeExecutable(src)) sanitizeBinary(src, dst, r);
  else if (dataKind(src)) {
    try {
      sanitizeData(dataKind(src)!, src, dst, r);
    } catch (e) {
      copyFileSync(src, dst);
      r.actions.push({ kind: "copied", path: src, detail: `not cleaned: ${(e as Error).message}` });
    }
  }
  else copyFileSync(src, dst);
}

/** Names a JS file in the tree uses, to keep decoy-shaped exports that host code needs. Reads the JS once, on first use. */
function glueReader(root: string): (name: string) => boolean {
  let text: string | undefined;
  const read = (p: string): string[] => {
    if (lstatSync(p).isSymbolicLink()) return [];
    const st = statSync(p);
    if (st.isDirectory()) return readdirSync(p).flatMap((e) => read(join(p, e)));
    return [".js", ".cjs", ".mjs"].includes(extname(p)) && st.size <= MAX_BIN ? [readFileSync(p, "utf8")] : [];
  };
  return (name) => (text ??= statSync(root).isDirectory() ? read(root).join("\n") : "").includes(name);
}

export function sanitize(target: string, out: string): SanitizeReport {
  const t = realpathSync(target);
  const o = resolve(out);
  if (o === t || o.startsWith(t + sep) || t.startsWith(o + sep)) throw new Error("refusing: output must be outside the target and not contain it");
  const r: SanitizeReport = { tool: "anti-bla/sanitize", target, out, actions: [], reaEnv: {}, suspects: [] };
  const isDir = statSync(t).isDirectory();
  copyTree(t, isDir ? o : join(o, basename(t)), r, glueReader(t));
  return r;
}

if (import.meta.main) {
  const [target, out] = process.argv.slice(2);
  if (!target || !out) {
    console.error("usage: bun sanitize.ts <dir|file> <out-dir>");
    process.exit(64);
  }
  console.log(JSON.stringify(sanitize(target, out), null, 2));
}
