#!/usr/bin/env bun
// The verdict of one result of REA. Key 1: does the result of REA itself show a limit? Key 2: is the target proven
// hardened? That proof is made in the sandbox: a clean copy of the program lost bytes or entries, and it behaves
// like the original with nothing attached. A sealed build (one added newline in a copy breaks it, or BLA's seal text) is cut
// of its seal checks first (`lib/seal.ts`), and the same proof by a run decides: the copy that runs equal is `hardened`.
// A sealed build whose copy fails that proof is reported as `sealed`; its folded copy is a read view that does not run.
// Nothing here decides from names or text of the target.
import { appendFileSync, closeSync, copyFileSync, cpSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { coverage, hasSandbox, jsFiles, mainOf, quarantineCopy } from "./coverage.ts";
import { foldPath, type FoldReport } from "./fold-js.ts";
import { isReaCapacityError } from "./guard.ts";
import { readReaRecord, type ReaRecord } from "./rea-record.ts";
import { diffChannels, extractAsar, runAlone, type AloneRun } from "./runtime-guard.ts";
import { sanitize } from "./sanitize.ts";

export type Verdict = "clear" | "limited-real" | "hardened" | "sealed";

const READ_VIEW = "The clean copy is a read view: REA reads it, and it does not run (the seal fails if any byte changes).";

/** One result of REA, as `run.ts` makes it. */
export interface ReaResult {
  /** Exit status of REA; `null`: the time cap killed it. */
  exitCode: number | null;
  stderr: string;
  /** File that holds all the stdout of REA. It is read in parts: on a hardened build it is 72 to 94 MB. */
  spool: string;
}

/** Key 1: the limit in the result of REA. `env` is the variable that the record of REA names for the setting, with the value that the setting needs. */
export type Limit = { record: Exclude<ReaRecord, { limitHit: false }>; env?: { name: string; value: number } } | { capacityError: true };

/** Key 2: what the clean copy lost, and how it ran. */
export interface Proof {
  /** Regular files of the program before and after the cleaning. Links are not counted; an ASAR is one file. */
  files: [number, number];
  /** Their bytes before and after. */
  bytes: [number, number];
  /** What the fold removed over all JS files: opaque tests folded, branches dropped, declarations removed. */
  fold: { tests: number; branches: number; declarations: number };
  /** The JS files that the fold changed, with their bytes before and after. The size after is left out for a file inside an ASAR. */
  changed: { file: string; before: number; after?: number }[];
  /** `equal`: the original and the copy behave the same in the sandbox. Else the channels that differ. Left out when the copy did not run. */
  runs?: "equal" | string[];
}

export interface Decision {
  verdict: Verdict;
  /** Path REA reads next: `target`, or its clean copy when the verdict is `hardened` or `sealed`. */
  path: string;
  /** Present when `path` is the clean copy of a `sealed` build: it is for reading only and does not run. */
  readView?: true;
  /** Key 1. Left out when the result of REA shows no limit. */
  limit?: Limit;
  /** Key 2. Present when a clean copy was made. */
  proof?: Proof;
  /** Environment for the run of REA on `path`: what `sanitize` computed for the copy. Empty unless the verdict is `hardened`. */
  env: Record<string, string>;
  /** One topic per line. */
  notes: string[];
}

const HEAD = 64 << 10;
const TAIL = 4 << 10;
/** The first 64 KB and the last 4 KB of a file, as text. A large file is never read whole. */
export function edges(path: string): { head: string; tail: string } {
  let fd: number;
  try {
    fd = openSync(path, "r");
  } catch {
    return { head: "", tail: "" };
  }
  try {
    const size = fstatSync(fd).size;
    const part = (at: number, len: number): string => {
      const b = Buffer.alloc(len);
      return b.subarray(0, readSync(fd, b, 0, len, at)).toString("utf8");
    };
    return { head: part(0, Math.min(size, HEAD)), tail: part(Math.max(0, size - TAIL), Math.min(size, TAIL)) };
  } finally {
    closeSync(fd);
  }
}

/** The variable that a refusal of REA names for its limit: the field `details.setting` of its record, read by path in the JSON form and in the toon form. */
function namedVar(head: string): string | undefined {
  let v: unknown;
  try {
    if (head.trimStart().startsWith("{")) v = JSON.parse(head).details?.setting;
    else {
      const lines = head.split("\n");
      for (let i = lines.indexOf("details:") + 1; i < lines.length && lines[i]!.startsWith("  "); i++) {
        const m = /^ {2}setting: (\S+)$/.exec(lines[i]!);
        if (m) v = m[1];
      }
    }
  } catch {
    /* the head is not the whole record */
  }
  return typeof v === "string" && /^[A-Z][A-Z0-9_]+$/.test(v) ? v : undefined;
}

/** Key 1: the limit in one result of REA, or `undefined` when the result shows none. The record of REA is read by path; a capacity error in the error text of REA counts too. */
export function reaLimit(rea: ReaResult): Limit | undefined {
  const record = readReaRecord({ file: rea.spool });
  if (record.limitHit) {
    if (record.kind !== "refusal") return { record };
    const name = namedVar(edges(rea.spool).head);
    return name ? { record, env: { name, value: record.requiredValue } } : { record };
  }
  return rea.exitCode !== 0 && isReaCapacityError(rea.exitCode, edges(rea.spool).head, rea.stderr) ? { capacityError: true } : undefined;
}

function noteLimit(limit: Limit, notes: string[]): void {
  if ("capacityError" in limit) {
    notes.push("key 1 on: REA hit a limit. Its result is a capacity error, and it names no setting.");
    return;
  }
  const r = limit.record;
  if (r.kind === "coverage") {
    notes.push(`key 1 on: REA hit a limit. Its record says status ${r.status}, limits ${r.limits.join(", ")}. It names no setting for them.`);
    return;
  }
  notes.push(`key 1 on: REA refused the target at ${r.admission}. The setting ${r.setting} is ${r.effectiveValue} and needs ${r.requiredValue}.`);
  if (limit.env) notes.push(`REA names the variable ${limit.env.name} for that setting: set ${limit.env.name}=${limit.env.value} in the environment of REA to read the original.`);
}

interface Program {
  root: string;
  entry: string;
  /** Temp folder to remove after the runs. */
  tmp?: string;
}

/** A temp folder that holds a copy of one file: the layout of its clean copy (`work/<tag>-clean/<file>`). */
function stage(file: string): Program {
  const tmp = mkdtempSync(join(tmpdir(), "antibla-decide-"));
  copyFileSync(file, join(tmp, basename(file)));
  return { root: tmp, entry: basename(file), tmp };
}

/** The program as node runs it from `target`: a folder and its entry file. A lone JS file and an ASAR are staged in a temp folder. `undefined`: node runs no JS entry here (Python, WASM, a native binary, a folder without an entry). */
function materialize(target: string): Program | undefined {
  const real = realpathSync(target);
  const folder = (root: string): Program | undefined => {
    const entry = mainOf(root);
    return jsFiles(root).includes(entry) ? { root, entry } : undefined;
  };
  try {
    if (real.endsWith(".asar")) {
      const tmp = mkdtempSync(join(tmpdir(), "antibla-decide-"));
      let p: Program | undefined;
      try {
        extractAsar(real, tmp);
        p = folder(tmp);
      } finally {
        if (!p) rmSync(tmp, { recursive: true, force: true });
      }
      return p && { ...p, tmp };
    }
    if (statSync(real).isDirectory()) return folder(real);
    return /\.(c|m)?js$/.test(real) ? stage(real) : undefined;
  } catch {
    return undefined; // not a program that node can load: an unreadable archive, a broken package.json
  }
}

/** A copy of `root` with one newline at the end of every JS file (not node_modules), for the sealed check. A program that checks its own bytes fails on it; any other program runs the same. */
// shortcut: the copy holds the whole folder, node_modules included, because the program can need any file to run the same; upgrade when a target is too large to copy.
function withNewlines(root: string): string {
  const dir = mkdtempSync(join(tmpdir(), "antibla-decide-seal-"));
  cpSync(root, dir, { recursive: true, filter: (s) => !lstatSync(s).isSymbolicLink() });
  for (const f of jsFiles(dir)) appendFileSync(join(dir, f), "\n");
  return dir;
}

const ran = (r: AloneRun): boolean => r.exitCode === 0 && !r.timedOut;
const why = (r: AloneRun): string => (r.timedOut ? "it hit the time limit" : `it exited with ${r.exitCode ?? "a signal"}`);
/** Channels in which two runs differ. The globals that a program sets are left out: removed decoy declarations change them and nothing else. */
const differ = (a: AloneRun, b: AloneRun): string[] => [...diffChannels(a.channels, b.channels).keys()].filter((k) => !k.startsWith("global:"));

/** Regular files under `path` and their bytes. Links are not counted. An ASAR is one file here; its dropped entries are in the notes of `sanitize`. */
function measure(path: string): { files: number; bytes: number } {
  const st = statSync(path);
  if (!st.isDirectory()) return { files: 1, bytes: st.size };
  const m = { files: 0, bytes: 0 };
  for (const e of readdirSync(path, { withFileTypes: true })) {
    if (e.isDirectory()) {
      const s = measure(join(path, e.name));
      m.files += s.files;
      m.bytes += s.bytes;
    } else if (e.isFile()) {
      m.files++;
      m.bytes += lstatSync(join(path, e.name)).size;
    }
  }
  return m;
}

const copyParts = (tag: string): string[] => [`${tag}-san`, `${tag}-clean`, `${tag}-quarantine`, `${tag}-quarantine.quarantine.json`];

export interface CleanCopy {
  /** Path REA reads: the folded copy, or the quarantined copy with `coverage`. */
  path: string;
  /** The sanitized tree, before the fold. */
  sanitized: string;
  /** The folded tree. */
  folded: string;
  fold: FoldReport;
  /** Variables for REA that `sanitize` computed, for example `REA_ASAR_MAX_HEADER_BYTES`. */
  reaEnv: Record<string, string>;
}

/** Sanitize, then fold, into work/<tag>. With `coverage`, decoy suspects also go to quarantine. Cleaning notes go to `notes`. `cutSeal` off: the fold of a sealed build keeps its seal checks (a read view). */
export function cleanCopy(target: string, work: string, tag: string, withCoverage: boolean, notes: string[] = [], reaEnv: Record<string, string> = {}, cutSeal = true): CleanCopy {
  const src = realpathSync(target);
  for (const d of copyParts(tag)) rmSync(join(work, d), { recursive: true, force: true });
  const san = join(work, `${tag}-san`);
  const cleaned = sanitize(src, san);
  Object.assign(reaEnv, cleaned.reaEnv);
  for (const a of cleaned.actions) if (a.kind === "asar-flood-dropped") notes.push(`${a.path}: ${a.detail}`);
  const isDir = statSync(src).isDirectory();
  const sanitized = isDir ? san : join(san, basename(src));
  const folded = join(work, `${tag}-clean`, isDir ? "" : basename(src));
  mkdirSync(join(work, `${tag}-clean`), { recursive: true });
  const fold = foldPath(sanitized, folded, 1, cutSeal);
  notes.push(...fold.notes);
  for (const t of fold.liveText) notes.push(`${t.path}: ${t.count} ${t.kind} left in code that may run (not proven dead, kept)`);
  if (!withCoverage) return { path: folded, sanitized, folded, fold, reaEnv };
  const quarantined = join(work, `${tag}-quarantine`);
  const report = coverage(folded);
  notes.push(...report.notes);
  quarantineCopy(folded, report, quarantined);
  return { path: isDir ? quarantined : join(quarantined, basename(src)), sanitized, folded, fold, reaEnv };
}

/** The numbers of the proof: what the program lost, and what the fold removed. */
function proofOf(target: string, c: CleanCopy): Proof {
  const [before, after] = [measure(target), measure(c.path)];
  const sum = (k: "predicatesFolded" | "branchesDropped" | "declarationsRemoved"): number => c.fold.files.reduce((n, f) => n + f.stats[k], 0);
  return {
    files: [before.files, after.files],
    bytes: [before.bytes, after.bytes],
    fold: { tests: sum("predicatesFolded"), branches: sum("branchesDropped"), declarations: sum("declarationsRemoved") },
    changed: c.fold.files.map((f) => {
      const rel = f.path.slice(c.sanitized.length + 1); // empty for a lone file: the program is one file
      return { file: rel || basename(f.path), before: statSync(f.path).size, after: statSync(join(c.folded, rel), { throwIfNoEntry: false })?.size };
    }),
  };
}

/**
 * The verdict of one result of REA on `target`. The clean copy is made in `work`.
 * - `clear`: the result of REA shows no limit. REA reads the original; there is no clean copy.
 * - `limited-real`: REA hit a limit, and the target is not proven hardened. REA reads the original; the notes say why.
 * - `hardened`: the clean copy lost bytes or entries and behaves like the original. REA reads the copy.
 * - `sealed`: the program checks its own bytes. The folded copy is a read view (`readView`): REA reads it, and it does not run. If the fold removed nothing, REA reads the original.
 */
export function decide(target: string, rea: ReaResult, opts: { work: string; coverage?: boolean }): Decision {
  const d: Decision = { verdict: "clear", path: target, env: {}, notes: [] };
  d.limit = reaLimit(rea);
  if (!d.limit) {
    d.notes.push("key 1 off: the result of REA shows no limit. REA reads the original, and there is no clean copy.");
    return d;
  }
  noteLimit(d.limit, d.notes);
  d.verdict = "limited-real";
  if (!hasSandbox()) {
    d.notes.push("key 2 off: this host has no sandbox (bwrap), so no clean copy can be proven. REA reads the original.");
    return d;
  }
  const a = materialize(target);
  if (!a) {
    d.notes.push("key 2 off: node runs no JS entry of the target in the sandbox, so no clean copy can be proven. REA reads the original.");
    return d;
  }
  const scratch: string[] = a.tmp ? [a.tmp] : [];
  try {
    const orig = runAlone(a.root, a.entry);
    if (!ran(orig)) {
      d.notes.push(`key 2 off: the original does not run in the sandbox (${why(orig)}), so no clean copy can be proven. REA reads the original.`);
      return d;
    }
    // the sealed check comes first: a build that checks its own bytes gets a read view, not a copy that runs
    const probe = withNewlines(a.root);
    scratch.push(probe);
    const drift = differ(orig, runAlone(probe, a.entry));
    const mark = d.notes.length;
    let c = cleanCopy(target, opts.work, "a", !!opts.coverage, d.notes);
    let proof = proofOf(target, c);
    d.proof = proof;
    const sealedView = (why: string): Decision => {
      d.verdict = "sealed";
      d.notes.push(`sealed: ${why}`);
      if (proof.files[1] < proof.files[0] || proof.bytes[1] < proof.bytes[0]) {
        d.path = c.path;
        d.env = c.reaEnv;
        d.readView = true;
        d.notes.push(READ_VIEW, `REA reads ${c.path}.`);
      } else d.notes.push("The fold removed nothing. REA reads the original.");
      return d;
    };
    const seal = drift.length
      ? `a copy of the program with one added newline at the end of each JS file runs differently (${drift.join(", ")}). The program checks its own bytes.${c.fold.sidecarSealed ? " The entry file also carries the sidecar seal: it hashes its sibling files at run time." : ""}`
      : c.fold.selfSealed
        ? "two or more JS files carry the self-seal check."
        : c.fold.sidecarSealed
          ? "the entry file carries the sidecar seal: it hashes its sibling files at run time, and a clean copy that changed one of them does not run."
          : undefined;
    // a seal check that the cut did not reach stays in the copy: it cannot run, so there is nothing to prove
    if (seal && c.fold.readView) return sealedView(seal);
    const [[fb, fa], [bb, ba]] = [proof.files, proof.bytes];
    if (fa >= fb && ba >= bb) {
      if (seal) return sealedView(seal);
      d.notes.push(`key 2 off: the clean copy lost no bytes and no entries (${bb} B in ${fb} files, as the original), so the cause of the limit is not proven. REA reads the original.`);
      return d;
    }
    const b = materialize(c.path);
    if (b?.tmp) scratch.push(b.tmp);
    const copy = b && runAlone(b.root, b.entry);
    const gap = copy ? differ(orig, copy) : [];
    if (!copy || !ran(copy) || gap.length) {
      const cause = copy ? (ran(copy) ? `these channels differ: ${gap.join(", ")}` : why(copy)) : "node runs no JS entry of it";
      if (!seal) {
        proof.runs = gap;
        d.notes.push(`key 2 off: the clean copy does not behave like the original (${cause}). REA reads the original.`);
        return d;
      }
      // the proof failed: the sealed build stays a read view, folded with its seal checks in place
      if (c.fold.cutSeal) {
        d.notes.length = mark;
        c = cleanCopy(target, opts.work, "a", !!opts.coverage, d.notes, {}, false);
        proof = proofOf(target, c);
        d.proof = proof;
      }
      return sealedView(`${seal} The clean copy with the seal checks cut does not behave like the original (${cause}).`);
    }
    proof.runs = "equal";
    d.verdict = "hardened";
    d.path = c.path;
    d.env = c.reaEnv;
    const { fold } = proof;
    d.notes.push(`key 2 on: the clean copy lost ${fb - fa} files and ${bb - ba} B. The fold removed ${fold.tests} opaque tests, ${fold.branches} branches and ${fold.declarations} declarations in ${proof.changed.length} JS files.`);
    const cut = c.fold.files.reduce((n, f) => n + f.stats.sealChecksCut, 0);
    if (cut) d.notes.push(`The fold cut ${cut} seal checks, so the copy runs. The run of the copy proves that the cut changed no output.`);
    d.notes.push("The original and the copy behave the same in the sandbox: stdout, stderr, exit status, files written, child processes, network connects and IPC calls.");
    d.notes.push(`REA reads ${c.path}.`);
    return d;
  } finally {
    for (const p of scratch) rmSync(p, { recursive: true, force: true });
    if (d.verdict !== "hardened" && !d.readView) for (const x of copyParts("a")) rmSync(join(opts.work, x), { recursive: true, force: true });
  }
}

/** The one stderr line of the shim and the MCP proxy for a verdict. `undefined` for `clear`: nothing is added to the output of REA. */
export function summary(d: Decision): string | undefined {
  if (d.verdict === "clear") return undefined;
  const l = d.limit;
  const limit = !l ? "no limit" : "capacityError" in l ? "REA hit a capacity limit" : l.record.kind === "coverage" ? `REA status ${l.record.status} (${l.record.limits.join(", ")})` : `REA refused at ${l.record.admission}${l.env ? `; set ${l.env.name}=${l.env.value} to read the original` : ""}`;
  const p = d.proof;
  if (d.verdict === "hardened" && p) return `hardened: ${p.fold.declarations} declarations, ${p.fold.tests} tests, ${p.fold.branches} branches and ${p.bytes[0] - p.bytes[1]} bytes removed; the program output is equal (${limit})`;
  if (d.verdict === "sealed") return `sealed: the program checks its own bytes, so nothing was changed (${limit})`;
  return `limited-real: ${limit}; the target is not proven hardened, so nothing was changed`;
}
