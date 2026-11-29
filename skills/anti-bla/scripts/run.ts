#!/usr/bin/env bun
// Wrapper for one target: scan, run REA on the ORIGINAL under the caps, read the result of REA with `decide.ts`, and
// run REA once more on the clean copy only when the verdict is `hardened` (both keys on). The original is never written.
//   bun run.ts <target> --work <dir> [--rea "rea ... {target}"] [--coverage] [--runtime-guard]
import { closeSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { cleanCopy, decide, edges, reaLimit, type Decision, type ReaResult, type Verdict } from "./decide.ts";
import { admit, asData, check, inputHash, isReaCapacityError, loadLedger, newLedger, saveLedger, type Ledger } from "./guard.ts";
import { runtimeGuard, type GuardReport } from "./runtime-guard.ts";
import { scan, type ScanReport } from "./scan.ts";

/** One run of REA, as the report shows it. */
export interface ReaAttempt extends ReaResult {
  /** Path REA read: the target, or its clean copy. */
  copy: string;
  capacityError: boolean;
  /** Tail of REA output, wrapped as data. */
  output: string;
}
export interface RunReport {
  tool: "anti-bla/run";
  target: string;
  scan: ScanReport;
  attempts: ReaAttempt[];
  /** Path REA reads next: the target, or its clean copy when the verdict is `hardened` or `sealed` (a read view). */
  prepared: string;
  /** `rea-failed`: REA failed for a reason that is not a limit, or the ledger already tried these bytes. `capped`: a cap of the ledger stopped the run. Left out without `--rea`: there is no result of REA to read. */
  verdict?: Verdict | "capped" | "rea-failed";
  /** The decision of `decide.ts`: key 1, key 2 and the proof numbers. Present after REA ran on the target and showed a limit. */
  decision?: Decision;
  reason?: string;
  /** Notes of the cleaning and of the decision. Target text inside is wrapped as data. */
  notes: string[];
  /** Present with `--runtime-guard`: the target run with and without inspector signals, on the ORIGINAL build. */
  runtimeGuard?: GuardReport;
}

function hashNode(path: string): string {
  const st = lstatSync(path);
  if (st.isSymbolicLink()) return inputHash(`link:${readlinkSync(path)}`);
  if (!st.isDirectory()) return inputHash(readFileSync(path));
  const rows = readdirSync(path).sort().map((e) => `${e}:${hashNode(join(path, e))}`);
  return inputHash(rows.join("\n"));
}

/** Hash of a file, or of a directory's names and contents. The named path is resolved; links below it hash their link text and are never followed. */
export const treeHash = (path: string): string => hashNode(realpathSync(path));

/** Coverage runs plain JS under node (a folder or a `.js` file) and Python source under coverage.py (a folder or a `.py` file). Never an ASAR, a lone .pyc, WASM, BEAM or a native binary. */
const executable = (target: string): boolean => {
  const real = realpathSync(target);
  return statSync(real).isDirectory() || /\.((c|m)?js|py)$/.test(real);
};

/** Sanitize, then fold, into work/<tag>. Returns the cleaned path; coverage notes go to `notes`. */
export function prepare(target: string, work: string, tag: string, withCoverage: boolean, notes: string[] = [], reaEnv: Record<string, string> = {}): string {
  return cleanCopy(target, work, tag, withCoverage, notes, reaEnv).path;
}

/** One run of REA on `copy`. All of its stdout goes to the file `spool`: on a hardened build it is 72 to 94 MB, too much to hold. */
function runRea(template: string, copy: string, ledger: Ledger, env: Record<string, string>, spool: string): ReaAttempt {
  const left = Math.max(1, ledger.maxSeconds - (Math.floor(Date.now() / 1000) - ledger.startedAt));
  const cmd = template.replaceAll("{target}", `'${copy.replaceAll("'", "'\\''")}'`);
  const fd = openSync(spool, "w");
  let done: { exitCode: number | null; stderr: Buffer };
  try {
    const p = Bun.spawnSync(["sh", "-c", cmd], { env: { ...process.env, ...env }, timeout: left * 1000, killSignal: "SIGKILL", stdout: fd, stderr: "pipe" });
    done = { exitCode: p.exitCode ?? null, stderr: p.stderr };
  } finally {
    closeSync(fd);
  }
  const stderr = done.stderr.toString();
  const { head, tail } = edges(spool);
  return {
    copy,
    exitCode: done.exitCode,
    stderr,
    spool,
    capacityError: isReaCapacityError(done.exitCode, head, stderr),
    output: asData(`${tail}\n${stderr}`.slice(-4000), "rea-output"),
  };
}

export function run(target: string, opts: { work: string; rea?: string; coverage?: boolean; runtimeGuard?: boolean }): RunReport {
  mkdirSync(opts.work, { recursive: true });
  const ledgerPath = join(opts.work, "ledger.json");
  const real = realpathSync(target);
  const saved = loadLedger(ledgerPath);
  saved.target ??= real;
  const ledger: Ledger = saved.target === real ? saved : { ...newLedger(), target: real };
  const s = scan(target);
  const rep: RunReport = { tool: "anti-bla/run", target, scan: s, attempts: [], prepared: target, notes: [] };
  if (opts.coverage && !executable(target)) rep.notes.push("coverage skipped: node runs plain JS and coverage.py runs Python source only, not an ASAR, a lone .pyc, WASM, BEAM or a native binary");
  if (opts.runtimeGuard) rep.runtimeGuard = runtimeGuard(target);
  if (opts.rea) {
    const first = check(ledger);
    if (!first.ok) return { ...rep, verdict: "capped", reason: first.reason };
    const tried = "already tried these bytes; use a fresh work dir to re-run";
    if (!admit(ledger, treeHash(real))) return { ...rep, verdict: "rea-failed", reason: tried };
    rep.attempts.push(runRea(opts.rea, target, ledger, {}, join(opts.work, "rea-1.stdout")));
    const firstRun = rep.attempts[0]!;
    const d = decide(target, firstRun, { work: opts.work, coverage: opts.coverage });
    rep.notes.push(...d.notes);
    // a run that failed and shows no limit is a failure of REA, not a verdict on the target
    rep.verdict = d.verdict === "clear" && firstRun.exitCode !== 0 ? "rea-failed" : d.verdict;
    if (d.verdict !== "clear") {
      rep.decision = d;
      rep.prepared = d.path;
    }
    if (d.verdict === "hardened") {
      const second = check(ledger);
      if (!second.ok) {
        rep.verdict = "capped";
        rep.reason = second.reason;
      } else if (!admit(ledger, treeHash(d.path))) {
        rep.verdict = "rea-failed";
        rep.reason = tried;
      } else {
        const b = runRea(opts.rea, d.path, ledger, d.env, join(opts.work, "rea-2.stdout"));
        rep.attempts.push(b);
        if (b.exitCode !== 0 && !reaLimit(b)) {
          rep.verdict = "rea-failed";
          rep.reason = "REA failed on the clean copy for a reason that is not a limit";
        }
      }
    }
  } else rep.notes.push("no decision: without --rea there is no result of REA to read. Nothing is cleaned, and there is no clean copy.");
  saveLedger(ledgerPath, ledger);
  return rep;
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const opt = (n: string) => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
  const target = args[0];
  const work = opt("--work");
  if (!target || target.startsWith("--") || !work) {
    console.error('usage: bun run.ts <target> --work <dir> [--rea "rea ... {target}"] [--coverage] [--runtime-guard]');
    process.exit(64);
  }
  console.log(JSON.stringify(run(target, { work, rea: opt("--rea"), coverage: args.includes("--coverage"), runtimeGuard: args.includes("--runtime-guard") }), null, 2));
}
