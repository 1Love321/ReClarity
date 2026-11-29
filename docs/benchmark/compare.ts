#!/usr/bin/env bun
// Compares a new bench-lasik.ts result with the latest recorded one (the newest `date` in results/).
// Fails (exit 1) when a JS seed or release file that ReClarity got right in the recorded run is not right now,
// or when the new run has a REA status on the clean copy (bench-lasik.ts --rea) that is worse than the recorded one.
// A new run without a REA status is not a failure. Both runs are read at their highest BLA version.
//   bun docs/benchmark/compare.ts <new.json> [--results docs/benchmark/results]
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

interface Cell {
  arm: string;
  behaviour: string;
}
export interface Result {
  date: string;
  versions: Record<string, { js: Record<string, Cell[]>; release: Record<string, Cell[]>; rea?: { status: string } }>;
}

const REA_RANK: Record<string, number> = { failed: 0, limit: 1, ok: 2 };
const newer = (a: string, b: string) => {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < Math.max(x!.length, y!.length); i++) if ((x![i] ?? 0) !== (y![i] ?? 0)) return (x![i] ?? 0) - (y![i] ?? 0);
  return 0;
};
export const newest = (r: Result): string => Object.keys(r.versions).sort(newer).at(-1)!;

/** Keys of the cells where ReClarity's copy gives the unhardened output. */
function correct(r: Result): Set<string> {
  const v = r.versions[newest(r)]!;
  const keys = (kind: "js" | "release") => Object.entries(v[kind]).filter(([, cells]) => cells.some((c) => c.arm === "reclarity" && c.behaviour === "equal")).map(([k]) => `${kind}:${k}`);
  return new Set([...keys("js"), ...keys("release")]);
}

/** Reasons the new result is worse than the recorded one; empty when it is not. A new run without a REA status never fails on REA. */
export function regressions(recorded: Result, now: Result): string[] {
  const [was, is] = [correct(recorded), correct(now)];
  const out = [...was].filter((k) => !is.has(k)).map((k) => `lost a correct answer: ${k}`);
  const [a, b] = [recorded.versions[newest(recorded)]!.rea?.status, now.versions[newest(now)]!.rea?.status];
  if (a && b && REA_RANK[b]! < REA_RANK[a]!) out.push(`REA status on the clean copy: ${a} -> ${b}`);
  return out;
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const dir = args.includes("--results") ? args[args.indexOf("--results") + 1]! : join(import.meta.dir, "results");
  const read = (f: string) => JSON.parse(readFileSync(f, "utf8")) as Result;
  const recorded = readdirSync(dir).filter((f) => f.endsWith(".json")).map((f) => read(join(dir, f))).sort((p, q) => p.date.localeCompare(q.date)).at(-1)!;
  const now = read(args[0]!);
  const bad = regressions(recorded, now);
  console.log(`recorded: BLA ${newest(recorded)} (${recorded.date}); now: BLA ${newest(now)} (${now.date})`);
  console.log(bad.length ? bad.join("\n") : "no regression");
  if (!now.versions[newest(now)]!.rea) console.log("REA status on the clean copy: not measured in this run");
  process.exit(bad.length ? 1 : 0);
}
