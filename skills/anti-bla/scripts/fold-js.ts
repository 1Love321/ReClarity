#!/usr/bin/env bun
// Fold BLA's opaque seed predicates in a COPY of a JS build, then cut what only they kept alive.
// Pass 1 folds `if`/`?:`/expressions that give one answer for every seed value.
// Pass 2 removes top-level declarations no live code reaches (decoy clusters, keep-alive arrays).
// It never decides from names or text: only from folded predicates and reachability.
import { copyFileSync, cpSync, lstatSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { buildAsar, openAsar, type OpenAsar } from "./lib/asar.ts";
import { findSeeds, kids, opaqueValue, parseJs, SIDECAR_SEAL, walk, type AnyNode, type Seed, type SeedFlag } from "./lib/js.ts";
import { cutDeadText } from "./lib/dead-text.ts";
import { isModule, pruneJs, uses, type PageScript } from "./lib/prune.ts";
import { cutSealChecks } from "./lib/seal.ts";
import { lureCounts } from "./lib/trap.ts";

export interface FoldStats {
  predicatesFolded: number;
  branchesDropped: number;
  declarationsRemoved: number;
  sinkCallsRemoved: number;
  /** BLA shadow-runtime statements cut: decorative init blocks, shadow-heap churn calls, and (inline script) call statements whose result nothing reads. */
  shadowRuntimeRemoved: number;
  /** Cuts of bait text and forged agent turns in code that cannot run (see `lib/dead-text.ts`). */
  deadTextRemoved: number;
  /** Seal checks cut (`lib/seal.ts`): a self-seal digest call or a sidecar check. */
  sealChecksCut: number;
  sourceMapStripped: boolean;
}
/** Bait text or forged agent turns left in code that may run, counted with the scan's detectors. */
export interface LiveText {
  kind: "bait_text" | "agent_directive";
  count: number;
}
export interface FoldResult {
  code: string;
  stats: FoldStats;
  liveText: LiveText[];
}

const literal = (v: string | number | boolean): string => (typeof v === "string" ? JSON.stringify(v) : typeof v === "number" && v < 0 ? `(${v})` : String(v));

/** A read of a seed that holds one fixed number (a BLA 3.5.x digest seed): the number itself. */
function seedRead(n: AnyNode, parent: AnyNode | undefined, fixed: Map<string, number>): string | undefined {
  if (n.type !== "Identifier" || !fixed.has(n.name) || !parent) return undefined;
  const name = parent.type === "VariableDeclarator" ? parent.id : parent.type === "MemberExpression" && !parent.computed ? parent.property : (parent.type === "Property" || parent.type === "PropertyDefinition" || parent.type === "MethodDefinition") && ("shorthand" in parent && parent.shorthand ? true : !parent.computed) ? parent.key : undefined;
  return name === n ? undefined : literal(fixed.get(n.name)!);
}

function foldPass(src: string, seeds: Seed[], stats: FoldStats): string {
  const ast = parseJs(src);
  const fixed = new Map(seeds.filter((s) => s.samples.length === 1).map((s) => [s.name, s.samples[0]!] as const));
  const render = (n: AnyNode, parent?: AnyNode): string => {
    const read = seedRead(n, parent, fixed);
    if (read !== undefined) {
      stats.predicatesFolded++;
      return read;
    }
    if (n.type === "IfStatement") {
      const t = opaqueValue(n.test, seeds);
      if (t) {
        stats.branchesDropped++;
        const live = t.value ? n.consequent : n.alternate;
        return live ? render(live, n) : ";";
      }
    } else if (["BinaryExpression", "LogicalExpression", "UnaryExpression", "ConditionalExpression", "CallExpression"].includes(n.type)) {
      const whole = opaqueValue(n as never, seeds);
      if (whole) {
        stats.predicatesFolded++;
        return literal(whole.value);
      }
      if (n.type === "ConditionalExpression") {
        const t = opaqueValue(n.test, seeds);
        if (t) {
          stats.branchesDropped++;
          return `(${render(t.value ? n.consequent : n.alternate, n)})`;
        }
      }
    }
    let out = "";
    let pos = n.start;
    for (const k of kids(n)) {
      if (k.start < pos) continue; // shorthand properties share one range
      out += src.slice(pos, k.start) + render(k, n);
      pos = k.end;
    }
    return out + src.slice(pos, n.end);
  };
  return src.slice(0, ast.start) + render(ast) + src.slice(ast.end);
}

/**
 * `readView`: fold the copy of a sealed build (self-seal or sidecar seal), where a seed that reads the seal digest folds as in the build without the seal (see `FoldReport.readView`).
 * `page`: the code is an inline classic script of a closed page (`closedPage`), so its top-level names belong to the page.
 * `cutSeal`: also cut the seal checks, so the copy can run.
 */
export function foldJs(src: string, seedFlag: SeedFlag = 1, readView = false, page?: PageScript, cutSeal = false): FoldResult {
  const stats: FoldStats = { predicatesFolded: 0, branchesDropped: 0, declarationsRemoved: 0, sinkCallsRemoved: 0, shadowRuntimeRemoved: 0, deadTextRemoved: 0, sealChecksCut: 0, sourceMapStripped: false };
  const first = parseJs(src);
  const seeds = findSeeds(first, seedFlag, readView, !!page || isModule(first));
  if (!seeds.length && !cutSeal) return { code: src, stats, liveText: [] };
  let code = seeds.length ? foldPass(src, seeds, stats) : src;
  // a dead-text or seal cut can leave a top-level declaration unreached, so prune again until none cuts
  for (let again = true; again; ) {
    const ast = parseJs(code);
    const pruned = pruneJs(code, findSeeds(ast, seedFlag, readView, !!page || isModule(ast)), page);
    code = pruned.code;
    stats.declarationsRemoved += pruned.stats.declarationsRemoved;
    stats.sinkCallsRemoved += pruned.stats.sinkCallsRemoved;
    stats.shadowRuntimeRemoved += pruned.stats.shadowRuntimeRemoved;
    const dead = cutDeadText(code);
    code = dead.code;
    stats.deadTextRemoved += dead.removed;
    // the seal goes after the prune: the seed that reads the seal digest must go first, and the prune after the cut drops the digest and its checks
    const seal = cutSeal ? cutSealChecks(code) : { code, cut: 0 };
    code = seal.code;
    stats.sealChecksCut += seal.cut;
    again = dead.removed > 0 || seal.cut > 0;
  }
  // the embedded map carries the original bait text and no longer matches the folded code
  const map = code.replace(/\n\/\/# sourceMappingURL=data:[^\n]*\s*$/, "\n");
  stats.sourceMapStripped = map !== code;
  code = map;
  parseJs(code); // never emit code that does not parse
  return { code, stats, liveText: lureCounts(code) };
}

const isJs = (p: string) => [".js", ".cjs", ".mjs"].includes(extname(p));
const isHtml = (p: string) => [".html", ".htm"].includes(extname(p).toLowerCase());
const changed = (s: FoldStats): boolean => s.predicatesFolded + s.branchesDropped + s.declarationsRemoved + s.sinkCallsRemoved + s.shadowRuntimeRemoved + s.deadTextRemoved + s.sealChecksCut > 0 || s.sourceMapStripped;

const mergeLive = (l: LiveText[]): LiveText[] => (["bait_text", "agent_directive"] as const).map((kind) => ({ kind, count: l.filter((x) => x.kind === kind).reduce((n, x) => n + x.count, 0) })).filter((x) => x.count > 0);

export interface FoldReport {
  tool: "anti-bla/fold-js";
  files: { path: string; stats: FoldStats }[];
  /** Bait text and forged agent turns that stay in the copy because they sit in code that may run. Dead-code text is cut and counted in `stats.deadTextRemoved`. */
  liveText: (LiveText & { path: string })[];
  /** Files left unfolded, with the reason. */
  notes: string[];
  /** Two or more JS files carry the self-seal check: they hash each other's bytes at run time (BLA 3.2.1 and 3.5.9 samples), so any fold makes the build throw. The fold still runs on the copy, and the copy is a read view for REA: it does not run. A single sealed file folds and still runs (3.2.2 sample). shortcut: counts check text, does not prove the files hash each other. */
  selfSealed: boolean;
  /** A JS file carries BLA's sidecar seal (`--sidecar-entangle`): the entry hashes its sibling files at run time, so the copy throws `integrity binding mismatch` when the cleaning changed one of them. One file is enough, because its seal covers the other files. shortcut: counts the tag and the error text, does not prove that the entry hashes its siblings. */
  sidecarSealed: boolean;
  /** The seal checks are cut in the copy (`lib/seal.ts`): a sealed build was folded with `cutSeal` on. The copy can then run; `decide.ts` proves that by a run. With it off, the sealed copy is a read view. */
  cutSeal: boolean;
  /** True when the folded copy is for reading only: the build is sealed (`selfSealed` or `sidecarSealed`) and a seal check is left in the copy, because `cutSeal` was off or a check is not in a shape that `lib/seal.ts` cuts. Such a copy throws `integrity check failed` (or `integrity binding mismatch` when the cleaning changed a hashed sibling) if run. There a seed that reads the seal digest folds as in the build without the seal (`lib/js.ts` `digestSeedValues`), and where live code reads that seed as a value the copy shows the number it holds in that build. */
  readView: boolean;
}

const SEAL_MARKER = /integrity check failed/;

/** JS files under `src` (a file, folder or ASAR) that carry `seal`: BLA's self-seal check (`SEAL_MARKER`) or its sidecar seal (`SIDECAR_SEAL`). */
function sealedFiles(src: string, seal: RegExp): number {
  if (lstatSync(src).isSymbolicLink()) return 0;
  if (statSync(src).isDirectory()) return readdirSync(src).reduce((n, e) => n + (e === "node_modules" ? 0 : sealedFiles(join(src, e), seal)), 0);
  if (extname(src) === ".asar") {
    let asar: OpenAsar | undefined;
    try {
      asar = openAsar(src);
      return asar.files.filter((f) => !f.node.unpacked && f.node.link === undefined && isJs(f.path) && !f.path.includes("node_modules/") && seal.test(asar!.read(f).toString("utf8"))).length;
    } catch {
      return 0;
    } finally {
      asar?.close();
    }
  }
  return isJs(src) && seal.test(readFileSync(src, "utf8")) ? 1 : 0;
}

function tryFold(label: string, code: string, flag: SeedFlag, rep: FoldReport, page?: PageScript): FoldResult | undefined {
  try {
    return foldJs(code, flag, rep.selfSealed || rep.sidecarSealed, page, rep.cutSeal);
  } catch (e) {
    rep.notes.push(`${label}: not folded, ${e instanceof Error ? e.message : String(e)}`);
    return undefined;
  }
}

const SCRIPT = /(<script\b[^>]*>)([\s\S]*?)(<\/script\s*>)/gi;
const JS_TYPE = /^(|module|text\/javascript|application\/javascript|text\/ecmascript|application\/ecmascript)$/i;
const GLOBAL_OBJECT = new Set(["window", "globalThis", "self", "top", "parent", "frames"]);

/** An inline `<script>` (no `src`) that holds JS. */
const inlineJs = (open: string, body: string): boolean => {
  const type = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(open);
  return !/\bsrc\s*=/i.test(open) && !(type && !JS_TYPE.test((type[1] ?? type[2] ?? type[3] ?? "").trim())) && !!body.trim();
};

/**
 * The inline classic scripts of a page share their top-level names with all the other code of the page, so ReClarity
 * cuts in them only when that code is known: it parses every other inline script and holds the names they use as roots,
 * and the page has no code that reaches a name without spelling it: a `<script src>`, an `on*=` handler, a `javascript:`
 * URL, `eval`, `Function`, `with`, or a computed member of the global object (`window[name]`).
 * Returns the `PageScript` of an inline classic script (`undefined` for a module), or `undefined` for a page that is not closed.
 * shortcut: tags, handlers and URLs are found by text, and an alias of the global object is not followed; use an HTML parser and a data flow when a page needs them.
 */
function closedPage(html: string, label: string, rep: FoldReport): ((i: number) => PageScript | undefined) | undefined {
  const scripts: { body: string; module: boolean; names: string[] }[] = [];
  const open: string[] = [];
  let rest = "";
  let last = 0;
  for (const m of html.matchAll(SCRIPT)) {
    const [tag, at, body] = m as unknown as [string, string, string];
    const from = m.index ?? 0;
    rest += html.slice(last, from) + (inlineJs(at, body) ? "" : tag);
    last = from + tag.length;
    if (!inlineJs(at, body)) continue;
    try {
      const ast = parseJs(body);
      const names = uses(ast);
      let dynamic = names.includes("eval") || names.includes("Function");
      let computed = false;
      // `window.f` reaches a top-level `f`: it is a use of the name
      walk(ast, (n) => {
        if (n.type === "WithStatement") dynamic = true;
        else if (n.type === "MemberExpression" && n.object.type === "Identifier" && GLOBAL_OBJECT.has(n.object.name)) {
          if (n.computed) computed = true;
          else if (n.property.type === "Identifier") {
            names.push(n.property.name);
            dynamic ||= ["eval", "Function"].includes(n.property.name);
          }
        }
      });
      open.push(...(computed ? ["a script that reads the global object by a computed name"] : []), ...(dynamic ? ["a script that uses eval, Function or with"] : []));
      scripts.push({ body, module: isModule(ast), names });
    } catch {
      open.push("a script that is not parseable as JS");
      scripts.push({ body, module: true, names: [] });
    }
  }
  rest += html.slice(last);
  if (/<script\b[^>]*\bsrc\s*=/i.test(html)) open.push("a script with src");
  if (/\son[a-z]+\s*=/i.test(rest)) open.push("an inline event handler");
  if (/javascript:/i.test(html)) open.push("a javascript: URL");
  if (open.length) {
    if (scripts.some((s) => !s.module)) rep.notes.push(`${label}: its inline scripts are folded only, their top-level declarations stay: the page has ${open.join(", ")}`);
    return undefined;
  }
  return (i) => {
    if (scripts[i]!.module) return undefined;
    const others = scripts.filter((_, j) => j !== i);
    return { outside: others.flatMap((s) => s.names), rest: rest + others.map((s) => s.body).join("\n") };
  };
}

/**
 * Inline `<script>` bodies (no `src`, JS type) of an HTML page go through foldJs; every other byte stays.
 * A classic inline script is cut only in a closed page (`closedPage`). shortcut: a regex finds the tags, so `<script>` inside an HTML comment is read as a tag; use an HTML parser if that ever matters.
 */
function foldHtml(label: string, html: string, flag: SeedFlag, rep: FoldReport): FoldResult | undefined {
  const page = closedPage(html, label, rep);
  const total: FoldStats = { predicatesFolded: 0, branchesDropped: 0, declarationsRemoved: 0, sinkCallsRemoved: 0, shadowRuntimeRemoved: 0, deadTextRemoved: 0, sealChecksCut: 0, sourceMapStripped: false };
  const live: LiveText[] = [];
  let n = 0;
  const code = html.replace(SCRIPT, (tag, open: string, body: string, close: string) => {
    if (!inlineJs(open, body)) return tag;
    const r = tryFold(`${label}#script${++n}`, body, flag, rep, page?.(n - 1));
    if (!r || !changed(r.stats)) return tag;
    total.predicatesFolded += r.stats.predicatesFolded;
    total.branchesDropped += r.stats.branchesDropped;
    total.declarationsRemoved += r.stats.declarationsRemoved;
    total.sinkCallsRemoved += r.stats.sinkCallsRemoved;
    total.sealChecksCut += r.stats.sealChecksCut;
    total.shadowRuntimeRemoved += r.stats.shadowRuntimeRemoved;
    total.deadTextRemoved += r.stats.deadTextRemoved;
    total.sourceMapStripped ||= r.stats.sourceMapStripped;
    live.push(...r.liveText);
    return open + r.code + close;
  });
  return changed(total) ? { code, stats: total, liveText: mergeLive(live) } : undefined;
}

/** Fold one source file by kind: JS as a whole, HTML by its inline scripts. */
function foldSource(label: string, path: string, text: string, flag: SeedFlag, rep: FoldReport): FoldResult | undefined {
  return isHtml(path) ? foldHtml(label, text, flag, rep) : tryFold(label, text, flag, rep);
}

function foldTree(src: string, dst: string, flag: SeedFlag, rep: FoldReport): void {
  if (statSync(src).isDirectory()) {
    mkdirSync(dst, { recursive: true });
    for (const e of readdirSync(src)) {
      const p = join(src, e);
      if (e === "node_modules") {
        cpSync(p, join(dst, e), {
          recursive: true,
          filter: (s) => {
            const link = lstatSync(s).isSymbolicLink();
            if (link) rep.notes.push(`${s}: symlink skipped`);
            return !link;
          },
        });
      } else if (lstatSync(p).isSymbolicLink()) rep.notes.push(`${p}: symlink skipped`);
      else foldTree(p, join(dst, e), flag, rep);
    }
    return;
  }
  mkdirSync(dirname(dst), { recursive: true });
  if (extname(src) === ".asar") {
    let asar: OpenAsar | undefined;
    const folded: FoldReport["files"] = [];
    const live: FoldReport["liveText"] = [];
    try {
      asar = openAsar(src);
      const entries = asar.files.map((f) => {
        const data = f.node.unpacked || f.node.link !== undefined ? undefined : asar!.read(f);
        if (!data || !(isJs(f.path) || isHtml(f.path)) || f.path.includes("node_modules/")) return { path: f.path, node: f.node, data };
        const r = foldSource(`${src}!${f.path}`, f.path, data.toString("utf8"), flag, rep);
        if (!r || !changed(r.stats)) return { path: f.path, node: f.node, data };
        folded.push({ path: `${src}!${f.path}`, stats: r.stats });
        live.push(...r.liveText.map((t) => ({ path: `${src}!${f.path}`, ...t })));
        const { integrity: _stale, ...node } = f.node as typeof f.node & { integrity?: unknown };
        return { path: f.path, node, data: Buffer.from(r.code) };
      });
      writeFileSync(dst, buildAsar(entries));
      rep.files.push(...folded);
      rep.liveText.push(...live);
    } catch (e) {
      rep.notes.push(`${src}: archive not folded, ${e instanceof Error ? e.message : String(e)}`);
      copyFileSync(src, dst);
    } finally {
      asar?.close();
    }
  } else if (isJs(src) || isHtml(src)) {
    const text = readFileSync(src, "utf8");
    const r = foldSource(src, src, text, flag, rep);
    writeFileSync(dst, r?.code ?? text);
    if (r && changed(r.stats)) {
      rep.files.push({ path: src, stats: r.stats });
      rep.liveText.push(...r.liveText.map((t) => ({ path: src, ...t })));
    }
  } else copyFileSync(src, dst);
}

/** `cutSeal`: cut the seal checks of a sealed build, so the copy can run. Off: a sealed build gives a read view that does not run. */
export function foldPath(src: string, dst: string, flag: SeedFlag = 1, cutSeal = true): FoldReport {
  const rep: FoldReport = { tool: "anti-bla/fold-js", files: [], liveText: [], notes: [], selfSealed: false, sidecarSealed: false, cutSeal: false, readView: false };
  rep.selfSealed = sealedFiles(src, SEAL_MARKER) >= 2;
  rep.sidecarSealed = sealedFiles(src, SIDECAR_SEAL) >= 1;
  const sealed = rep.selfSealed || rep.sidecarSealed;
  rep.cutSeal = sealed && cutSeal;
  foldTree(src, dst, flag, rep);
  // a check that the cut did not reach stays in the copy: the copy cannot run
  rep.readView = sealed && (!rep.cutSeal || sealedFiles(dst, SEAL_MARKER) + sealedFiles(dst, SIDECAR_SEAL) > 0);
  const kind = rep.selfSealed ? "self-sealed build" : "sidecar seal";
  const hashes = rep.selfSealed ? "the seal hashes the file bytes at run time" : "the entry file hashes its sibling files at run time";
  if (rep.readView) rep.notes.push(`${src}: ${kind}. The copy is a read view: it is folded for REA to read, and it does not run (${hashes}).`);
  else if (rep.cutSeal) rep.notes.push(`${src}: ${kind}. The seal checks are cut in the copy (${hashes}), so the copy can run.`);
  return rep;
}

if (import.meta.main) {
  const [src, dst, flag = "1"] = process.argv.slice(2);
  if (!src || !dst) {
    console.error("usage: bun fold-js.ts <file|dir|app.asar> <out> [0|1|either]   (seed flag, default 1)");
    process.exit(64);
  }
  console.log(JSON.stringify(foldPath(src, dst, flag === "either" ? "either" : flag === "0" ? 0 : 1), null, 2));
}
