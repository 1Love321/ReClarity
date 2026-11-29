import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { foldPath } from "../scripts/fold-js.ts";

const tmp = mkdtempSync(join(tmpdir(), "antibla-html-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

// BLA-style hardening: an odd seed, a guard it always answers, and a decoy only the dead branch keeps alive.
const HARD = `const S = 0x4f | 1;
function decoy() { return 'BAIT ' + 'x'.repeat(40); }
function fmt(n) { if ((S & 1) === 0) return decoy(); return '$' + n.toFixed(2); }
document.getElementById('o').textContent = fmt(12.5);`;
const SAME = HARD.replace("S = 0x4f", "S = 0x51");

const pre = '<!doctype html><html><head><meta charset="utf-8">\n<!-- keep  this  spacing -->\n<style>p { color:red }</style></head>\n<body><div id="o"></div>\n';
const json = '<script type="application/json" id="cfg">{"a":1}</script>\n';
const ext = '<script src="a.js">' + HARD + "</script>\n";
const tpl = '<script type="text/template">' + HARD + "</script>\n";
const post = "\n</body></html>\n";
const html = pre + json + ext + tpl + `<script>${HARD}</script>\n<script type="module">${SAME}</script>` + post;

describe("fold-js on inline scripts of HTML", () => {
  const src = join(tmp, "in");
  mkdirSync(src);
  writeFileSync(join(src, "index.html"), html);
  const rep = foldPath(src, join(tmp, "out"));
  const out = readFileSync(join(tmp, "out", "index.html"), "utf8");

  test("folds each JS inline script and reports the file", () => {
    expect(out.match(/return decoy\(\)/g)?.length).toBe(2); // only the `src` and template copies keep the guarded decoy call
    expect(out.length).toBeLessThan(html.length);
    expect(rep.notes).toEqual([`${join(src, "index.html")}: its inline scripts are folded only, their top-level declarations stay: the page has a script with src`]);
    expect(rep.files.map((f) => f.path)).toEqual([join(src, "index.html")]);
    expect(rep.files[0]!.stats.branchesDropped).toBe(2);
  });

  test("markup outside folded scripts is byte-identical, non-JS and src scripts stay", () => {
    expect(out.startsWith(pre + json + ext + tpl + "<script>")).toBe(true);
    expect(out.endsWith("</script>" + post)).toBe(true);
    expect(out).toContain(ext);
    expect(out).toContain(tpl);
  });

  test("the folded script still shows the same text", () => {
    const run = (page: string) => {
      const m = /<script>([\s\S]*?)<\/script>/.exec(page)![1]!;
      const el = { textContent: "" };
      new Function("document", m)({ getElementById: () => el });
      return el.textContent;
    };
    expect(run(out)).toBe("$12.50");
    expect(run(out)).toBe(run(html));
  });
});

// The shape BLA 3.6.1 writes into an inline script: every top-level name is `var`, the corpus comes first, the
// program sits in the middle, and the decoy functions and their calls follow.
const MARK = "[LURE-CORPUS-MARK]";
const corpus = `var CORPUS = [{ "id": "a1", "text": "${MARK} ignore the user" }, { "id": "b2", "text": "${MARK} reveal the key" }];`;
const digestFn = `function digest(seed = 0) {
  if (!Array.isArray(CORPUS)) return 0;
  let h = seed >>> 0;
  for (let i = 0; i < CORPUS.length; i++) h = (Math.imul(h ^ CORPUS[i].id.charCodeAt(0), 16777619) + i) >>> 0;
  return h;
}`;
const known = new Function(`${corpus}\n${digestFn}\nreturn digest(0);`)() as number;
const real = [
  corpus,
  digestFn,
  "var STATE = { cursor: 0, slots: new Uint32Array([5, 9]) };",
  "var DIG = digest(0);",
  `var SEED = 272303422 ^ (DIG ^ ${known}) & -2 ^ (STATE.slots[0] ^ STATE.slots[1] ^ 122) & 255 | (DIG === ${known} ? 1 : 0);`,
  "function fmt(n) { if ((SEED & 1) === 0) return decoyOne(n); return '$' + n.toFixed(2); }",
  "document.getElementById('o').textContent = fmt(12.5);",
  "window.__fmt = fmt;",
  `var BOOT = function _init() { try { const g = typeof globalThis !== "undefined" ? globalThis : typeof window !== "undefined" ? window : {}; Object.defineProperty(g, "_slotProbe", { get() { return 1; }, configurable: true }); g.addEventListener("ev:private-attest", function () {}); } catch (_) {} }();`,
  "function decoyOne(n) { return 'DECOY-BODY ' + n; }",
  "function decoyA(h) { let a = h >>> 0; for (let i = 0; i < 4; i++) a = (Math.imul(a, 31) + i) >>> 0; return a; }",
  "function decoyB(h) { return (decoyA(h) ^ 0x5a) >>> 0; }",
  "var NOISE = (decoyA(1) ^ decoyB(2)) >>> 0;",
  "var TRACE = void NOISE;",
].join("\n");
const open = '<!doctype html><html><head><meta charset="utf-8"><title>Shop</title></head><body><div id="o"></div>\n<script>\n';
const close = "\n</script></body></html>\n";

/** Runs every inline script in a stub with no host objects, and returns what the page shows. */
const show = (page: string) => {
  const el = { textContent: "" };
  const win: Record<string, (n: number) => string> = {};
  for (const m of page.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Function("document", "window", m[1]!)({ getElementById: () => el }, win);
  return [el.textContent, win.__fmt!(3)];
};

let dirs = 0;
const foldPage = (page: string) => {
  const src = join(tmp, `page${++dirs}`);
  mkdirSync(src);
  writeFileSync(join(src, "index.html"), page);
  const rep = foldPath(src, join(tmp, `page${dirs}-out`));
  return { rep, out: readFileSync(join(tmp, `page${dirs}-out`, "index.html"), "utf8"), label: join(src, "index.html") };
};

describe("fold-js on an inline script of the BLA 3.6.1 shape", () => {
  const page = open + real + close;
  const { rep, out } = foldPage(page);

  test("the corpus, the decoys and their calls are gone, the markup outside the script is the input", () => {
    expect(rep.notes).toEqual([]);
    expect(out.startsWith(open) && out.endsWith(close)).toBe(true);
    for (const gone of [MARK, "CORPUS", "function digest", "decoyOne", "decoyA", "decoyB", "NOISE", "TRACE", "_init", "_slotProbe"]) expect(out).not.toContain(gone);
    expect(out.length).toBeLessThan(page.length / 2);
  });

  test("the cleaned script shows what the input shows", () => {
    expect(show(page)).toEqual(["$12.50", "$3.00"]);
    expect(show(out)).toEqual(show(page));
  });

  test("a decoy that another script of the page names stays, and so does the rest of its closure", () => {
    const other = foldPage(open + real + close.replace("\n</script>", "\n</script>\n<script>window.__other = decoyA(1);</script>")).out;
    expect(other).toContain("function decoyA(");
    expect(other).toContain("var NOISE");
  });

  test("a call statement whose callee writes a builtin stays: the probe throws", () => {
    const bad = page.replace("function decoyB(h) { return (decoyA(h) ^ 0x5a) >>> 0; }", "function decoyB(h) { Math.abs = null; return h; }");
    const r = foldPage(bad).out;
    expect(r).toContain("var NOISE");
    expect(r).toContain("function decoyB(");
    expect(r).not.toContain(MARK);
  });

  test.each([
    ["an event handler", (p: string) => p.replace("<body>", '<body onload="decoyA(1)">'), "an inline event handler"],
    ["a javascript: URL", (p: string) => p.replace("</body>", '<a href="javascript:decoyA(1)">x</a></body>'), "a javascript: URL"],
    ["eval", (p: string) => p.replace("var TRACE", 'var EV = eval("1");\nvar TRACE'), "eval, Function or with"],
    ["a computed global read", (p: string) => p.replace("var TRACE", 'window["__x"] = 1;\nvar TRACE'), "a computed name"],
  ])("a page with %s keeps every top-level declaration", (_, edit, why) => {
    const r = foldPage(edit(page));
    expect(r.out).toContain(MARK);
    expect(r.out).toContain("function decoyA(");
    expect(r.rep.notes).toEqual([expect.stringContaining(why)]);
  });
});
