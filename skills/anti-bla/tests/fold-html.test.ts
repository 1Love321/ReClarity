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
    expect(rep.notes).toEqual([]);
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
