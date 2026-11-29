// Cut BLA's bait text and forged agent turns where they sit only in code that cannot run.
// Detector: the scan's own (`LURE` = `BAIT` + `DIRECTIVE`). A cut needs both a hit and a proof of death:
//   - a comment (never runs);
//   - a statement after `return`, `throw`, `break` or `continue` in the same list;
//   - a local function, or a local `var`/`let`/`const` with a pure initializer, that no identifier names.
// Text anywhere else is code that may run: it stays, and the caller reports it.
import type { Comment } from "acorn";
import { parseJs, walk, type AnyNode } from "./js.ts";
import { pure, uses } from "./prune.ts";
import { LURE } from "./trap.ts";

type Cut = [start: number, end: number, replacement: string];

const FN = new Set(["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"]);
const TERMINATOR = new Set(["ReturnStatement", "ThrowStatement", "BreakStatement", "ContinueStatement"]);
/** Dead statements a cut may take whole: no declaration at their own level. */
const CUTTABLE = new Set(["ExpressionStatement", "IfStatement", "BlockStatement", "ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement", "DoWhileStatement", "TryStatement", "SwitchStatement"]);

/** A `var` or function declaration inside still binds its name for the whole function, so a cut could change what that name reads. */
function hoists(st: AnyNode): boolean {
  let found = false;
  walk(st, (n) => {
    if (n.type === "VariableDeclaration" && n.kind === "var") found = true;
    if (FN.has(n.type)) {
      found ||= n.type === "FunctionDeclaration";
      return false;
    }
  });
  return found;
}

const statementList = (n: AnyNode): AnyNode[] | undefined => (n.type === "Program" || n.type === "BlockStatement" || n.type === "StaticBlock" ? n.body : n.type === "SwitchCase" ? n.consequent : undefined);

const countUses = (n: AnyNode): Map<string, number> => {
  const m = new Map<string, number>();
  for (const u of uses(n)) m.set(u, (m.get(u) ?? 0) + 1);
  return m;
};

function deadCuts(code: string): Cut[] {
  const comments: Comment[] = [];
  const ast = parseJs(code, comments);
  const hit = (a: number, b: number) => LURE.test(code.slice(a, b));
  const cuts: Cut[] = [];
  for (const c of comments) if (hit(c.start, c.end)) cuts.push([c.start, c.end, c.type === "Block" && code.slice(c.start, c.end).includes("\n") ? "\n" : c.type === "Block" ? " " : ""]);

  const total = countUses(ast);
  let dynamic = total.has("eval") || total.has("Function");
  walk(ast, (n) => {
    if (n.type === "WithStatement") dynamic = true;
    const list = statementList(n);
    const end = list?.findIndex((st) => TERMINATOR.has(st.type)) ?? -1;
    if (list && end >= 0) {
      for (const st of list.slice(end + 1)) if (CUTTABLE.has(st.type) && !hoists(st) && hit(st.start, st.end)) cuts.push([st.start, st.end, ";"]);
    }
  });
  if (!dynamic) {
    walk(ast, (n) => {
      if (n.type !== "FunctionDeclaration" && n.type !== "FunctionExpression" && n.type !== "ArrowFunctionExpression") return;
      if (n.body.type !== "BlockStatement") return;
      for (const st of n.body.body) {
        const one = st.type === "VariableDeclaration" && st.declarations.length === 1 ? st.declarations[0]! : undefined;
        const name = st.type === "FunctionDeclaration" ? st.id?.name : one && one.id.type === "Identifier" && pure(one.init) ? one.id.name : undefined;
        if (name === undefined || !hit(st.start, st.end)) continue;
        // every identifier of that name in the file, outside this statement, would be a use
        if ((total.get(name) ?? 0) === (countUses(st).get(name) ?? 0)) cuts.push([st.start, st.end, ";"]);
      }
    });
  }
  // outermost cut only: a cut inside another is gone with it
  cuts.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const out: Cut[] = [];
  let last = 0;
  for (const c of cuts) {
    if (c[0] < last) continue;
    out.push(c);
    last = c[1];
  }
  return out;
}

/** `src` without the dead lure text, and how many cuts it took. Repeats until no cut is left: a cut can leave another declaration unused. */
export function cutDeadText(src: string): { code: string; removed: number } {
  let code = src;
  let removed = 0;
  for (;;) {
    const cuts = deadCuts(code);
    if (!cuts.length) return { code, removed };
    let next = code;
    for (const [s, e, r] of [...cuts].reverse()) next = next.slice(0, s) + r + next.slice(e);
    try {
      parseJs(next);
    } catch {
      return { code, removed }; // never emit code that does not parse
    }
    code = next;
    removed += cuts.length;
  }
}
