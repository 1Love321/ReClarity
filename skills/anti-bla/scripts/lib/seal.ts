// BLA's seal checks, cut from one JS file (BLA 3.6.1 `--self-seal` and `--sidecar-entangle`, read in the samples of issue #86).
//   self-seal   `function measureIntegrityX() { ... hash the file bytes, throw new Error("integrity check failed") ... return digest }`
//               one or two such functions per file, called once in `var D = (measureA() ^ measureB()) >>> 0;` (the seal digest, read only by seeds)
//   sidecar     `(function () { ... hash the sibling files, throw new Error("integrity binding mismatch") ... })();` (its result is not used)
// The cut only removes the call. What the program computes stays as it was; `decide.ts` proves that by a run, and a copy that fails the proof stays a read view.
import { parseJs, walk, type AnyNode } from "./js.ts";

const SELF = "integrity check failed";
const SIDECAR = "integrity binding mismatch";
const DIGEST_NODES: Record<string, true> = { BinaryExpression: true, UnaryExpression: true, CallExpression: true, Identifier: true, Literal: true };

/** The function hashes bytes (`.digest(`) and throws `new Error(text)`: the shape of a seal check. */
function throwsSeal(fn: AnyNode, text: string): boolean {
  let throws = false;
  let hashes = false;
  walk(fn, (n) => {
    if (n.type === "ThrowStatement" && n.argument.type === "NewExpression" && n.argument.arguments[0]?.type === "Literal" && n.argument.arguments[0].value === text) throws = true;
    if (n.type === "CallExpression" && n.callee.type === "MemberExpression" && !n.callee.computed && n.callee.property.type === "Identifier" && n.callee.property.name === "digest") hashes = true;
  });
  return throws && hashes;
}

/** An expression of only operators, literals and calls (no arguments) to the seal checks `checks`: the seal digest. */
function digestOf(init: AnyNode, checks: Set<string>): boolean {
  let calls = 0;
  let ok = true;
  walk(init, (n) => {
    if (!DIGEST_NODES[n.type]) ok = false;
    if (n.type === "CallExpression") {
      if (n.callee.type === "Identifier" && checks.has(n.callee.name) && n.arguments.length === 0) calls++;
      else ok = false;
    }
  });
  return ok && calls > 0;
}

/**
 * Cut the seal checks of `code`: a top-level `var D = <seal digest>` gets the init `0` (the value a read view gives the digest, see `lib/js.ts`), and a top-level sidecar check is replaced by `;`.
 * `cut` counts them. The functions that only the digest called, and `D` when nothing reads it, go with the next prune. shortcut: only these two shapes count; a seal check called any other way stays and keeps the copy a read view.
 */
export function cutSealChecks(code: string): { code: string; cut: number } {
  const ast = parseJs(code);
  const checks = new Set(ast.body.flatMap((st) => (st.type === "FunctionDeclaration" && st.id && st.params.length === 0 && throwsSeal(st, SELF) ? [st.id.name] : [])));
  const edits: [number, number, string][] = [];
  for (const st of ast.body) {
    const init = st.type === "VariableDeclaration" && st.declarations.length === 1 ? st.declarations[0]!.init : undefined;
    const e = st.type === "ExpressionStatement" ? st.expression : undefined;
    if (init && checks.size && digestOf(init, checks)) edits.push([init.start, init.end, "0"]);
    else if (e?.type === "CallExpression" && e.callee.type === "FunctionExpression" && e.callee.params.length === 0 && e.arguments.length === 0 && throwsSeal(e.callee, SIDECAR)) edits.push([st.start, st.end, ";"]);
  }
  let out = code;
  for (const [start, end, text] of edits.reverse()) out = out.slice(0, start) + text + out.slice(end);
  return { code: out, cut: edits.length };
}
