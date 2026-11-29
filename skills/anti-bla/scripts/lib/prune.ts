// Reachability pruning for top-level declarations of one JS file, or of an inline classic script of a page (`PageScript`).
// Roots are every statement that is not a plain declaration. A declaration is removed only when no
// root reaches it. Sink calls (a call whose only effect is mutating private state nobody else reads)
// and BLA's shadow runtime (decorative init blocks, shadow-heap churn calls and call statements whose
// result nothing reads, see `shadowCuts` and `unusedCalls`) are removed first, so the state and the
// functions become unreachable too.
import { runInNewContext } from "node:vm";
import { kids, parseJs, patternNames, reboundNames, walk, type AnyNode, type Program, type Seed } from "./js.ts";

export interface PruneStats {
  declarationsRemoved: number;
  sinkCallsRemoved: number;
  shadowRuntimeRemoved: number;
}

/**
 * An inline classic script of an HTML page (`foldHtml` in `fold-js.ts`). Its top-level names are page globals:
 * `outside` are the names that the other scripts of the page use, and `rest` is the page without this script.
 */
export interface PageScript {
  outside: string[];
  rest: string;
}

/** Identifier uses that read or write a binding; property names and labels are not uses. */
export function uses(n: AnyNode, out: string[] = []): string[] {
  switch (n.type) {
    case "Identifier":
      out.push(n.name);
      return out;
    case "MemberExpression":
      uses(n.object, out);
      if (n.computed) uses(n.property, out);
      return out;
    case "Property":
    case "MethodDefinition":
    case "PropertyDefinition":
      if (n.computed) uses(n.key, out);
      if (n.value) uses(n.value, out);
      return out;
    case "BreakStatement":
    case "ContinueStatement":
      return out;
    case "LabeledStatement":
      return uses(n.body, out);
    default:
      for (const k of kids(n)) uses(k, out);
      return out;
  }
}

function declaredIn(fn: AnyNode): Set<string> {
  const names = new Set<string>();
  const bind = (p: AnyNode) => {
    const out: string[] = [];
    patternNames(p, out);
    out.forEach((x) => names.add(x));
  };
  walk(fn, (n) => {
    if (n.type === "VariableDeclarator") bind(n.id);
    else if (n.type === "FunctionDeclaration" || n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression") n.params.forEach(bind);
    else if (n.type === "CatchClause" && n.param) bind(n.param);
  });
  return names;
}

/** Initializers that cannot have effects, so an unreferenced declaration may go. */
export function pure(n: AnyNode | null | undefined): boolean {
  if (!n) return true;
  switch (n.type) {
    case "Literal":
    case "Identifier":
    case "FunctionExpression":
    case "ArrowFunctionExpression":
      return true;
    case "ArrayExpression":
      return n.elements.every((e) => e !== null && e.type !== "SpreadElement" && pure(e));
    case "ObjectExpression":
      return n.properties.every((p) => p.type === "Property" && !p.computed && pure(p.value));
    case "UnaryExpression":
      return pure(n.argument);
    case "BinaryExpression":
      return n.left.type !== "PrivateIdentifier" && pure(n.left) && pure(n.right);
    case "NewExpression":
      return n.callee.type === "Identifier" && ["Array", "Map", "Set"].includes(n.callee.name) && n.arguments.every((a) => a.type !== "SpreadElement" && pure(a));
    case "CallExpression": {
      const c = n.callee;
      if (c.type !== "MemberExpression" || c.computed || c.property.type !== "Identifier") return false;
      const okArgs = n.arguments.every((a) => a.type !== "SpreadElement" && pure(a));
      // Object.freeze(pure) and pure.fill(pure): no effect beyond the new value
      return okArgs && ((c.object.type === "Identifier" && c.object.name === "Object" && c.property.name === "freeze") || (c.property.name === "fill" && pure(c.object as AnyNode)));
    }
    default:
      return false;
  }
}

const SAFE_GLOBALS = new Set(["Math", "Number", "String", "Array", "Object", "parseInt", "parseFloat", "undefined", "NaN", "Infinity"]);

/** Initializer that reads only its own locals and plain builtins: building it has no outside effect. */
export function selfContained(n: AnyNode | null | undefined): boolean {
  if (!n) return true;
  const local = declaredIn(n);
  let ok = true;
  walk(n, (x) => {
    if (x.type === "ThisExpression" || x.type === "AwaitExpression" || x.type === "YieldExpression" || x.type === "ImportExpression") ok = false;
  });
  return ok && uses(n).every((u) => local.has(u) || SAFE_GLOBALS.has(u));
}

interface Decl {
  name: string; // "" for keep-alive statements
  /** A statement that only sets `.name` of this function: it goes when the function goes. */
  boundTo?: string;
  node: AnyNode;
  uses: string[];
  isFn: boolean;
  isState: boolean;
}

/** `Object.defineProperty(F, "name", { value: "lit", configurable: true })`: the function it names, if so. */
function nameBinding(st: AnyNode): string | undefined {
  if (st.type !== "ExpressionStatement" || st.expression.type !== "CallExpression") return undefined;
  const { callee: c, arguments: [f, key, desc] } = st.expression;
  if (c.type !== "MemberExpression" || c.computed || c.object.type !== "Identifier" || c.object.name !== "Object" || c.property.type !== "Identifier" || c.property.name !== "defineProperty") return undefined;
  if (f?.type !== "Identifier" || key?.type !== "Literal" || key.value !== "name" || desc?.type !== "ObjectExpression" || st.expression.arguments.length !== 3) return undefined;
  const lit = (v: AnyNode) => v.type === "Literal" && (typeof v.value === "string" || typeof v.value === "boolean");
  return desc.properties.every((p) => p.type === "Property" && !p.computed && p.key.type === "Identifier" && ["value", "configurable"].includes(p.key.name) && lit(p.value)) ? f.name : undefined;
}

export const isKeepAlive = (st: AnyNode): boolean =>
  st.type === "ExpressionStatement" &&
  st.expression.type === "UnaryExpression" &&
  st.expression.operator === "void" &&
  (st.expression.argument.type === "Identifier" || (st.expression.argument.type === "ArrayExpression" && st.expression.argument.elements.every((e) => e?.type === "Identifier")));

function classify(ast: Program, seedNames: string[]): { decls: Decl[]; roots: AnyNode[] } {
  const decls: Decl[] = [];
  const roots: AnyNode[] = [];
  const rebound = reboundNames(ast);
  const fnNames = new Set(ast.body.flatMap((st) => (st.type === "FunctionDeclaration" && st.id && !rebound.has(st.id.name) ? [st.id.name] : [])));
  for (const st of ast.body) {
    const one = st.type === "VariableDeclaration" && st.declarations.length === 1 ? st.declarations[0]! : undefined;
    if (isKeepAlive(st)) decls.push({ name: "", node: st, uses: [], isFn: false, isState: false });
    else if (nameBinding(st) && fnNames.has(nameBinding(st)!)) decls.push({ name: "", boundTo: nameBinding(st), node: st, uses: [], isFn: false, isState: false });
    else if (st.type === "FunctionDeclaration" && st.id) decls.push({ name: st.id.name, node: st, uses: uses(st), isFn: true, isState: false });
    else if (st.type === "ClassDeclaration" && st.id) decls.push({ name: st.id.name, node: st, uses: uses(st), isFn: false, isState: false });
    else if (one && one.id.type === "Identifier" && seedNames.includes(one.id.name)) decls.push({ name: one.id.name, node: st, uses: uses(st), isFn: false, isState: false });
    else if (one && one.id.type === "Identifier" && (pure(one.init) || selfContained(one.init))) decls.push({ name: one.id.name, node: st, uses: uses(st), isFn: false, isState: true });
    else roots.push(st);
  }
  return { decls, roots };
}

/** Statement bodies where a sink call can be dropped without leaving an empty `if (x) ;`. */
function bodies(ast: AnyNode): AnyNode[][] {
  const out: AnyNode[][] = [];
  walk(ast, (n) => {
    if (n.type === "Program" || n.type === "BlockStatement" || n.type === "StaticBlock") out.push(n.body);
    else if (n.type === "SwitchCase") out.push(n.consequent);
  });
  return out;
}

function sinkCall(st: AnyNode): string | undefined {
  if (st.type !== "ExpressionStatement" || st.expression.type !== "CallExpression") return undefined;
  const { callee, arguments: args } = st.expression;
  return callee.type === "Identifier" && args.every((a) => a.type === "Literal") ? callee.name : undefined;
}

/**
 * Greatest set of functions F such that: F touches only its own locals, other sinks and private
 * state; its body has no `this`, `throw`, loop, member access, or call to anything but another
 * sink; F is not part of a call cycle (so it cannot throw or hang by its own code); that state
 * is used by sinks only; and every use of F outside the set is a droppable call statement (so
 * dropping all of them leaves F unreachable).
 */
function findSinks(decls: Decl[], roots: AnyNode[], rebound: Set<string>, other: string[]): Set<string> {
  const fns = new Set(decls.filter((d) => d.isFn && !rebound.has(d.name)).map((d) => d.name));
  const states = new Set(decls.filter((d) => d.isState && !rebound.has(d.name)).map((d) => d.name));
  const declOf = new Map(decls.map((d) => [d.name, d]));
  const callees = (name: string): string[] => {
    const d = declOf.get(name);
    if (d?.node.type !== "FunctionDeclaration") return [];
    const local = declaredIn(d.node);
    const out: string[] = [];
    walk(d.node.body, (x) => {
      if ((x.type === "CallExpression" || x.type === "NewExpression") && x.callee.type === "Identifier" && fns.has(x.callee.name) && !local.has(x.callee.name)) out.push(x.callee.name);
    });
    return out;
  };
  const inCycle = (name: string) => {
    const seen = new Set<string>();
    for (let stack = [name]; stack.length; ) {
      for (const u of callees(stack.pop()!)) {
        if (u === name) return true;
        if (!seen.has(u)) {
          seen.add(u);
          stack.push(u);
        }
      }
    }
    return false;
  };
  const callsTo = (node: AnyNode, name: string) => (sinkCall(node) === name ? 1 : 0) + bodies(node).flat().filter((st) => sinkCall(st) === name).length;
  for (let changed = true; changed; ) {
    changed = false;
    const outside = [...decls.filter((d) => !fns.has(d.name)).map((d) => ({ name: d.name, node: d.node, u: d.uses })), ...roots.map((r) => ({ name: "", node: r, u: uses(r) }))];
    for (const d of decls.filter((x) => fns.has(x.name))) {
      const local = declaredIn(d.node);
      let unsafe = false;
      walk(d.node, (x) => {
        if (x.type === "ThisExpression" || x.type === "ThrowStatement" || x.type === "MemberExpression" || x.type === "ForStatement" || x.type === "ForInStatement" || x.type === "ForOfStatement" || x.type === "WhileStatement" || x.type === "DoWhileStatement") unsafe = true;
        else if ((x.type === "CallExpression" || x.type === "NewExpression") && x.callee.type === "Identifier" && !fns.has(x.callee.name)) unsafe = true;
      });
      const escapes = unsafe || inCycle(d.name) || d.uses.some((u) => !local.has(u) && !fns.has(u) && !states.has(u) && u !== "Math" && u !== "undefined");
      const used = outside.reduce((n, o) => n + o.u.filter((u) => u === d.name).length, 0) + other.filter((u) => u === d.name).length;
      const dropped = outside.reduce((n, o) => n + callsTo(o.node, d.name), 0);
      if (escapes || used !== dropped) {
        fns.delete(d.name);
        changed = true;
      }
    }
    for (const s of [...states]) {
      if (other.includes(s) || outside.some((o) => o.name !== s && o.u.includes(s))) {
        states.delete(s);
        changed = true;
      }
    }
  }
  return fns;
}

/** Platform methods that only compute a value; `freeze` is checked separately. */
const COMPUTE_ONLY = new Set(["isArray", "join", "includes", "createHash", "createHmac", "update", "digest"]);
const PLATFORM = new Set(["globalThis", "window", "process", "Object", "Array", "Boolean", "undefined"]);

/**
 * BLA's decorative init block: `(function () { try { ... } catch (e) {} })();`, or in an inline script
 * `var X = function () { ... }();` where nothing reads X (`initCall`). No throw leaves the empty catch-all.
 * It writes only its own locals, calls only compute-only platform methods (method names are taken to mean
 * the platform method: the only outside names it reads are platform globals), and its only outside effects
 * are a global property and event listeners whose names appear nowhere else outside the block (`rest`).
 * Its loops count up to a literal or to the length of its own array literal.
 * BLA 3.6.1 also reads the inspector URL in the block. `inline` accepts that read: in an inline script of
 * a browser page `process` is not defined, so that part does not run there.
 * shortcut: the copy of a JS file keeps the block of BLA 3.6.1; issue 59 (lure text in JS files) owns it.
 */
function decorativeInit(call: AnyNode, rest: string, inline: boolean): boolean {
  if (call.type !== "CallExpression" || call.arguments.length) return false;
  const fn = call.callee;
  if (fn.type !== "FunctionExpression" || fn.params.length || fn.async || fn.generator) return false;
  const t = fn.body.body[0];
  if (fn.body.body.length !== 1 || t?.type !== "TryStatement" || t.finalizer || !t.handler || t.handler.body.body.length) return false;
  const local = declaredIn(fn);
  const writes = new Map<string, number>();
  const arrays = new Set<string>();
  walk(fn, (x) => {
    if (x.type === "FunctionExpression" && x.id) local.add(x.id.name);
    else if (x.type === "VariableDeclarator" && x.id.type === "Identifier" && x.init?.type === "ArrayExpression") arrays.add(x.id.name);
    const target = x.type === "AssignmentExpression" ? x.left : x.type === "UpdateExpression" ? x.argument : undefined;
    if (target?.type === "Identifier") writes.set(target.name, (writes.get(target.name) ?? 0) + 1);
  });
  const bindings: [string, AnyNode][] = [];
  const declared = new Set<string>();
  const tainted = new Set<string>();
  walk(fn, (x) => {
    if (x.type === "VariableDeclarator" && x.id.type === "Identifier") {
      declared.add(x.id.name);
      if (x.init) bindings.push([x.id.name, x.init]);
    } else if (x.type === "VariableDeclarator") {
      const out: string[] = [];
      patternNames(x.id, out);
      out.forEach((n) => tainted.add(n));
    } else if (x.type === "AssignmentExpression" && x.operator === "=" && x.left.type === "Identifier") bindings.push([x.left.name, x.right]);
    else if (x.type === "FunctionExpression" || x.type === "ArrowFunctionExpression") {
      const out: string[] = [];
      x.params.forEach((p) => patternNames(p, out));
      out.forEach((n) => tainted.add(n));
    }
  });
  local.forEach((n) => declared.has(n) || tainted.add(n));
  const leaves = (n: AnyNode): AnyNode[] => (n.type === "ConditionalExpression" ? [...leaves(n.consequent), ...leaves(n.alternate)] : n.type === "LogicalExpression" ? [...leaves(n.left), ...leaves(n.right)] : [n]);
  const clean = (n: AnyNode | null): boolean => {
    if (!n) return true;
    switch (n.type) {
      case "Literal": case "TemplateLiteral": case "BinaryExpression": case "UnaryExpression": case "FunctionExpression": return true;
      case "ArrayExpression": return n.elements.every(clean);
      case "ObjectExpression": return n.properties.every((p) => p.type === "Property" && clean(p.value));
      case "CallExpression": return n.callee.type === "MemberExpression" && !n.callee.computed && n.callee.property.type === "Identifier" && (n.callee.property.name === "freeze" || n.callee.property.name === "defineProperty") ? n.arguments.every(clean) : true;
      case "ConditionalExpression": case "LogicalExpression": return leaves(n).every(clean);
      case "Identifier": return local.has(n.name) && !tainted.has(n.name) && !galias.has(n.name);
      default: return false;
    }
  };
  const galias = new Set<string>();
  for (let grew = true; grew; ) {
    grew = false;
    for (const [name, init] of bindings) {
      for (const l of leaves(init)) {
        const isGlobal = l.type === "Identifier" && !local.has(l.name) && (l.name === "globalThis" || l.name === "window");
        const taint = !isGlobal && !(l.type === "Identifier" && galias.has(l.name) && !tainted.has(l.name)) && !clean(l);
        const alias = isGlobal || (l.type === "Identifier" && galias.has(l.name));
        if (taint && !tainted.has(name)) (tainted.add(name), (grew = true));
        if (alias && !galias.has(name)) (galias.add(name), (grew = true));
      }
    }
  }
  const isGlobalRef = (n: AnyNode | undefined) => n?.type === "Identifier" && ((galias.has(n.name) && !tainted.has(n.name)) || (!local.has(n.name) && (n.name === "window" || n.name === "globalThis")));
  const privateName = (a?: AnyNode) => a?.type === "Literal" && typeof a.value === "string" && !rest.includes(a.value);
  const counted = (x: AnyNode): boolean => {
    if (x.type !== "ForStatement" || x.init?.type !== "VariableDeclaration" || x.init.declarations.length !== 1) return false;
    const { id, init } = x.init.declarations[0]!;
    if (id.type !== "Identifier" || init?.type !== "Literal" || typeof init.value !== "number" || writes.get(id.name) !== 1) return false;
    const { test, update } = x;
    if (update?.type !== "UpdateExpression" || update.operator !== "++" || update.argument.type !== "Identifier" || update.argument.name !== id.name) return false;
    if (test?.type !== "BinaryExpression" || test.operator !== "<" || test.left.type !== "Identifier" || test.left.name !== id.name) return false;
    const r = test.right;
    if (r.type === "Literal") return typeof r.value === "number";
    return r.type === "MemberExpression" && !r.computed && r.property.type === "Identifier" && r.property.name === "length" && r.object.type === "Identifier" && arrays.has(r.object.name) && !writes.has(r.object.name);
  };
  const allowedCall = (x: AnyNode & { type: "CallExpression" }): boolean => {
    const c = x.callee;
    const [a, b] = x.arguments;
    if (c.type === "Identifier") return c.name === "Boolean";
    if (c.type !== "MemberExpression" || c.computed || c.property.type !== "Identifier") return false;
    const m = c.property.name;
    const onObject = c.object.type === "Identifier" && c.object.name === "Object";
    if (m === "defineProperty") return onObject && privateName(b) && isGlobalRef(a);
    if (m === "freeze") return onObject && (a?.type === "ObjectExpression" || a?.type === "ArrayExpression");
    const recv = c.object.type === "Identifier" ? c.object.name : "";
    if (m === "addEventListener") return isGlobalRef(c.object) && privateName(a);
    if (m === "getBuiltinModule") return recv === "process" && !local.has(recv) && a?.type === "Literal" && (a.value === "node:crypto" || a.value === "crypto" || (inline && a.value === "node:inspector"));
    const ea = c.object;
    if ((m === "join" || m === "includes") && ea.type === "MemberExpression" && !ea.computed && ea.property.type === "Identifier" && ea.property.name === "execArgv" && ea.object.type === "Identifier" && ea.object.name === "process" && !local.has("process")) return true;
    let n: AnyNode = c.object;
    for (;;) {
      if (n.type === "MemberExpression") n = n.object;
      else if (n.type === "CallExpression") {
        const cc = n.callee;
        if (cc.type === "MemberExpression" && !cc.computed && cc.property.type === "Identifier" && cc.property.name === "getBuiltinModule" && cc.object.type === "Identifier" && cc.object.name === "process" && !local.has("process")) break;
        n = n.callee;
      } else break;
    }
    const rooted = n.type === "CallExpression" || (n.type === "ArrayExpression" && clean(n)) || n.type === "Literal" || (n.type === "Identifier" && ((local.has(n.name) && !tainted.has(n.name) && !galias.has(n.name)) || (n.name === "Array" && m === "isArray")));
    return rooted && (COMPUTE_ONLY.has(m) || (inline && m === "url"));
  };
  let ok = true;
  walk(fn, (x) => {
    if (["ThisExpression", "NewExpression", "AwaitExpression", "YieldExpression", "ImportExpression", "MetaProperty", "TaggedTemplateExpression", "WhileStatement", "DoWhileStatement", "ForInStatement", "ForOfStatement"].includes(x.type)) ok = false;
    else if (x.type === "ForStatement") ok &&= counted(x);
    else if (x.type === "CallExpression") ok &&= allowedCall(x);
    else if (x.type === "AssignmentExpression") ok &&= x.left.type === "Identifier" && local.has(x.left.name);
    else if (x.type === "UpdateExpression") ok &&= x.argument.type === "Identifier" && local.has(x.argument.name);
    else if (x.type === "UnaryExpression" && x.operator === "delete") ok = false;
  });
  return ok && uses(fn).every((u) => local.has(u) || PLATFORM.has(u));
}

/** A step function of a churn group: reads only its locals, the group and `Math`; calls only those. */
function closedStep(fn: AnyNode, group: Set<string>): boolean {
  if (fn.type !== "FunctionDeclaration" || fn.async || fn.generator) return false;
  const local = declaredIn(fn);
  let ok = true;
  walk(fn, (x) => {
    if (["ThisExpression", "NewExpression", "ThrowStatement", "AwaitExpression", "YieldExpression", "ImportExpression", "MetaProperty", "TemplateLiteral", "FunctionExpression", "ArrowFunctionExpression", "ClassExpression"].includes(x.type)) ok = false;
    // no strings: a computed key can never be spelled `__proto__`
    else if (x.type === "Literal" && typeof x.value !== "number" && typeof x.value !== "boolean") ok = false;
    else if (x.type === "MemberExpression" && !x.computed && x.property.type === "Identifier" && ["__proto__", "constructor", "prototype"].includes(x.property.name)) ok = false;
    else if (x.type === "UnaryExpression" && x.operator === "delete") ok = false;
    else if (x.type === "CallExpression") {
      const c = x.callee;
      ok &&= (c.type === "Identifier" && group.has(c.name)) || (c.type === "MemberExpression" && c.object.type === "Identifier" && c.object.name === "Math");
    }
  });
  return ok && uses(fn).every((u) => local.has(u) || group.has(u) || u === "Math");
}

const CHURN_ROUNDS = 1000;

/**
 * Statements of BLA's shadow runtime that ran but that no other code can observe:
 * - decorative init blocks (`decorativeInit`), in an inline script also in the form `var X = function () {...}()`;
 * - calls into a shadow-heap churn group: private state `var H` (self-contained initializer) and
 *   the functions that touch it, where nothing outside the group reads H and every outside use of
 *   a group function is a call statement with number arguments (so its result is unused). The calls
 *   are cut only if a sandbox run of the group (once before H is set, then CHURN_ROUNDS times) ends,
 *   never throws, keeps H's shape and leaves the builtins and globals alone.
 * `other` are the names used by code outside this file (the other scripts of a page).
 */
function shadowCuts(code: string, seedNames: string[], other: string[], page?: PageScript): AnyNode[] {
  const ast = parseJs(code);
  const { decls, roots } = classify(ast, seedNames);
  const out = roots.flatMap((st) => {
    const call = initCall(st, ast, !!page, other);
    return call && decorativeInit(call, (page?.rest ?? "") + code.slice(0, call.start) + code.slice(call.end), !!page) ? [st] : [];
  });
  const rebound = reboundNames(ast);
  const declared = declaredIn(ast);
  if (declared.has("Math") || decls.some((d) => d.name === "Math")) return out;
  const src = (n: AnyNode) => code.slice(n.start, n.end);
  for (const h of decls.filter((d) => d.isState && !rebound.has(d.name) && d.node.type === "VariableDeclaration" && d.node.kind === "var")) {
    const group = decls.filter((d) => d.isFn && d !== h && d.uses.includes(h.name));
    const names = new Set([h.name, ...group.map((g) => g.name)]);
    if (!group.length || group.some((g) => rebound.has(g.name) || !closedStep(g.node, names))) continue;
    const outside = [...decls.filter((d) => !names.has(d.name)).map((d) => d.node), ...roots];
    const inGroup = (n: AnyNode) => group.some((g) => n.start >= g.node.start && n.end <= g.node.end);
    const sites = bodies(ast).flat().filter((st) => {
      if (inGroup(st) || st.type !== "ExpressionStatement" || st.expression.type !== "CallExpression") return false;
      const { callee, arguments: args } = st.expression;
      return callee.type === "Identifier" && callee.name !== h.name && names.has(callee.name) && args.every((a) => a.type === "Literal" && typeof a.value === "number");
    });
    const used = outside.flatMap((o) => uses(o)).filter((u) => names.has(u)).length + other.filter((u) => names.has(u)).length;
    if (!sites.length || used !== sites.length) continue;
    const init = (h.node as AnyNode & { type: "VariableDeclaration" }).declarations[0]!.init;
    const calls = sites.map(src).join("\n");
    const probe = `"use strict";
var ${h.name};
${group.map((g) => src(g.node)).join("\n")}
const antiBlaP = () => [Object, Array, Function].map((c) => Object.getOwnPropertyNames(c.prototype).join()).join() + Object.keys(globalThis).join();
const antiBlaS = () => JSON.stringify(${h.name}, (k, v) => (typeof v === "number" ? 0 : v));
const antiBlaP0 = antiBlaP();
${calls}
${h.name} = ${init ? src(init) : "undefined"};
const antiBlaS0 = antiBlaS();
for (let antiBlaI = 0; antiBlaI < ${CHURN_ROUNDS}; antiBlaI++) {
${calls}
if (antiBlaS() !== antiBlaS0) throw 0;
}
if (antiBlaP() !== antiBlaP0) throw 0;`;
    try {
      // shortcut: a bounded run, not a proof that call CHURN_ROUNDS + 1 cannot throw; upgrade to a shape/range analysis if BLA's stepper starts to vary by input.
      runInNewContext(probe, {}, { timeout: 2000 });
      out.push(...sites);
    } catch {
      // ran too long, threw, grew or touched builtins: keep the calls
    }
  }
  return out;
}

/** The call of BLA's decorative init block in root `st`: `(function () {...})();`, or in an inline script `var X = function () {...}()` where nothing reads X. */
function initCall(st: AnyNode, ast: Program, inline: boolean, other: string[]): AnyNode | undefined {
  if (st.type === "ExpressionStatement") return st.expression;
  const d = st.type === "VariableDeclaration" && st.declarations.length === 1 ? st.declarations[0]! : undefined;
  return inline && d?.id.type === "Identifier" && d.init?.type === "CallExpression" && !other.includes(d.id.name) && neverRead(ast, d.id.name) ? d.init : undefined;
}

/** Nothing reads the top-level name `name`: every identifier of that name in the code declares it. */
function neverRead(ast: Program, name: string): boolean {
  const declared = ast.body.flatMap((st) => (st.type === "VariableDeclaration" ? st.declarations : [])).filter((d) => d.id.type === "Identifier" && d.id.name === name).length;
  return declared > 0 && uses(ast).filter((u) => u === name).length === declared;
}

/** Names that the roots reach through the declarations they name. `other` holds the uses of code outside this file. */
function reached(decls: Decl[], roots: AnyNode[], other: string[]): Set<string> {
  const live = new Set<string>();
  const queue = [...roots.map((r) => uses(r)), other];
  const byName = new Map(decls.filter((d) => d.name).map((d) => [d.name, d]));
  for (let q = queue.pop(); q; q = queue.pop()) {
    for (const name of q) {
      if (live.has(name)) continue;
      live.add(name);
      const d = byName.get(name);
      if (d) queue.push(d.uses);
    }
  }
  return live;
}

/** Declarations that no root and no outside use reaches, as source ranges. */
function unreachedCuts(code: string, seedNames: string[], other: string[]): [number, number][] {
  const { decls, roots } = classify(parseJs(code), seedNames);
  const live = reached(decls, roots, other);
  return decls.filter((d) => !live.has(d.boundTo ?? d.name)).map((d) => [d.node.start, d.node.end]);
}

/** ESM, or CommonJS (uses require/module/exports): its top-level names belong to this file alone. The top-level declarations of a classic script are globals that other code may reach. */
export const isModule = (ast: Program): boolean =>
  ast.body.some((st) => st.type.startsWith("Import") || st.type.startsWith("Export")) || uses(ast).some((u) => u === "require" || u === "module" || u === "exports");

/** Constructors of arrays. A call statement of an inline script may construct only these. */
const ARRAY_CONSTRUCTOR = new Set(["Array", "Uint8Array", "Int8Array", "Uint16Array", "Int16Array", "Uint32Array", "Int32Array", "Float32Array", "Float64Array"]);
/** Builtins that only compute a value: they cannot reach a host object, another global or the clock. */
const COMPUTE_BUILTINS = new Set(["Math", "Number", "String", "Boolean", "JSON", "parseInt", "parseFloat", "isNaN", "isFinite", "undefined", "NaN", "Infinity", ...ARRAY_CONSTRUCTOR]);

/**
 * Start of a probe: every builtin is frozen, so a write to one throws. The global object is not frozen, because
 * Bun's vm then loses its globals. The probe saves its state after the declarations, `PROBE_CHECK` compares it.
 */
const PROBE_FREEZE = `const antiBlaFreeze = (o, seen = new Set()) => { if (!o || o === globalThis || seen.has(o)) return; seen.add(o); Object.freeze(o); for (const k of Object.getOwnPropertyNames(o)) antiBlaFreeze(Object.getOwnPropertyDescriptor(o, k).value, seen); };
for (const k of Object.getOwnPropertyNames(globalThis)) antiBlaFreeze(globalThis[k]);
const antiBlaSnap = () => { const names = Object.getOwnPropertyNames(globalThis); const d = Object.getOwnPropertyDescriptors(globalThis); return [names.join(), Object.getOwnPropertySymbols(globalThis).length, Object.getPrototypeOf(globalThis), ...names.flatMap((k) => { const x = d[k]; return [x.get ?? 0, x.set ?? 0, x.value ?? 0, x.writable, x.configurable, x.enumerable]; })]; };
`;
const PROBE_CHECK = `if (antiBlaSnap().some((v, i) => !Object.is(v, antiBlaS0[i]))) throw 0;`;

interface CallCandidate {
  st: AnyNode;
  names: Set<string>;
  fns: Set<string>;
  data: Set<AnyNode>;
}

/** What the top-level declarations of a script say about a name: the functions, the values, and the names written more than once. */
interface TopLevel {
  fnOf: Map<string, AnyNode>;
  stateOf: Map<string, AnyNode>;
  rebound: Set<string>;
}

/** The initializer is calls of top-level functions with literal arguments, joined by arithmetic. Adds the callees to `c`; false for any other shape. */
function callShape(e: AnyNode, top: TopLevel, c: CallCandidate): boolean {
  if (e.type === "Literal") return true;
  if (e.type === "UnaryExpression") return e.operator !== "delete" && callShape(e.argument, top, c);
  if (e.type === "BinaryExpression") return e.operator !== "in" && e.operator !== "instanceof" && callShape(e.left, top, c) && callShape(e.right, top, c);
  if (e.type !== "CallExpression" || e.callee.type !== "Identifier") return false;
  const name = e.callee.name;
  if (!top.fnOf.has(name) || top.rebound.has(name) || !e.arguments.every((a) => a.type === "Literal")) return false;
  c.fns.add(name);
  c.names.add(name);
  return true;
}

/** The body of a callee has no `this`, `with`, `import()` or tagged template, and constructs only arrays with literal arguments. */
function pureBody(fn: AnyNode, local: Set<string>): boolean {
  let ok = true;
  walk(fn, (x) => {
    if (["ThisExpression", "WithStatement", "ImportExpression", "TaggedTemplateExpression"].includes(x.type)) ok = false;
    else if (x.type === "NewExpression") ok &&= x.callee.type === "Identifier" && !local.has(x.callee.name) && ARRAY_CONSTRUCTOR.has(x.callee.name) && x.arguments.every((a) => a.type === "Literal");
  });
  return ok;
}

/** A free name of a callee joins the closure when it is a function or a value of the script. It is allowed when it is a builtin that computes. */
function joinClosure(u: string, top: TopLevel, c: CallCandidate): boolean {
  if (top.rebound.has(u)) return false;
  if (top.fnOf.has(u)) (c.names.add(u), c.fns.add(u));
  else if (top.stateOf.has(u)) (c.names.add(u), c.data.add(top.stateOf.get(u)!));
  else return COMPUTE_BUILTINS.has(u);
  return true;
}

/** Adds the closure of the callees of `c`; false when one callee is not pure. */
function closeOver(c: CallCandidate, top: TopLevel): boolean {
  let ok = true;
  for (const name of c.fns) {
    const fn = top.fnOf.get(name)!;
    const local = declaredIn(fn);
    ok = pureBody(fn, local) && ok;
    for (const u of new Set(uses(fn))) if (!local.has(u) && u !== name && !c.fns.has(u)) ok = joinClosure(u, top, c) && ok;
  }
  return ok;
}

/** Candidates that share a name form one group: a group is cut together or not at all. */
function groupCalls(cands: CallCandidate[]): CallCandidate[][] {
  const id = cands.map((_, i) => i);
  const root = (i: number): number => (id[i] === i ? i : (id[i] = root(id[i]!)));
  for (let a = 0; a < cands.length; a++) for (let b = a + 1; b < cands.length; b++) if ([...cands[a]!.names].some((n) => cands[b]!.names.has(n))) id[root(b)] = root(a);
  const groups: CallCandidate[][] = [];
  cands.forEach((c, i) => (groups[root(i)] ??= []).push(c));
  return groups.flatMap((g) => (g ? [g] : []));
}

/** The statements of group `g` when every proof holds, else none. */
function groupCuts(g: CallCandidate[], code: string, top: TopLevel, decls: Decl[], roots: AnyNode[], other: string[]): AnyNode[] {
  const src = (n: AnyNode) => code.slice(n.start, n.end);
  const names = new Set(g.flatMap((c) => [...c.names]));
  const data = [...new Set(g.flatMap((c) => [...c.data]))].sort((a, b) => a.start - b.start);
  const fns = [...new Set(g.flatMap((c) => [...c.fns]))];
  const live = reached(decls, roots.filter((r) => !g.some((c) => c.st === r)), other);
  // the callees see their values as the page holds them at the first statement: each declaration stands before it, and nothing kept touches a name of the group
  if (data.some((s) => s.start > g[0]!.st.start) || [...names].some((n) => live.has(n) || other.includes(n))) return [];
  const probe = `"use strict";\n${PROBE_FREEZE}\n${data.map(src).join("\n")}\n${fns.map((f) => src(top.fnOf.get(f)!)).join("\n")}\nconst antiBlaS0 = antiBlaSnap();\n(() => {\n${g.map((c) => src(c.st)).join("\n")}\n})();\n${PROBE_CHECK}`;
  try {
    runInNewContext(probe, {}, { timeout: 2000 });
    return g.map((c) => c.st);
  } catch {
    return []; // threw, ran too long or wrote a builtin: keep the statements
  }
}

/**
 * Statements of an inline classic script that run a call whose result nothing reads: `var X = f(1) ^ g(2);`
 * (BLA 3.6.1: the digest that the seed checks, and an exclusive or of two decoy calls). X is cut only when
 * each proof holds:
 * - nothing reads X, in this script or in another one;
 * - every callee is a function of this script that is bound once. It has no `this`, and it constructs only an
 *   array. Its free names are declarations of this script that stand before X, or builtins that only compute;
 * - no kept statement and no other script of the page names a function or a value of that closure;
 * - a run of the statements with those declarations ends without a throw: strict mode, every builtin frozen,
 *   and the global object unchanged.
 * Candidates that share a name form one group. A group is cut together or not at all.
 * shortcut: the run is bounded in time, not in memory; upgrade to a shape analysis if a sample makes the probe grow.
 */
function unusedCalls(code: string, seedNames: string[], other: string[]): AnyNode[] {
  const ast = parseJs(code);
  const { decls, roots } = classify(ast, seedNames);
  const top: TopLevel = {
    rebound: reboundNames(ast),
    fnOf: new Map(ast.body.flatMap((st) => (st.type === "FunctionDeclaration" && st.id ? [[st.id.name, st] as const] : []))),
    stateOf: new Map(ast.body.flatMap((st) => (st.type === "VariableDeclaration" ? st.declarations.flatMap((d) => (d.id.type === "Identifier" ? [[d.id.name, st] as const] : [])) : []))),
  };
  const cands = roots.flatMap((st) => {
    const d = st.type === "VariableDeclaration" && st.declarations.length === 1 ? st.declarations[0]! : undefined;
    if (!d?.init || d.id.type !== "Identifier" || other.includes(d.id.name) || !neverRead(ast, d.id.name)) return [];
    const c: CallCandidate = { st, names: new Set(), fns: new Set(), data: new Set() };
    return callShape(d.init, top, c) && closeOver(c, top) && c.fns.size ? [c] : [];
  });
  return groupCalls(cands).flatMap((g) => groupCuts(g, code, top, decls, roots, other));
}

/**
 * Cuts the declarations and statements of a module, or of an inline classic script of a page (`page`).
 * A classic script on its own is returned unchanged: other code may reach its top-level names.
 */
export function pruneJs(src: string, seeds: Seed[], page?: PageScript): { code: string; stats: PruneStats } {
  const other = page?.outside ?? [];
  if (!page && !isModule(parseJs(src))) return { code: src, stats: { declarationsRemoved: 0, sinkCallsRemoved: 0, shadowRuntimeRemoved: 0 } };
  const seedNames = seeds.map((s) => s.name);
  let cuts = unreachedCuts(src, seedNames, other);
  let code = applyCuts(src, cuts);
  const stats: PruneStats = { declarationsRemoved: cuts.length, sinkCallsRemoved: 0, shadowRuntimeRemoved: 0 };
  cuts = shadowCuts(code, seedNames, other, page).map((st) => [st.start, st.end]);
  stats.shadowRuntimeRemoved = cuts.length;
  code = applyCuts(code, cuts);
  const ast = parseJs(code);
  const { decls, roots } = classify(ast, seedNames);
  const sinks = findSinks(decls, roots, reboundNames(ast), other);
  cuts = bodies(ast).flat().filter((st) => sinks.has(sinkCall(st) ?? "")).map((st) => [st.start, st.end]);
  stats.sinkCallsRemoved = cuts.length;
  code = applyCuts(code, cuts);
  return { code: cutFreed(code, seedNames, other, stats, !!page), stats };
}

/** A cut call frees the declarations that only it read, and those free the next call (BLA chains them). A module has no such call. Counts the cuts in `stats`. */
function cutFreed(src: string, seedNames: string[], other: string[], stats: PruneStats, page: boolean): string {
  let code = src;
  for (;;) {
    const cuts = (page ? unusedCalls(code, seedNames, other) : []).map((st): [number, number] => [st.start, st.end]);
    stats.shadowRuntimeRemoved += cuts.length;
    code = applyCuts(code, cuts);
    const dead = unreachedCuts(code, seedNames, other);
    stats.declarationsRemoved += dead.length;
    code = applyCuts(code, dead);
    if (!cuts.length || !dead.length) return code;
  }
}

/** Remove ranges (and one trailing newline each) from the end so earlier offsets stay valid. */
function applyCuts(src: string, cuts: [number, number][]): string {
  let out = src;
  for (const [s, e] of [...cuts].sort((a, b) => b[0] - a[0])) out = out.slice(0, s) + out.slice(src[e] === "\n" ? e + 1 : e);
  return out;
}
