// Shared JS helpers: parse, walk, seed discovery and a tiny pure evaluator.
// BLA (3.1.0 to 3.2.2) hides its traps behind "seed" constants. A predicate that gives the
// same answer for every value the seed can hold is opaque and safe to fold.
import { parse, type AnyNode, type Comment, type Expression, type Node, type Program } from "acorn";

export type { AnyNode, Expression, Program };

/** BLA `--sidecar-entangle` (3.4.0 and later, issue #79): the entry file carries its public seed tag `scn1-<32 hex>` and the text of the error it throws when a hashed sibling changed (`shields/runtime/sidecar-entangle.js`, read in 3.6.1). No `g` flag, so `.test` keeps no state. */
export const SIDECAR_SEAL = /\bscn1-[0-9a-f]{32}\b|integrity binding mismatch/;

/** Parse as a script, else as a module. Pass `comments` to collect the comments. */
export function parseJs(src: string, comments?: Comment[]): Program {
  const o = { ecmaVersion: "latest", allowHashBang: true, allowReturnOutsideFunction: true, onComment: comments } as const;
  try {
    return parse(src, { ...o, sourceType: "script" });
  } catch {
    if (comments) comments.length = 0;
    return parse(src, { ...o, sourceType: "module" });
  }
}

const isNode = (v: unknown): v is AnyNode => typeof v === "object" && v !== null && "type" in v && "start" in v;

export function kids(n: Node): AnyNode[] {
  const out: AnyNode[] = [];
  for (const v of Object.values(n)) {
    if (Array.isArray(v)) for (const x of v) isNode(x) && out.push(x);
    else if (isNode(v)) out.push(v);
  }
  return out.sort((a, b) => a.start - b.start);
}

/** Pre-order walk; return false from `f` to skip the subtree. */
export function walk(n: AnyNode, f: (n: AnyNode) => void | false): void {
  if (f(n) === false) return;
  for (const k of kids(n)) walk(k, f);
}

export interface Seed {
  name: string;
  samples: number[];
}

/** Which value the integrity bit of `NUM | (check ? 1 : 0)` seeds holds. */
export type SeedFlag = 0 | 1 | "either";

function lcgOdds(count: number): number[] {
  const out: number[] = [];
  let x = 12345;
  for (let i = 0; i < count; i++) {
    x = (Math.imul(x, 1103515245) + 12345) | 0;
    out.push(x | 1);
  }
  return out;
}
// odd values: every small one plus pseudo-random 32-bit ones
const ODD_SAMPLES = [...Array.from({ length: 128 }, (_, i) => 2 * i + 1), ...lcgOdds(64)];

const isNum = (x: Node, v?: number): boolean => {
  const n = x as AnyNode;
  return n.type === "Literal" && typeof n.value === "number" && (v === undefined || n.value === v);
};

const isByte = (x: AnyNode): boolean => x.type === "Literal" && typeof x.value === "number" && Number.isInteger(x.value) && x.value >= 0 && x.value <= 255;

/** An expression that reads a program value and is masked to 0..255, so `| 1` holds only odd values the samples cover. */
function byteMasked(x: AnyNode): boolean {
  if (x.type === "BinaryExpression" && x.operator === "&") return (isByte(x.right) && x.left.type !== "Literal") || (isByte(x.left) && x.right.type !== "Literal");
  if (x.type === "ConditionalExpression") return [x.consequent, x.alternate].every((b) => byteMasked(b) || isByte(b)) && [x.consequent, x.alternate].some(byteMasked);
  return false;
}

/** Low bit provably 0: an even literal, `x & EVEN`, or `^`/`|` of two such values. */
function lowBitZero(x: AnyNode): boolean {
  if (x.type === "Literal") return typeof x.value === "number" && Number.isInteger(x.value) && x.value % 2 === 0;
  if (x.type !== "BinaryExpression" || x.left.type === "PrivateIdentifier") return false;
  if (x.operator === "&") return lowBitZero(x.left) || lowBitZero(x.right);
  return (x.operator === "^" || x.operator === "|") && lowBitZero(x.left) && lowBitZero(x.right);
}

export function patternNames(p: AnyNode | null | undefined, out: string[]): void {
  if (!p) return;
  if (p.type === "Identifier") out.push(p.name);
  else if (p.type === "ObjectPattern") for (const q of p.properties) patternNames(q.type === "RestElement" ? q.argument : q.value, out);
  else if (p.type === "ArrayPattern") for (const e of p.elements) patternNames(e, out);
  else if (p.type === "AssignmentPattern") patternNames(p.left, out);
  else if (p.type === "RestElement") patternNames(p.argument, out);
}

/** Names bound more than once anywhere in the file (shadowing, redeclaration). Name-only analysis must not trust them. */
export function reboundNames(program: Program): Set<string> {
  const names: string[] = [];
  walk(program, (n) => {
    if (n.type === "VariableDeclarator") patternNames(n.id, names);
    else if (n.type === "FunctionDeclaration" || n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression") {
      for (const p of n.params) patternNames(p, names);
      if (n.type !== "ArrowFunctionExpression") patternNames(n.id, names);
    } else if (n.type === "ClassDeclaration" || n.type === "ClassExpression") patternNames(n.id, names);
    else if (n.type === "CatchClause") patternNames(n.param, names);
    else if (n.type === "ImportSpecifier" || n.type === "ImportDefaultSpecifier" || n.type === "ImportNamespaceSpecifier") names.push(n.local.name);
  });
  const seen = new Set<string>();
  const twice = new Set<string>();
  for (const x of names) (seen.has(x) ? twice : seen).add(x);
  return twice;
}

/** The nodes that a node writes: an assignment, an update or a loop head. A member write (`a.b = 1`) writes no name. */
const writeTargets = (n: AnyNode): AnyNode[] => {
  if (n.type === "AssignmentExpression") return [n.left];
  if (n.type === "UpdateExpression") return [n.argument];
  if (n.type === "ForInStatement" || n.type === "ForOfStatement") return n.left.type === "VariableDeclaration" ? n.left.declarations.map((d) => d.id) : [n.left];
  return [];
};

/** Names that an assignment, an update or a loop head writes anywhere in the code. */
function writtenNames(program: Program): Set<string> {
  const names: string[] = [];
  walk(program, (n) => writeTargets(n).forEach((t) => patternNames(t, names)));
  return new Set(names);
}

/** A seed keeps one value: its name is bound once, and it is a `const`, or a `var`/`let` that only this code can write (`written`) and that it never writes. */
const keepsValue = (kind: string, name: string, rebound: Set<string>, written?: Set<string>): boolean =>
  !rebound.has(name) && (kind === "const" || (written !== undefined && !written.has(name)));

/**
 * Top-level seed constants whose name is bound once in the file. Shapes seen in BLA 3.1.0, 3.2.2 and 3.6.1:
 *   const S = 4098631152 | (digest(0) === K ? 1 : 0)                          integrity-entangled
 *   const S = 305027790 ^ seal >>> 0 & 0xfffffffe | (digest(0) === K ? 1 : 0)   same, with --self-seal: any value of that parity
 *   const S = (cond ? process.pid & 0xff : 42) | 1                            any odd value in 1..255
 *   const S = 0x4f | 1                                                        a fixed odd value BLA 3.6.1 writes
 * Unknown shapes and names bound more than once return no seed, so nothing is folded for them. A `var` or `let` is a
 * seed only with `alone`, and when nothing writes it. `alone` says that only this code writes its top-level names: a
 * module, or an inline script of a page whose other scripts `foldHtml` has read (BLA 3.6.1 declares the seed of an
 * inline script with `var`).
 * `readView` is for the copy of a self-sealed build, which is folded to be read and never runs: there a 3.5.x digest
 * seed that reads the seal digest (BLA 3.6.1: `const S = L ^ seal >>> 0 ^ (check ? 1 : 0)`) is a seed too.
 */
export function findSeeds(program: Program, flag: SeedFlag = 1, readView = false, alone = false): Seed[] {
  const seeds: Seed[] = [];
  const rebound = reboundNames(program);
  const written = alone ? writtenNames(program) : undefined;
  const digest = digestSeedValues(program, rebound, flag, readView, written);
  for (const st of program.body) {
    if (st.type !== "VariableDeclaration") continue;
    for (const d of st.declarations) {
      const init = d.init;
      if (d.id.type !== "Identifier" || !keepsValue(st.kind, d.id.name, rebound, written) || !init || init.type !== "BinaryExpression" || (init.operator !== "|" && !digest.has(d))) continue;
      const { left, right } = init;
      if (digest.has(d)) seeds.push({ name: d.id.name, samples: [digest.get(d)!] });
      else if (left.type === "Literal" && typeof left.value === "number" && right.type === "ConditionalExpression" && isNum(right.consequent, 1) && isNum(right.alternate, 0)) {
        const lo = left.value | 0;
        const hi = lo | 1;
        seeds.push({ name: d.id.name, samples: flag === "either" ? [lo, hi] : [flag === 1 ? hi : lo] });
      } else if (right.type === "ConditionalExpression" && isNum(right.consequent, 1) && isNum(right.alternate, 0) && lowBitZero(left)) {
        const evens = ODD_SAMPLES.map((v) => v ^ 1);
        seeds.push({ name: d.id.name, samples: flag === "either" ? [...ODD_SAMPLES, ...evens] : flag === 1 ? ODD_SAMPLES : evens });
      } else if (isNum(right, 1) && left.type === "Literal" && typeof left.value === "number") {
        // BLA 3.6.1 writes a fixed odd constant: `const S = 0x4f | 1`. Its value is
        // in the file, so predicates on it fold exactly like a digest seed.
        seeds.push({ name: d.id.name, samples: [left.value | 1] });
      } else if (isNum(right, 1) && byteMasked(left)) {
        seeds.push({ name: d.id.name, samples: ODD_SAMPLES });
      }
    }
  }
  return withAliases(program, seeds, rebound);
}

/** `var X = SEED;` where X is bound once and never written: X holds the seed value, so its reads fold too. */
function withAliases(program: Program, seeds: Seed[], rebound: Set<string>): Seed[] {
  if (!seeds.length) return seeds;
  const written = writtenNames(program);
  const out = [...seeds];
  for (const st of program.body) {
    if (st.type !== "VariableDeclaration") continue;
    for (const d of st.declarations) {
      const src = d.init?.type === "Identifier" ? seeds.find((s) => s.name === (d.init as AnyNode & { name: string }).name) : undefined;
      if (src && d.id.type === "Identifier" && !rebound.has(d.id.name) && !written.has(d.id.name)) out.push({ name: d.id.name, samples: src.samples });
    }
  }
  return out;
}


/**
 * BLA 3.5.x seed: `const S = L | (F1.length >= 0 && ... && D === K ? 1 : 0)` where `D = digest(0)` is a top-level
 * constant and `K` the digest the intact file gives. With the integrity bit set (flag 1) D is K, every `Fn.length >= 0`
 * term is true, and L reads only literals and `Obj.prop[i]` cells of a top-level `new Uint32Array([...])`. Then S is one
 * fixed number, so predicates on its higher bits fold too. Nothing runs: L is evaluated by the pure evaluator below.
 * The cells must not be written between their declaration and S (only declarations sit there).
 * With `--self-seal` (BLA 3.6.1) L also reads the seal digest, a hash of the file bytes that calls compute at run time,
 * and S joins it with `^`: `const S = L ^ seal >>> 0 ^ (check ? 1 : 0)`. A copy that still runs cannot know that hash,
 * so S is no seed there. A read view (`readView`) never runs. There every top-level value that a call computes reads as
 * 0 (`var seal = (F() ^ G()) >>> 0`): S is the number it holds in the build without the seal, and the view folds and
 * prints it as that build does. BLA 3.6.1 zeroes the low 8 bits of the digest (`digest & 0xffffff00`). A seed folds to
 * one number for every such digest: four probed digests (0x100, 0xabcd0000, 0x12345600, 0xffffff00) gave equal fold
 * stats on the 3.6.1 samples, but a literal that only the build computes can differ. The copy does not run, so it is read.
 * shortcut: in a read view every call-computed top-level name of L reads as 0, not only the seal digest; tighten this when BLA puts another call-computed value into a seed.
 */
function digestSeedValues(program: Program, rebound: Set<string>, flag: SeedFlag, readView: boolean, written?: Set<string>): Map<AnyNode, number> {
  const out = new Map<AnyNode, number>();
  if (flag !== 1) return out;
  const cells = new Map<string, number[]>();
  /** Top-level value that a call computes -> index of its statement. */
  const computed = new Map<string, number>();
  const fnNames = new Set<string>();
  for (const [at, st] of program.body.entries()) {
    if (st.type === "FunctionDeclaration" && st.id) fnNames.add(st.id.name);
    if (st.type === "VariableDeclaration") {
      for (const d of st.declarations) {
        let calls = false;
        if (readView && d.init) walk(d.init, (x) => { if (x.type === "CallExpression") calls = true; });
        if (d.id.type === "Identifier" && !rebound.has(d.id.name) && calls) computed.set(d.id.name, at);
        if (d.id.type !== "Identifier" || rebound.has(d.id.name) || d.init?.type !== "ObjectExpression") continue;
        for (const p of d.init.properties) {
          const v = p.type === "Property" && !p.computed && p.key.type === "Identifier" ? p.value : undefined;
          const nums = v?.type === "NewExpression" && v.callee.type === "Identifier" && v.callee.name === "Uint32Array" && v.arguments.length === 1 && v.arguments[0]!.type === "ArrayExpression" ? v.arguments[0]!.elements : undefined;
          if (nums?.every((e) => e?.type === "Literal" && typeof e.value === "number" && e.value >= 0 && e.value < 2 ** 32)) cells.set(`${d.id.name}.${((p as AnyNode & { key: { name: string } }).key).name}@${at}`, nums.map((e) => (e as AnyNode & { value: number }).value));
        }
      }
    }
  }
  for (const [at, st] of program.body.entries()) {
    if (st.type !== "VariableDeclaration") continue;
    for (const d of st.declarations) {
      const init = d.init;
      if (d.id.type !== "Identifier" || !keepsValue(st.kind, d.id.name, rebound, written) || !init || init.type !== "BinaryExpression" || !(init.operator === "|" || (readView && init.operator === "^")) || init.left.type === "PrivateIdentifier") continue;
      const { left, right } = init;
      if (right.type !== "ConditionalExpression" || !isNum(right.consequent, 1) || !isNum(right.alternate, 0) || left.type === "Literal") continue;
      const env = new Map<string, number>();
      const terms: AnyNode[] = [];
      const split = (t: AnyNode): void => (t.type === "LogicalExpression" && t.operator === "&&" ? (split(t.left), split(t.right)) : void terms.push(t));
      split(right.test);
      const sound = terms.every((t) => {
        if (t.type !== "BinaryExpression" || t.left.type !== "Identifier" || t.right.type !== "Literal" || typeof t.right.value !== "number") return false;
        if (t.operator === ">=" && t.right.value === 0) return false; // `.length` terms are members, handled below
        if (t.operator === "===") return !env.has(t.left.name) && !!env.set(t.left.name, t.right.value);
        return false;
      }) || terms.every((t) => {
        if (t.type === "BinaryExpression" && t.operator === ">=" && isNum(t.right, 0) && t.left.type === "MemberExpression" && !t.left.computed && t.left.object.type === "Identifier" && t.left.property.type === "Identifier" && t.left.property.name === "length") return fnNames.has(t.left.object.name) && !rebound.has(t.left.object.name);
        if (t.type === "BinaryExpression" && t.operator === "===" && t.left.type === "Identifier" && isNum(t.right)) return !env.has(t.left.name) && !!env.set(t.left.name, (t.right as AnyNode & { value: number }).value);
        return false;
      });
      if (!sound || !env.size) continue;
      const table = new Map<string, number[]>();
      for (const [k, v] of cells) if (Number(k.split("@")[1]) < at) table.set(k.split("@")[0]!, v);
      const between = program.body.slice(0, at).some((x, i) => i > [...cells.keys()].reduce((m, k) => Math.min(m, Number(k.split("@")[1])), at) && !["FunctionDeclaration", "VariableDeclaration", "ClassDeclaration"].includes(x.type));
      if (between) continue;
      tables = table;
      read = new Set();
      if (readView) for (const [name, declared] of computed) if (declared < at && !env.has(name)) env.set(name, 0);
      const v = ev(left as Expression, env);
      tables = new Map();
      if (typeof v === "number") out.set(d, init.operator === "|" ? v | 1 : v ^ 1);
    }
  }
  return out;
}

type Val = string | number | boolean;
const NO = Symbol("no");
let read = new Set<string>();
/** `Obj.prop` -> values of a `new Uint32Array([...])` cell; set only while a 3.5.x seed is evaluated. */
let tables = new Map<string, number[]>();

function ev(n: Expression, env: Map<string, number>): Val | typeof NO {
  switch (n.type) {
    case "Literal":
      return typeof n.value === "string" || typeof n.value === "number" || typeof n.value === "boolean" ? n.value : NO;
    case "Identifier":
      if (!env.has(n.name)) return NO;
      read.add(n.name);
      return env.get(n.name)!;
    case "MemberExpression": {
      const o = n.object;
      if (!n.computed || n.property.type !== "Literal" || typeof n.property.value !== "number" || o.type !== "MemberExpression" || o.computed || o.object.type !== "Identifier" || o.property.type !== "Identifier") return NO;
      return tables.get(`${o.object.name}.${o.property.name}`)?.[n.property.value] ?? NO;
    }
    case "UnaryExpression": {
      if (n.operator === "typeof") return n.argument.type === "Identifier" && env.has(n.argument.name) ? (read.add(n.argument.name), "number") : NO;
      const v = ev(n.argument, env);
      if (v === NO) return NO;
      switch (n.operator) {
        case "~": return ~(v as number);
        case "-": return -(v as number);
        case "+": return +v;
        case "!": return !v;
        default: return NO;
      }
    }
    case "BinaryExpression": {
      if (n.left.type === "PrivateIdentifier") return NO;
      const a = ev(n.left, env);
      if (a === NO) return NO;
      const b = ev(n.right, env);
      if (b === NO) return NO;
      const x = a as number;
      const y = b as number;
      switch (n.operator) {
        case "+": return x + y;
        case "-": return x - y;
        case "*": return x * y;
        case "%": return x % y;
        case "<<": return x << y;
        case ">>": return x >> y;
        case ">>>": return x >>> y;
        case "&": return x & y;
        case "|": return x | y;
        case "^": return x ^ y;
        case "===": return a === b;
        case "!==": return a !== b;
        case "==": return a == b;
        case "!=": return a != b;
        case "<": return x < y;
        case ">": return x > y;
        case "<=": return x <= y;
        case ">=": return x >= y;
        default: return NO;
      }
    }
    case "LogicalExpression": {
      const a = ev(n.left, env);
      if (a === NO) return NO;
      if (n.operator === "&&") return a ? ev(n.right, env) : a;
      if (n.operator === "||") return a ? a : ev(n.right, env);
      return NO;
    }
    case "ConditionalExpression": {
      const t = ev(n.test, env);
      return t === NO ? NO : ev(t ? n.consequent : n.alternate, env);
    }
    case "CallExpression": {
      const c = n.callee;
      const isImul = c.type === "MemberExpression" && !c.computed && c.object.type === "Identifier" && c.object.name === "Math" && c.property.type === "Identifier" && c.property.name === "imul";
      const [p, q] = n.arguments;
      if (!isImul || n.arguments.length !== 2 || p!.type === "SpreadElement" || q!.type === "SpreadElement") return NO;
      const a = ev(p!, env);
      const b = a === NO ? NO : ev(q!, env);
      return b === NO ? NO : Math.imul(a as number, b as number);
    }
    default:
      return NO;
  }
}

/**
 * Value of `n` when it reads a seed and gives one answer for every sample.
 * `undefined` means "not an opaque constant": leave the node alone.
 */
export function opaqueValue(n: Expression, seeds: Seed[]): { value: Val } | undefined {
  if (!seeds.length || n.type === "Literal") return undefined;
  const rounds = Math.max(...seeds.map((s) => s.samples.length));
  let first: Val | typeof NO = NO;
  read = new Set();
  for (let i = 0; i < rounds; i++) {
    const env = new Map(seeds.map((s) => [s.name, s.samples[i % s.samples.length]!] as const));
    const v = ev(n, env);
    if (v === NO) return undefined;
    if (i === 0) first = v;
    else if (!Object.is(v, first)) return undefined;
  }
  const varying = seeds.filter((s) => s.samples.length > 1 && read.has(s.name));
  return read.size && varying.length < 2 && first !== NO ? { value: first } : undefined;
}
