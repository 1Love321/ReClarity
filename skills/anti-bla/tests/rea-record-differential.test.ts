import { describe, expect, test } from "bun:test";
import { decode, encode } from "@toon-format/toon";
import { readReaRecord, type ReaRecord } from "../scripts/rea-record.ts";

// Differential check of the reader on generated documents. Each document goes to the reader in both forms: the JSON
// text (`JSON.stringify`) and the toon text (`encode(doc, { indent: 2 })`, the toon encoder that REA 6.10.1 ships). The
// reference is a read by explicit path of the document. The generator has a fixed seed, so a failure shows the same
// documents each time. REA 6.10.1 does not write each shape here today, but its encoder can write all of them.

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Obj = { [key: string]: Json };

let seed = 0x6d2b79f5;
/** mulberry32: a number from 0 to less than 1. */
const rnd = (): number => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), seed | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
/** 0 to `max`. */
const count = (max: number): number => Math.floor(rnd() * (max + 1));
const pick = <T>(items: readonly T[]): T => items[count(items.length - 1)]!;
/** Up to `n` distinct items of `items`, in the order of `items`. Two objects with the same keys then have the same order. */
const some = <T>(items: readonly T[], n: number): T[] => [...new Set(Array.from({ length: n }, () => count(items.length - 1)))].sort((a, b) => a - b).map((i) => items[i]!);

const TEXTS_POOL = [
  "alias-selections", "asar-header", "status: limited", "code: truncated", "a,b", "a: b", "[1]{x:1}: y", "key[2]: a,b", "{}", "[]", "null", "true", "1e5", "05",
  "line1\nline2", "tab\there", " lead", "trail ", '"""', "\\", "emoji 😀 é ü", "\u0000\ufeff", "a}b", "}", "-dash", "", "\u2028\u2029\ud800", "x".repeat(3000),
];
const NUMBERS = [0, 1, -1, 16777216, 17769592, 3.25, -0.5, 1e21, 1e-7, 123456789012, 5e-324, 1.5e300, 1e21 + 1, 100000000000000000000];
/** Keys of the noise objects. A key with `:`, `[` or `{` is one that toon quotes. A key of `Object.prototype` is one
 * that a map of names can have. */
const KEYS = [
  "k", "id", "a.b", "a: b", "x[y]", "z{w}", "}", "a}b", 'q"q', "", "1", "05", "é", " lead", "k-1", "line\nbreak", "status: limited", "semantic_resource_limits",
  "examination", "normalized_result", "details", "code", "constructor", "toString", "valueOf", "hasOwnProperty", "__proto__",
];
const ROOT_EXTRA = KEYS.filter((key) => key !== "code" && key !== "details" && key !== "normalized_result");

const leaf = (): Json => {
  const r = rnd();
  return r < 0.55 ? pick(TEXTS_POOL) : r < 0.8 ? pick(NUMBERS) : r < 0.9 ? rnd() < 0.5 : null;
};
const object = (depth: number): Obj => Object.fromEntries(some(KEYS, count(4)).map((key) => [key, noise(depth + 1)]));
const primitives = (): Json[] => Array.from({ length: count(4) }, leaf);
/** An array of arrays. Toon writes each inner array on its `- ` line, or its items on the lines below. */
const lists = (depth: number): Json[] => Array.from({ length: 1 + count(2) }, () => (rnd() < 0.2 ? [] : rnd() < 0.5 ? primitives() : mixed(depth + 1)));
/** An array of rows with the same keys in the same order. Toon writes it as a table. */
const rows = (): Obj[] => {
  const fields = some(KEYS, 1 + count(2));
  return Array.from({ length: 1 + count(2) }, () => Object.fromEntries(fields.map((field) => [field, leaf()])));
};
const mixed = (depth: number): Json[] =>
  Array.from({ length: count(3) }, () => {
    const r = rnd();
    return r < 0.3 ? leaf() : r < 0.4 ? [] : r < 0.5 ? {} : r < 0.7 ? object(depth + 1) : array(depth + 1);
  });
const array = (depth: number): Json[] => pick([primitives, lists, rows, mixed])(depth);
const noise = (depth: number): Json => {
  const r = rnd();
  return depth > 2 || r < 0.35 ? leaf() : r < 0.6 ? object(depth) : array(depth);
};

const STATUSES = ["complete", "limited", "not-examined"] as const;
const NAMES = ["alias-selections", "primitive-bytes", "primitive-candidates", "a,b", "line1\nline2", "", "true", "05", "}", "x".repeat(3000)];
/** `semantic_resource_limits`: names, with a value that is not a name, or with a list in it. Toon writes the last one as a block. */
const limits = (): Json => {
  const names = (): Json[] => Array.from({ length: count(3) }, () => pick(NAMES));
  const r = rnd();
  return r < 0.1 ? pick(NAMES) : r < 0.55 ? names() : r < 0.75 ? [...names(), pick([7, null, true, 1e21] as const)] : mixed(3);
};
/** One document in the shape of the REA output: 1 to 3 sources, and sometimes a refusal at the root. */
const document = (): Obj => {
  const sources = Array.from({ length: 1 + count(2) }, () => ({
    id: leaf(),
    observations: Array.from({ length: count(2) }, () => ({
      kind: "source",
      properties: {
        name: leaf(),
        size: leaf(),
        analysis_coverage: { examination: { status: rnd() < 0.9 ? pick(STATUSES) : noise(3), reason: leaf(), semantic_resource_limits: limits() } },
      },
      ...object(1),
    })),
  }));
  const doc: Obj = {
    tool: "rea",
    version: "6.10.1",
    normalized_result: { graph: { nodes: sources, edges: noise(1) } },
    ...Object.fromEntries(some(ROOT_EXTRA, count(3)).map((key) => [key, noise(1)])),
  };
  if (rnd() < 0.4) {
    doc.code = "truncated";
    doc.details = {
      admission: rnd() < 0.7 ? pick(TEXTS_POOL) : leaf(),
      message: leaf(),
      limit: { setting: rnd() < 0.5 ? "asar.max_header_bytes" : leaf(), effective_value: 16777216, required_value: rnd() < 0.7 ? pick(NUMBERS) : leaf() },
    };
  } else if (rnd() < 0.2) doc.code = pick(["ok", "resource_constraint"]);
  return doc;
};

/** A type guard: `v` is an object, not an array. */
const isObj = (v: Json | undefined): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);

/** The reference: the record read by explicit path from the document. */
const reference = (doc: Obj): ReaRecord => {
  const details = isObj(doc.details) ? doc.details : undefined;
  const limit = isObj(details?.limit) ? details.limit : undefined;
  if (doc.code === "truncated" && details && limit && typeof details.admission === "string" && typeof limit.setting === "string" && typeof limit.effective_value === "number" && typeof limit.required_value === "number")
    return { limitHit: true, kind: "refusal", admission: details.admission, setting: limit.setting, effectiveValue: limit.effective_value, requiredValue: limit.required_value };
  let status: "limited" | "not-examined" | undefined;
  const limits = new Set<string>();
  const root = isObj(doc.normalized_result) ? doc.normalized_result : undefined;
  const graph = isObj(root?.graph) ? root.graph : undefined;
  for (const node of Array.isArray(graph?.nodes) ? graph.nodes : []) {
    if (!isObj(node)) continue;
    for (const observation of Array.isArray(node.observations) ? node.observations : []) {
      if (!isObj(observation)) continue;
      const properties = isObj(observation.properties) ? observation.properties : undefined;
      const coverage = isObj(properties?.analysis_coverage) ? properties.analysis_coverage : undefined;
      const examination = isObj(coverage?.examination) ? coverage.examination : undefined;
      if (!examination) continue;
      const first = examination.status;
      if (status === undefined && (first === "limited" || first === "not-examined")) status = first;
      const names = examination.semantic_resource_limits;
      for (const name of typeof names === "string" ? [names] : Array.isArray(names) ? names : []) if (typeof name === "string") limits.add(name);
    }
  }
  return status === undefined ? { limitHit: false } : { limitHit: true, kind: "coverage", status, limits: [...limits] };
};

const DOCS: Obj[] = Array.from({ length: 2_000 }, document);
/** For each document: its JSON text and its toon text. */
const TEXTS: [string, string][] = DOCS.map((doc) => [JSON.stringify(doc), encode(doc, { indent: 2 })]);

describe("key 1: the reader against a path read of generated documents", () => {
  test("the toon decoder reads back each generated document", () => {
    const changed = TEXTS.flatMap(([json, toon], n) => (JSON.stringify(decode(toon, { indent: 2 })) === json ? [] : [n]));
    expect(changed).toEqual([]);
  });

  test("the record is the same as the one of the path read, in the JSON form and in the toon form", () => {
    const bad: string[] = [];
    for (const [n, [json, toon]] of TEXTS.entries())
      for (const [form, text] of [
        ["json", json],
        ["toon", toon],
      ] as const) {
        const want = reference(DOCS[n]!);
        const got = readReaRecord(text);
        if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`#${n} ${form}: want ${JSON.stringify(want)}, got ${JSON.stringify(got)}\n${text.slice(0, 1500)}`);
      }
    expect(bad.length, `${bad.length} of ${TEXTS.length * 2} reads differ from the path read. The first:\n\n${bad.slice(0, 3).join("\n\n")}`).toBe(0);
  });
});
