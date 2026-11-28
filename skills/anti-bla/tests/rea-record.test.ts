import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isReaCapacityError } from "../scripts/guard.ts";
import { readReaRecord, type ReaRecord } from "../scripts/rea-record.ts";

// The fixtures are real REA 6.10.1 output of `rea analyze-javascript-application /fx/<name> [--json]`, unchanged.
//   plain    package.json and index.js (6 lines)
//   spoof    plain, and index.js holds one string that copies REA's limit lines (toon and JSON) in its own text
//   limited  plain after `bla harden . --seed s1-fixture` (BLA 3.6.1), read with `--max-semantic-nodes 25
//            --max-semantic-unknowns 25 --max-semantic-nodes-per-file 25 --max-semantic-unknowns-per-file 25`
//   refusal  an ASAR with 52,002 files and a header of 17,769,581 B; REA admits 16 MiB and exits 1
const fixture = (name: string): string => join(import.meta.dir, "fixtures/rea-record", name);
const read = (name: string): string => readFileSync(fixture(name), "utf8");

const limited: ReaRecord = { limitHit: true, kind: "coverage", status: "limited", limits: ["alias-selections", "primitive-bytes", "primitive-candidates"] };

describe("key 1: REA's limit record, read by path", () => {
  test("a plain build: no limit, in both forms, from a file and from text", () => {
    for (const form of ["json", "toon"]) {
      const name = `plain.${form}`;
      expect(readReaRecord({ file: fixture(name) })).toEqual({ limitHit: false });
      expect(readReaRecord(read(name))).toEqual({ limitHit: false });
    }
  });

  test("a BLA 3.6.1 build: REA is limited, and it names its limits", () => {
    for (const form of ["json", "toon"]) {
      const name = `limited.${form}`;
      expect(readReaRecord({ file: fixture(name) })).toEqual(limited);
      expect(readReaRecord(read(name))).toEqual(limited);
    }
  });

  test("a large clean ASAR: REA refuses, and it says which value its setting needs", () => {
    const refusal: ReaRecord = { limitHit: true, kind: "refusal", admission: "asar-header", setting: "asar.max_header_bytes", effectiveValue: 16777216, requiredValue: 17769592 };
    for (const form of ["json", "toon"]) {
      const name = `refusal.${form}`;
      expect(readReaRecord({ file: fixture(name) })).toEqual(refusal);
      expect(readReaRecord(read(name))).toEqual(refusal);
      expect(readReaRecord(`${read(name)}\n`)).toEqual(refusal); // a blank line at the end changes nothing
    }
  });

  test("a target string that copies REA's limit line does not count", () => {
    for (const form of ["json", "toon"]) {
      const text = read(`spoof.${form}`);
      expect(text).toContain("status: limited"); // the copy is in the output
      expect(readReaRecord(text)).toEqual({ limitHit: false });
    }
  });

  test("quoted keys with :, [ and { and keyless list blocks do not break the walk, in toon", () => {
    const text = [
      "tool: rea",
      "version: 6.10.1",
      "normalized_result:",
      "  graph:",
      "    nodes[1]:",
      '      - id: "a,b"',
      "        observations[1]:",
      "          - kind: source",
      "            properties:",
      "              analysis_coverage:",
      "                examination:",
      "                  status: limited",
      '                  reason: ""',
      "                  semantic_resource_limits[2]: alias-selections,primitive-bytes",
      "            noise:",
      '              "a: b"[3]:',
      "                - [1]: 2",
      "                -",
      "                - [0]:",
      '              "x[y]": inside',
      '              "z{w}":',
      '                "k[1]"[1]:',
      "                  - [1]: 0",
      '              "line\\nbreak": "[]"',
    ].join("\n");
    expect(readReaRecord(text)).toEqual({ limitHit: true, kind: "coverage", status: "limited", limits: ["alias-selections", "primitive-bytes"] });
  });

  test("a list item that is itself a list, with items below it, does not break the walk, in toon", () => {
    const text = [
      "tool: rea",
      "version: 6.10.1",
      "normalized_result:",
      "  graph:",
      "    nodes[1]:",
      '      - id: "a,b"',
      "        observations[1]:",
      "          - kind: source",
      "            properties:",
      "              analysis_coverage:",
      "                examination:",
      "                  status: limited",
      '                  reason: ""',
      "                  semantic_resource_limits[2]: alias-selections,primitive-bytes",
      "    edges[2]:",
      "      - [1]: -1",
      "      - [3]:",
      "        - [1]: 0",
      "        - 1e+21",
      '        - [2]: "true",null',
    ].join("\n");
    expect(readReaRecord(text)).toEqual({ limitHit: true, kind: "coverage", status: "limited", limits: ["alias-selections", "primitive-bytes"] });
  });

  test("a wanted list with elements that are not strings loses them, but keeps the record, in json", () => {
    const text = '{"tool":"rea","version":"6.10.1","normalized_result":{"graph":{"nodes":[{"id":"a,b","observations":[{"kind":"source","properties":{"analysis_coverage":{"examination":{"status":"limited","reason":"","semantic_resource_limits":["alias-selections",7,null,{"x":1},"primitive-bytes"]}}}}]}]}}}';
    expect(readReaRecord(text)).toEqual({ limitHit: true, kind: "coverage", status: "limited", limits: ["alias-selections", "primitive-bytes"] });
  });

  test("a file of more than one chunk (1 MiB) gives the same record, in both forms", () => {
    const dir = mkdtempSync(join(tmpdir(), "antibla-rea-record-"));
    try {
      const padding = JSON.stringify("é€𝄞\"\\".repeat(150_000)); // about 2 MB, with escapes and characters of 2, 3 and 4 bytes
      writeFileSync(join(dir, "big.json"), `{"padding":${padding},${read("limited.json").slice(1)}`);
      writeFileSync(join(dir, "big.toon"), read("limited.toon").replace("\n", `\npadding: ${padding}\n`));
      for (const form of ["json", "toon"]) expect(readReaRecord({ file: join(dir, `big.${form}`) })).toEqual(limited);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a build with more than one source: the record is the first source that REA did not examine in full", () => {
    const sources = (...statuses: string[]): string =>
      `{"normalized_result":{"graph":{"nodes":[${statuses.map((status) => `{"observations":[{"properties":{"analysis_coverage":{"examination":{"status":"${status}","semantic_resource_limits":${status === "limited" ? '["alias-selections"]' : "[]"}}}}}]}`).join(",")}]}}}`;
    expect(readReaRecord(sources("complete", "limited"))).toEqual({ limitHit: true, kind: "coverage", status: "limited", limits: ["alias-selections"] });
    expect(readReaRecord(sources("complete", "not-examined"))).toEqual({ limitHit: true, kind: "coverage", status: "not-examined", limits: [] });
    expect(readReaRecord(sources("complete", "complete"))).toEqual({ limitHit: false });
  });

  test("output that is not one complete REA document gives no record", () => {
    expect(readReaRecord({ file: fixture("no-such-file.json") })).toEqual({ limitHit: false });
    expect(readReaRecord("")).toEqual({ limitHit: false });
    const refusal = read("refusal.json").trimEnd();
    expect(readReaRecord(refusal.slice(0, -2))).toEqual({ limitHit: false }); // all fields are there; the document is not closed
    expect(readReaRecord(`report\n${read("refusal.toon")}`)).toEqual({ limitHit: false });
  });
});

describe("guard retry with the record", () => {
  test("a refusal counts by path, also when REA changes its message text", () => {
    const quiet = (text: string): string => text.replace(/^(message|  action|  detail): .*$/gm, '$1: "x"').replace(/"(message|detail|action)":"[^"]*"/g, '"$1":"x"');
    for (const form of ["json", "toon"]) {
      const real = read(`refusal.${form}`);
      const neutral = quiet(real);
      expect(isReaCapacityError(1, real, "")).toBe(true);
      expect(isReaCapacityError(1, neutral, "")).toBe(true); // only the record by path knows this one
      expect(isReaCapacityError(1, neutral.slice(0, neutral.search(/"limit":|^ {2}limit:/m)), "")).toBe(false); // no record: no retry
      expect(isReaCapacityError(0, neutral, "")).toBe(false);
    }
  });
});
