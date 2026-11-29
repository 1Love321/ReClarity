import { expect, test } from "bun:test";
import { regressions, type Result } from "../../../docs/benchmark/compare.ts";

const cell = (behaviour: string) => [{ arm: "plain", behaviour: "equal" }, { arm: "reclarity", behaviour }];
const run = (version: string, js: string, release: string, rea?: string): Result => ({
  date: "2026-11-29",
  versions: { [version]: { js: { s1: cell(js) }, release: { asar: cell(release) }, ...(rea ? { rea: { status: rea } } : {}) } },
});

test("a lost correct answer or a worse measured REA status is a regression; a newer BLA with the same results is not", () => {
  const recorded = run("3.5.9", "equal", "equal", "ok");
  expect(regressions(recorded, run("3.6.1", "equal", "equal", "ok"))).toEqual([]);
  expect(regressions(recorded, run("3.6.1", "crash", "equal", "ok"))).toEqual(["lost a correct answer: js:s1"]);
  expect(regressions(recorded, run("3.6.1", "equal", "diff", "limit"))).toEqual(["lost a correct answer: release:asar", "REA status on the clean copy: ok -> limit"]);
  expect(regressions(run("3.5.9", "crash", "equal", "limit"), run("3.6.1", "equal", "equal", "ok"))).toEqual([]);
});

test("a new run without a REA status does not fail on REA", () => {
  expect(regressions(run("3.5.9", "equal", "equal", "ok"), run("3.6.1", "equal", "equal"))).toEqual([]);
});
