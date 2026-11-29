# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added (newest BLA)

- Benchmark run on BLA 3.6.1, the newest `bla-agents` release (refs #61, closes #61): `docs/benchmark/results/bla-3.6.1.json`. ReClarity: 4 of 5 JS seeds correct (`s4all` is a self-seal read view that does not run), 3 of 3 release files correct, release ASAR header 687 B. LASIK: 0 of 5 and 2 of 3. REA 6.10.1 on the hardened `s1` build: verdict `limited-real`, status `limit`. `BLA_VERSION` in `scan.ts` is now `3.6.1` (newest BLA checked); the signature shapes in `references/signatures.md` are still the 3.2.2 ones.
- `bench-lasik.ts` takes `--rea "<REA command with {target}>"` and records the verdict and the REA status (`ok`, `limit`, `failed`) of `run.ts` on the hardened `s1` build. `docs/benchmark/compare.ts` compares a new result with the latest recorded one and exits 1 when a JS seed or release file that ReClarity got right is lost, or the REA status is worse. The workflow `.github/workflows/bla-newest.yml` (weekly and on demand) installs the newest `bla-agents`, runs the benchmark and the comparison.

### Fixed (self-sealed builds)

- Self-sealed builds get a folded copy for REA to read (refs #58, closes #58). Before: `fold-js.ts` folded nothing when two or more JS files carried the `--self-seal` check, and the s4all build (`--self-seal --llm-directives --weave-decoys`) stayed at 694,173 B. After: `fold-js.ts` folds the copy and the report carries `readView: true` with a note; `decide.ts` gives the verdict `sealed` with `readView: true` and `run.ts` sets `prepared` to the copy (when the copy lost bytes or entries; else REA reads the original). The copy is a read view: it does not run, because the seal fails when any byte changes. This covers the text check of `fold-js` and the newline probe of `decide.ts`. The original is never written. `run.ts` does not run REA a second time on a read view; give REA the path in `prepared`.

### Removed

- `fence.ts` no longer tells the agent to run ReClarity after a tool result that names a limit (refs #52). Before: `FAIL budget exceeded for bundle size (webpack performance budget)` in a Bash result of `npm test` gave "This looks like a capacity limit, not a result" and a `run.ts` command. After: the fence prints nothing for that text. It flags planted text only, in results and in the `error` text of a failed call. The `CAPACITY` pattern and the rebuild of the failed `rea` call are deleted. Only a REA call can start ReClarity.

### Fixed

- `fold-js.ts` folds the inline `<script>` bodies of `.html` and `.htm` files, in folders and in ASAR archives (refs #60, closes #60). Before, HTML was copied: on BLA 3.6.1 seed s1, `src/index.html` went from 253 B to 160,136 B and stayed at 160,136 B after ReClarity, while `lib.js` and `main.js` were folded. After, each script without `src` and with a JS type (none, `module`, `text/javascript` and the other JS MIME types) goes through the same `foldJs` as a `.js` file; other scripts and all markup stay byte for byte. The page still shows the same text (test `fold-html.test.ts`). A `<script>` inside an HTML comment is read as a tag (regex, no HTML parser).
- ASAR flood: the name search of the flood rule reads a file below a candidate directory only when each candidate directory above it has a name (refs #68). Before, a flood with fewer than 100 files per directory and the flood root in each body stayed: with 9,999 shard files under 101 directories the header was 18.7 MB, `sanitize.ts` gave `copied-asar-unchanged` with 10,001 entries, and REA stayed refused on the header. After: `asar-flood-dropped` with 9,999 entries under `enclave/`. The other rows of the issue and the BLA 3.6.1 result (48,000 dropped) do not change.
- ASAR flood: the drop rule no longer reads a path length BLA sets (refs #57). BLA 3.6.1 kept 10,000 of 48,000 flood entries by giving them paths of 195 to 199 chars under the 200-char rule. With the header over REA's 16 MiB limit, the cleaned copy now drops every entry under a directory that holds 100 or more entries, that no file of a kept directory names and that holds no platform name (`package.json`, `__init__.py`, `node_modules`); the repeated-byte groups of #40 get the same platform guard, so 100 or more equal small real files (`__init__.py`, `{"type":"commonjs"}`) stay. On the 3.6.1 release sample: 48,005 entries, 20,006,293 B header, 38,000 dropped before; 48,000 dropped now, 5 kept byte for byte, header 1309 B, and the copy runs the same as the plain and the hardened archive in Electron 45.5.0 (window title and page text).
- ASAR flood: when the header is over 16 MiB, `scan.ts` and `sanitize.ts` treat tiny entries (256 B or less) with repeated bytes (100 or more) as flood, and the cleaned copy drops them (refs #40). On the 21.6 MB sample the copy header went from 21662601 B to 12 B and REA finished (exit 0, verdict `ok`, 87 s); before, REA ran past the 1801 s cap. `run.ts` reports in its notes, per repeated group, the count, the size and the first 3 paths.
- `fence.ts` capacity hint is a complete `run.ts` command with `--work` and `--rea`, rebuilt from the failed `rea` call when it names a configured target (refs #38). One live Claude Code session ran it; REA failed on the cleaned copy because the 21.6 MB ASAR header stays above 16 MiB.
- `run.ts` runs REA with the `REA_ASAR_MAX_HEADER_BYTES` that `sanitize.ts` computes, and `isReaCapacityError` reads REA's text error on stdout. Before, REA's ASAR header error (text, on stdout) was not a capacity error. On the 21.6 MB sample REA then passed the header limit and did not finish in the 30 min cap. See `docs/auto-trigger.md`.
- `rea-record.ts` reads every shape that the toon encoder of REA 6.10.1 can write, in both forms (refs #54). Before, these shapes returned `{"limitHit":false}`: a quoted key that contains `:`, `[` or `{`; a list item that is itself a list; a wanted list with an element that is not a string; a table whose field name contains `}`; keys named like `Object.prototype` members; a wanted list written as a block; and a value with a line-separator character. After, `readReaRecord` reads each one, and it keeps only the string elements of a wanted list.
- A differential test (`rea-record-differential.test.ts`) generates 2,000 documents from a fixed seed and checks the reader against a path read of each document, in both forms: 0 mismatches. It needs the exact encoder of REA 6.10.1, so the dev dependency `@toon-format/toon@2.3.1` was added; before, the reader had no check against the real decoder.
- `run.ts` reads the result of REA before it makes a clean copy (`decide.ts`; refs #51, refs #54). Before: a scan score above 0 made a clean copy, REA read the copy, and the verdict was `cleaned` or `ok`. After: REA reads the original first. The verdicts are `clear`, `limited-real`, `hardened`, `sealed`, `capped` and `rea-failed`. REA reads a clean copy only when the copy lost bytes or entries and behaves like the original in the sandbox. On a plain build REA runs one time and there is no clean copy. On the BLA 3.6.1 build of the fixture app the verdict is `hardened`: the fold removed 40 opaque tests, 274 branches and 232 declarations, the copy went from 672576 B to 433060 B, the program output is equal, and REA wrote 64.4 MB on the copy and 72.4 MB on the original.
- `scan.ts` no longer flags an ASAR header over 16 MiB when the flood rules give no entry (refs #51). Before: a clean ASAR with a header of 25.5 MB had score 40 (`hardened`) and `run.ts` gave REA a copy. After: score 0, verdict `limited-real`, and the notes name `REA_ASAR_MAX_HEADER_BYTES` with the value that REA needs.
- `run.ts` writes the stdout of REA to `rea-1.stdout` and `rea-2.stdout` in the work folder. Before: the report held all of it in memory, 72 to 94 MB on a hardened build. After: the report gives the path of the file and the last 4000 characters.
- `fold-js.ts` reads a literal odd seed (`const S = 0x4f | 1`, BLA 3.6.1) and folds its guards (refs #56). Before, such constants were not seeds, so every guard on them stayed. On the fixture build the fold now removes 190 opaque tests and 280 branches (was 40 and 274); REA 6.10.1 output on the clean copy drops from 64.4 MB to 58.3 MB, and the per-file limit record keeps only `alias-selections` (`primitive-bytes` and `primitive-candidates` clear). The residual `alias-selections` limit comes from selector chains behind call parameters (runtime values), which no static proof can remove; documented in `docs/techniques.md` and `docs/risks.md`.

### Changed

- ASAR flood below REA's limit: `scan.ts` no longer reports a flood in an ASAR with a header of 16 MiB or less, and `sanitize.ts` copies that archive unchanged (refs #57). Before, 100 or more long-path tiny entries were cut at any size. The gate stays because the count rule without it also cuts real directories: on an electron-vite layout with 153 entries it drops 151, with `out/renderer/index.html`.
- `references/rea-env.md` lists REA 6.10.1's semantic limits as next-call parameters, not constants (their `controls` are in REA's own record). Observed: raising them 8 to 16 times keeps the limit `limited`, and a 1,000,000 / 1 GiB budget makes REA exit 1 in its worker (refs #56).

### Added

- BLA 3.5.x: `fold-js.ts` folds the digest seed (`const S = L | (F.length >= 0 && D === K ? 1 : 0)`) and its alias, and prunes the dead bindings; coverage cleaning removes the 3.5.x Python tarpit (base-36 name suffix, unannotated shared slot, builtins alias, prefixed honeypot names). On 3.5.9 samples `fold-js.ts` folded nothing before.
- `fold-js.ts` reports `selfSealed` when two or more JS files carry the `--self-seal` check (any fold made the build throw).
- `scan.ts` notes when a build uses shapes newer than the pinned BLA 3.2.2.
- `setup-clarity` installer registers `fence.ts` for `PostToolUseFailure`, so the fence sees failed REA calls.
- Live Claude Code check of the auto-trigger, with a hook log and a transcript in `docs/proof/`.
- `docs/benchmark/`: side-by-side harness (plain, LASIK, ReClarity) with raw results.
- `untrusted-repo-read` skill: `isolate.ts` writes a view copy where planted instructions in comment and doc spans become markers, plus `isolation.json`.
- `scan.ts` and `sanitize.ts` cover BLA 3.2.2 formats: DEX, IL2CPP, .NET, ZIP, APK, Bun sidecar and native headers.
- `fold-js.ts` removes BLA's decorative init block and shadow-heap churn calls. `pycclean.py` cleans tarpit bytecode and Python 3.7 and 3.8 `.pyc`.
- Open-source files: `LICENSE` (MIT), `setup.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue forms, PR template, `CODEOWNERS` and `dependabot.yml`.
- `decide.ts` gives the verdict of one result of REA. Key 1 is the limit in the result of REA: its record, or a capacity error. Key 2 is proof from the sandbox: the clean copy lost bytes or entries, and it behaves like the original. A build that fails on one added newline in a copy is `sealed`, and nothing is folded. Before: no file made this decision, and `run.ts` decided from the scan score. After: the report of `run.ts` has `decision` with `limit`, `proof` and notes.
- `rea-record.ts` reads the record that REA 6.10.1 writes, in JSON and in toon form: a refusal (`code: truncated`, with the setting and the value it needs) or a run with status `limited` (https://github.com/i098/ReClarity/pull/66). Before: `isReaCapacityError` knew a limit of REA only from error text, and a run with status `limited` and exit 0 was a success. After: `readReaRecord` returns `limitHit`, the limit and the value, and `isReaCapacityError` reads the record by path.

## [0.1.0] - 2026-11-08

### Added

- `anti-bla` skill: scan, sanitize, fold-js, coverage, runtime-guard, guard, run and bench tools.
- Clean copies for JavaScript, Python (`.pyc`, PyInstaller), SQLite, models, PCAP, EVM and Flutter targets.
