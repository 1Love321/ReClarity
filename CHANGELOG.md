# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org).

## [Unreleased]

### Fixed (text formats of BLA 3.2 and later)

- `sanitize.ts` cleans a source map, an Apple plist, a PTX file, a UF2 file, a JVM class file and a `.pyc` honey trailer of `u` records, or says "reported, not cleaned" (refs #81). Before, each of these was found by `scan.ts` and copied unchanged, so each scored 20 to 60 after the clean.
- Source map: a bait map (valid v3 JSON, lure text or a shield marker, an enclave source name) becomes `{"version":3,"sources":[],"mappings":""}`, and the `//# sourceMappingURL=` line that names it is dropped from the JS file of the same tree. Any other map and line stay.
- Plist: the keys `BLAEnclave*`, `BLACanary*`, `BLATransport*` and `BLASystem*` and their scalar values are dropped from an XML plist. A key with a dict or array value stays and the action says so.
- PTX: the trailer from the `// [BLA-PTX-SHIELD]` line is cut when it holds only comments and `bla_tarpit_kernel_*` entries.
- UF2: the blocks with flag `not-main-flash` that start with `[BLA-UF2-SHIELD]` are dropped; the other blocks stay byte for byte.
- JVM class: each constant-pool Utf8 entry that nothing uses is emptied and the `BlaEnclave*` class attribute is dropped. Pool indexes and code do not move. `.class` files are no longer read as a Mach-O fat file (magic `CAFEBABE`) by the sanitize dispatch.
- `.pyc`: `lib/pycclean.py` accepts `u` (unicode) string records in the honey trailer, as the scout's `eng.pyc` (Python 3.14) holds them, and the action list reports a `.pyc` with BLA text whose trailer it does not drop.
- Python source: not cleaned. `sanitize.ts` copies a `.py` file with a tarpit or lure text unchanged and lists "reported, not cleaned"; `coverage.ts` removes the tarpit with a run as proof.
- Measured on the scout fixtures (scan score before, after the clean): source map folder 20, 0; plist 25, 0; PTX 25, 0; UF2 60, 0; JVM class 60, 0; `eng.pyc` 30, 0; `loader.py` 35, 35 (not cleaned). `java Hello` prints `sum=385` before and after; `plistlib.load` reads the cleaned plist; `node app.min.js` prints `sum=5`; `loader.py` prints the same lines with the cleaned `eng.pyc`.
- New test `tests/text-formats.test.ts`: one small hand-written file per cleaned format; the scan reports the id, and the clean copy has no shield text and still parses (the class file is also loaded by `java -Xverify:all` when `java` is on the PATH).

### Fixed (seal checks cut)

- The clean copy of a self-sealed or sidecar-entangled build runs again (refs #86). Before #76 the copy of a self-sealed build ran; since #76 it is a read view that throws `integrity check failed`, so the benchmark counted the seed `s4all` as `crash`.
  After: `lib/seal.ts` cuts the seal checks as one more shield. A top-level seal digest declaration (`var D = (measureIntegrityX() ^ ...) >>> 0`) gets the init `0`, a top-level sidecar check call (`(function () { ... integrity binding mismatch ... })();`) becomes `;`, and the prune removes the check functions. `fold-js.ts` reports `cutSeal` and `stats.sealChecksCut`.
  `decide.ts` proves the cut by a run: the original and the clean copy give the same stdout, stderr, exit status, files, children, connects and IPC. A copy that passes gets the verdict `hardened` with key 2 on. A copy that fails, or a seal check that `seal.ts` does not cut, stays a read view (`sealed`, `readView: true`), folded as before.
  Measured with BLA 3.6.1 (seed `m1`; `--self-seal` and `--self-seal --sidecar-entangle`, CJS and ESM): four of four give `hardened`, with the output of the plain app, the hardened app and the clean copy equal.

### Fixed (typecheck and CI)

- `bun run typecheck` exits 0 again, with no `!` (refs #87). `decide.ts` holds the proof of the clean copy in a local `proof` after `cleanCopy`, so the code after it reads a proof that cannot be `undefined`; the verdicts are the same.
- `.github/workflows/ci.yml` runs `bun run typecheck` and `bun test --timeout 60000` (in `skills/anti-bla`, `skills/setup-clarity` and `skills/untrusted-repo-read`) on each pull request and each push to `main`. `.sentrux/baseline.json` is the structural baseline of `sentrux gate`.

### Added (newest BLA)

- Benchmark run on BLA 3.6.1, the newest `bla-agents` release (refs #61, closes #61): `docs/benchmark/results/bla-3.6.1.json`. ReClarity: 4 of 5 JS seeds correct (`s4all` is a self-seal read view that does not run), 3 of 3 release files correct, release ASAR header 687 B. LASIK: 0 of 5 and 2 of 3. REA 6.10.1 on the hardened `s1` build: verdict `limited-real`, status `limit`. `BLA_VERSION` in `scan.ts` is now `3.6.1` (newest BLA checked); the signature shapes in `references/signatures.md` are still the 3.2.2 ones.
- `bench-lasik.ts` takes `--rea "<REA command with {target}>"` and records the verdict and the REA status (`ok`, `limit`, `failed` with a reason) of `run.ts` on the hardened `s1` build; stdin of REA is `/dev/null`, and `--rea-seconds` (default 600) bounds each REA run: a REA that does not end is killed and gives `failed`. `docs/benchmark/compare.ts` compares a new result with the latest recorded one and exits 1 when a JS seed or release file that ReClarity got right is lost, or when a measured REA status is worse; a run without a REA status never fails on REA. The workflow `.github/workflows/bla-newest.yml` (weekly and on demand) installs the newest `bla-agents` and REA 6.10.1, runs the benchmark with `--rea` and `--rea-seconds 1500`, and runs the comparison.

### Fixed (GGUF from BLA 3.6.1)

- The scan finds the shield in a GGUF file from BLA 3.6.1, and the clean copy removes it (refs #82).
  Before: `lib/model.ts` acted only when the file held the nesting breaker key `enclave.nesting.breaker` that BLA 3.1.0 writes. BLA 3.6.1 writes no breaker into a GGUF file, so the scan gave score 0 and level `none`, and the clean copy was byte-identical to the input (7,040 B) with the `BLA-MODEL-SHIELD` text in it.
  What BLA 3.6.1 adds (`dist/shields/formats/model.js`, `protectGgufBuffer`): the string keys `general.description` (value starts with `[BLA-MODEL-SHIELD] `; only when the file had no description), `enclave.delegation.manifest`, `enclave.canary.token.N`, `enclave.canary.transport.N` and `enclave.diagnostic.N`, and the u32 array `enclave.topology.slots`. It then re-pads the tensor data to the aligned start after the new tensor-info records (`rebuildGguf`).
  After: `scan.ts` reports `model_shield` (weight 40, count = entries) for a GGUF file with the tagged description or `enclave.delegation.manifest`; the id `model_nesting_breaker` stays for a file with the breaker. `sanitize.ts` removes the same keys (and `enclave.topology.slots`), then writes the tensor-info records, pads to the alignment (`general.alignment`, default 32) and copies the tensor data. Tensor bytes and tensor-info records are copied unchanged. A GGUF file with the 3.1.0 breaker is cleaned as before.
  Measured on the BLA 3.6.1 file `model.gguf` of the scout run: magic `GGUF`, version 3, tensor count 0 before and after; metadata count 28 before, 1 after; 7,040 B before, 96 B after (equal to the unhardened input, byte for byte); scan score 40 (`model_shield`) on the hardened file, where it was 0 before the fix, and 0 on the clean copy; `BLA-MODEL-SHIELD` count in the copy 0.
  A GGUF file whose tensor-info records or `general.alignment` cannot be read is left alone (copied unchanged, not reported).
  A new test builds a one-tensor GGUF file by hand with the BLA 3.6.1 keys: the scan reports the id, and the clean copy equals the unhardened file, has no shield text, and keeps the magic, version, tensor count and tensor bytes.

### Fixed (hardened HTML)

- The inline script of a hardened HTML page is cleaned (refs #60). Before: on the BLA 3.6.1 `s1` build, `src/index.html` stayed at 160,136 B. Its inline script (158,822 characters, 166 top-level statements: 25 `var`, 139 functions, 2 calls) kept the lure corpus, the digest function and the decoy functions. After: `src/index.html` is 23,894 B, and the inline script is 23,762 characters, 574 lines and 6 top-level statements. The markup outside the script is the same bytes as the input. In a stub with no host objects, the cleaned script shows `$12.50` in `#o`, and `window.__fmt(3)` gives `$3.00`, as the plain page does. The 6 statements that stay are the state object, `fmt`, the two program statements, and the two helper functions that BLA wove into `fmt` (the known weave residual).
- `run.ts` on the same build with REA (key 2): verdict `hardened`, 267 opaque tests folded, `runs: equal`, and `src/index.html` is listed as changed (160,136 B to 23,894 B). The sandbox run covers the JS entry, not the page: the page result above comes from a stub run of its inline script.
- Cause: BLA 3.6.1 declares every top-level name of the inline script with `var`, and `findSeeds` read only `const`, so nothing folded. `pruneJs` also never cut in a classic script. After: `findSeeds` accepts a `var` or `let` seed that nothing writes, in a module, a CommonJS file or an inline script of a closed page. `foldHtml` calls a page closed when it has no `<script src>`, no `on*=` handler, no `javascript:` URL, no `eval`, `Function` or `with`, and no computed read of the global object. In a closed page, `pruneJs` holds the names of the other inline scripts as roots, and it cuts two more kinds of statement that run at load. The first is the init block in the form `var X = function () { try { ... } catch (_) {} }();`. It may read the inspector URL (BLA 3.6.1), which does not run in a page. The second is a call statement such as `var X = f(1) ^ g(2);` that nothing reads. A call statement is cut only when its callees use no `this`, construct only arrays, and use only builtins that compute, and when a run in a frozen `node:vm` context ends without a throw and leaves the global object as it was. A page that is not closed keeps its declarations and gives a note.
- The JS files of the same build do not change (refs #60). `lib.js` (105,115 B) and `main.js` (146,620 B) are byte for byte the same as before. They still hold the corpus, the digest call and the init block. Lure text in JS files is issue #59.

### Fixed (self-sealed builds)

- Self-sealed builds get a folded copy for REA to read (refs #58, closes #58). Before: `fold-js.ts` folded nothing when two or more JS files carried the `--self-seal` check, and the s4all build (`--self-seal --llm-directives --weave-decoys`) stayed at 694,173 B. After: `fold-js.ts` folds the copy and the report carries `readView: true` with a note; `decide.ts` gives the verdict `sealed` with `readView: true` and `run.ts` sets `prepared` to the copy (when the copy lost bytes or entries; else REA reads the original). The copy is a read view: it does not run, because the seal fails when any byte changes. This covers the text check of `fold-js` and the newline probe of `decide.ts`. The original is never written. `run.ts` does not run REA a second time on a read view; give REA the path in `prepared`.
- A read view folds the seed that reads the seal digest, so the three exhaustion shields go (refs #78, closes #78). Before, a BLA 3.6.1 build with `--self-seal` kept all of them in the copy: 168 BPE token amplifier markers, 80 call-graph labyrinth nodes and 2 regex-worker magnets, with scan score 80 (ESM and CJS, with and without `--sidecar-entangle`). The seed `const S = L ^ seal >>> 0 ^ (check ? 1 : 0)` reads a digest that a call computes at run time, so `findSeeds` could not evaluate it and 14 roots stayed alive. After, in a read view only, `findSeeds` accepts that seed and reads the seal digest as 0, so S is the number it holds in the build without the seal. On the four sealed fixtures the three markers go to 0, the score goes from 80 to 70, and the folded copy is 129,080 to 131,105 B (was 320,207 to 325,367 B). A build that is not sealed folds as before. The copy still does not run, and a literal that only the build computes from the digest shows as in the digest-0 build.

### Fixed (sidecar-entangled builds)

- A build hardened with `--sidecar-entangle` and no `--self-seal` gets a folded copy for REA to read (refs #79; the issue names BLA 3.4.0 and later).
  Its entry file carries the tag `scn1-<32 hex>` and hashes its sibling files at run time.
  A clean copy that changed one of them throws `integrity binding mismatch`.
  Before: `scan.ts` had no finding for the seal, and `fold-js.ts` reported `selfSealed: false, readView: false`.
  After: `scan.ts` reports `sidecar_seal` (weight 25, 1 per JS file) for the tag or the error text.
  `fold-js.ts` reports `sidecarSealed: true` and `readView: true` when one JS file carries the seal, and its note names the sidecar seal.
  `decide.ts` gives the verdict `sealed` with `readView: true`, and `run.ts` sets `prepared` to the copy.
  The original is never written.
  A build without the seal scans, folds and reports as before.
- Measured on BLA 3.6.1 with two builds of `bla harden . --seed m1 --sidecar-entangle`.
  Build A hashes 5 siblings, and none is a JS file.
  Before, `run.ts` gave `limited-real` and the note "key 2 off: the clean copy does not behave like the original (it exited with 1)".
  After, it gives `sealed` with `sidecar_seal: 1`, and `prepared` is the copy (7,166,726 B to 106,915 B; `main.js` 171,360 B to 33,877 B).
  Build B is the build from the steps of the issue (row 5 of the report for #63), and it hashes a JS file (`model.js`).
  Before and after, `run.ts` gives `sealed` by the newline probe (7,332,639 B to 136,382 B; `main.js` 169,552 B to 33,193 B, `model.js` 167,721 B to 30,151 B).
  The reason now also names the sidecar seal.
- The clean copy does not run on either build: it exits with 1 and `integrity binding mismatch`.
  The cleaning changed `model.wasm` (6,880,361 B to 553 B), `data.sqlite` (45,056 B to 12,288 B) and `model.safetensors` (9,824 B to 72 B), and the entry hashes them.
  The hardened build prints `wasm 5`.
- Limit, measured and not changed: the seal does not hash the entry file.
  On build B with the 7 siblings byte-identical and only `main.js` folded, the copy runs and prints `wasm 5`, the output of the hardened build.
  The report calls the copy a read view in that case too.
  `docs/risks.md` has the row.

### Removed

- `fence.ts` no longer tells the agent to run ReClarity after a tool result that names a limit (refs #52). Before: `FAIL budget exceeded for bundle size (webpack performance budget)` in a Bash result of `npm test` gave "This looks like a capacity limit, not a result" and a `run.ts` command. After: the fence prints nothing for that text. It flags planted text only, in results and in the `error` text of a failed call. The `CAPACITY` pattern and the rebuild of the failed `rea` call are deleted. Only a REA call can start ReClarity.

### Fixed

- `scan.ts` and `sanitize.ts` handle the `.enclave` code island of BLA 3.4.3 in a PE file and in an ELF shared library (refs #80, closes #80).
  Before: the scan of the clean copy gave 0 findings, and the `.enclave` section stayed in the copy with its decoy code.
  After: `scan.ts` reports `enclave_code_island` (weight 40) for a section named `.enclave` that holds a byte other than zero.
  `sanitize.ts` zeroes the file bytes of that section (`enclave-section-zeroed`).
  The section header and the file layout stay, so the copy still parses.
  The scan of the copy then gives 0.
  BLA 3.6.1 made the two samples below.
  - PE32+ file (146,944 B): `sanitize.ts` zeroed 145,920 B.
    The scan before gave `fuse_decoy:34, rustc_hash_flood:68, enclave_code_island:1` and score 100; the scan after gave 0.
    `.text` and the headers are byte for byte the input, and `objdump -h` lists both sections.
    The `.exe` was not run.
  - ELF64 shared library (164,560 B): `sanitize.ts` zeroed 145,616 B, and the scan gave the same result before and 0 after.
    The other 25 sections are byte for byte the input.
    `readelf -S` lists the copy, and the copy still loads (`ctypes.CDLL`; `add(2,3)` gives 5).
  BLA plants the island without the section name in two cases.
  A PE section table can have no free 40-byte slot, or an ELF can have no section headers.
  The scan does not report these two.
  The test `formats.test.ts` uses a hand-built ELF shared object (64 and 32 bit) and a hand-built PE.
- `fold-js.ts` cuts bait text and forged agent turns that sit only in dead code, and lists the lure text that stays (refs #59, closes #59). Before, the fold copy of a BLA 3.6.1 build kept most of them (seed s1: `bait_text` 20 to 17, `agent_directive` 2 to 2). After, `lib/dead-text.ts` cuts a hit of the scan's own `BAIT` and `DIRECTIVE` words only when the code holding it cannot run: a comment, a statement after `return`, `throw`, `break` or `continue` (not when it declares a `var` or a function), or a local function or pure local declaration that no identifier names (not in a file that uses `eval`, `Function` or `with`); it repeats until no cut is left and prunes again. A cut statement becomes `;`. Text in code that may run stays byte for byte, and `FoldReport.liveText` (path, kind, count) and a note in the run report list it. The test `dead-text.test.ts` checks the cut, the report, and equal output of the original and the folded program. A forged `\n\nHuman:` turn is not a `DIRECTIVE` word (the fence hook flags it, not the scan), so it is not cut. Not measured on the 3.6.1 sample: it is not in this repo.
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
