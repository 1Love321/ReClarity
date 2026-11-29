# Technique table

Each BLA trap, how ReClarity sees it, how it cleans it, and the REA step it protects. Shapes are pinned to BLA 3.1.0; the long form with weights is in [signatures.md](../skills/anti-bla/references/signatures.md).

JS, Electron, Python, PyInstaller bundles, SQLite, models, PCAP, EVM, Flutter, WASM, Go, Rust and BEAM are built.

| BLA technique | REA step it hits | Seen by (`scan.ts`) | Cleaned by | Status |
| --- | --- | --- | --- | --- |
| Opaque predicates on a seed constant | `analyze_javascript_application` (all JS limits) | `opaque_predicate` | `fold-js.ts` folds predicates that give one answer for every seed value, drops the dead branch | built |
| Decoy clusters kept alive by `void [...]` | JS call graph | `keepalive_array` | `fold-js.ts` removes declarations no live code reaches, and literal-argument calls to sink functions (no `this`, `throw`, loop, member access, recursion or call to a non-sink; only own locals and private state) | built |
| Ternary chunk strings | `primitive-candidates` (256) | `ternary_chunks` | `fold-js.ts` folds the chunk conditions | built |
| String doubling | `primitive-bytes` (1 MiB) | `string_doubling` | `fold-js.ts` removes the unread doubling chain | built |
| Getter rings | `getter-expansion` (512) | `getter_ring` | Removed when unreached | built |
| Selector pyramid | `alias-selections` (512) | `selector_pyramid` | Removed when unreached | built |
| Shadow logic, honeypots, evidence lures | Evidence contract | `bait_text`, `enclave_words` | Plain JS only (`coverage.ts` does not cover ASAR). `coverage.ts`: not run and unreferenced and trap words = decoy suspect, quarantined. Ran but carries trap words = `bait_ran`, listed, never an Observation | built |
| Obligation flood | Reconstruction obligation ledger | none (it is in REA output) | `guard.ts` `fixtureTargets`: fixtures for `run` statements only, at most 200 | built |
| Electron IPC decoys | IPC pairing | `decoy_ipc` | Plain JS only (`coverage.ts` does not cover ASAR). Kept by `coverage.ts` when the channel fires; suspect when not run and trap-worded | built |
| ASAR header flood | `REA_ASAR_MAX_HEADER_BYTES` (16 MiB) | `asar_header_flood` | `sanitize.ts` drops every entry under a directory that holds 100 or more of them (count is ours), that no file of a kept directory names and that holds no platform name (`package.json`, `__init__.py`, `node_modules`: Node's and Python's own), plus the #40 repeated-byte groups with the same platform guard; `reaEnv` names the limit that reads the original | built |
| Fuse decoys | sentinel limit (32 per slice) | `fuse_decoy` | `sanitize.ts` zeroes decoy sentinels (wire byte `9`); real blocks stay | built |
| BLA config files | none | `config_file` | `sanitize.ts` drops them from the copy | built |
| Embedded source map with bait text | JS evidence | none | `fold-js.ts` strips the `sourceMappingURL` data URL after folding | built |
| Hardened inline scripts in HTML | JS evidence in the page | `opaque_predicate` and the rest of the JS rows | `fold-js.ts` runs the JS fold on each inline `<script>` (no `src`, JS type) of `.html` and `.htm` files; other scripts and markup stay byte for byte | built |
| SQLite honey tables and `GENERATED ... VIRTUAL` trap columns | `inspect_sqlite_database` | `sqlite_honey` | `sanitize.ts` (`lib/sqlite.ts`) drops BLA's five honey tables and its view, only when name and full column list match; vacuums the copy; a database with a live `-wal` or `-journal` is copied unchanged | built |
| Model JSON nesting (safetensors, GGUF) | `inspect_model_artifact` (nesting 32) | `model_nesting_breaker` | `sanitize.ts` (`lib/model.ts`) removes the extra descriptor key (or the GGUF key) that is deeper than 32 and holds BLA's literal note, and the `enclave.*` bait entries; tensor bytes are copied unchanged | built |
| PCAP flood | `inspect_pcap_capture`, tshark JSON (8 MiB) | `pcap_flood` | `sanitize.ts` (`lib/pcap.ts`) drops frames whose whole shape is BLA's; real frames stay byte for byte; classic libpcap only (BLA 3.1.0 does not write pcapng) | built |
| EVM trailer and JUMPDEST filler | `inspect_evm_interface` (4 MiB input) | `evm_trailer` | `sanitize.ts` (`lib/evm.ts`) removes BLA's metadata and the filler run; raw and hex carriers | built |
| Flutter pool and snapshot-hash decoys | `identify_flutter_build` (64 hashes) | `dart_pool_decoy` | `sanitize.ts` (`lib/dart.ts`, `lib/zip.ts`) zeroes the decoy ranges in a native binary or in `libapp.so` inside an APK (the copy of an APK has no signature) | built |
| WASM alias exports and decoy custom sections | `inspect_wasm_artifact` (interface budget, 32 MiB) | `wasm_export_flood`, `wasm_decoy_sections` | `sanitize.ts` drops alias exports of real functions (`enclave_export_*`, `bla_enclave_verify_*`) unless host JS names them, and `bla.*`, `enclave.attestation.*` and honey `name` sections. Code, types, imports and real exports stay byte for byte | built |
| Go build-info plant | `inspect_go_binary` (1 MiB build info, module framing) | `go_buildinfo_flood` (claim over 1 MiB, or `[BLA-GO-MAPPED]` marker) | `sanitize.ts` zeroes the planted header through the `[BLA-GO-MAPPED]` marker, at bankrupt and balanced intensity. BLA overwrote the real build info, so it is not recovered | built |
| Rust rustc hash flood, native shield trailer | `inspect_rust_binary` (64 rustc hashes) | `rustc_hash_flood`, `native_shield_trailer` | `sanitize.ts` cuts the appended `[BLA-NATIVE-SHIELD-V1]` trailer and zeroes decoy `/rustc/<hash>/library/core/src/enclave*.rs` hashes when over 64 | built |
| `.enclave` code island (BLA 3.4.3): one mapped section of decoy code, RTTI names, fuse and rustc decoys | not measured | `enclave_code_island` (a section named `.enclave` with a byte other than zero) | `sanitize.ts` (`lib/native.ts` `enclaveSections`) zeroes the file bytes of that section in a PE and in an ELF shared library (32 and 64 bit). The section header and the file layout stay: the copy still parses, and each other section is byte for byte the input | built |
| BEAM chunk flood and canary atoms | `inspect_erlang_beam` (64 chunks, 4096 atoms) | `beam_chunk_flood` | `sanitize.ts` drops chunks that start with `[BLA-BEAM-SHIELD]` and the canary atoms at the end of the atom table. Code, ExpT, ImpT and the atoms before the canary stay | built |
| Runtime guard (CDP, Frida, `--inspect` detection; self-seal `NODE_OPTIONS` digest) | runtime capture | `runtime_guard` (BLA's own markers: `inspectorObserved`, `cdpShapeBudgetGuard_`, `fridaCaptureSaturator_`, `__puppeteer_evaluation_script__`) | Not cut from the copy. `runtime-guard.ts` runs each entry in the sandbox with nothing attached (twice, to find what varies) and once per probe (`inspect`, `node-options`, `remote-debugging`, `cdp`, `frida`). It reports every channel that differs (stdout, stderr, exit, files, IPC, children, connects, added globals) and the code that ran in only one run. The not-attached run is the observation | built |
| Python tarpit in `.py` source: decoy defs `<domain>_<hex4>`, shared slot and state int, warm-up call, opaque-false guards and slot touches woven into real defs | Python call graph and constants | `python_tarpit` (state int, slot and 3+ decoy defs) | `coverage.ts` runs the program under coverage.py in bwrap. A top-level statement goes only if its text matches a BLA shape, no live code in any file names it, and (for defs) its body never ran. Weave lines in real defs go when their decoys go | built |
| Python `.pyc` decoy code objects `<stem>_<1000-9999>` and honey trailer | `inspect_python_pyc` (trailing bytes error, 16384 objects) | `pyc_decoy_code`, `bait_text` | `sanitize.ts` runs `lib/pycclean.py` in bwrap with the interpreter that matches the magic. It drops code objects that have a BLA stem, no args or names, `(None,)` consts, and no bytecode reference, then the trailer of marshal strings. Other trailers stay. No coverage run: nothing references these objects, so they cannot run | built |
| PyInstaller bundle of hardened Python (onefile or onedir) | `PyInstallerArtifactReader` (inventory only: it lists `PYZ.pyz`, not the code inside) | `pyc_decoy_code` per `.pyc` inside the bundle | `sanitize.ts` unpacks the bundle with pyinstxtractor-ng 2026.7.3 in bwrap, cleans every `.pyc` as in the row above and writes a folder, not a rebuilt bundle. The raw `PYZ.pyz` is left out because it still holds the decoys. The PYZ stores only code objects, so a `.pyc` trailer does not survive bundling. Read the folder's `.pyc` files with `inspect-python-pyc`. Needs the network once for the extractor venv | built |
### BLA 3.6.1 weave: what folds and what stays

BLA 3.6.1 weaves decoy calls into real app classes. Each call sits behind a guard on a frame seed that derives from a runtime value: a constructor argument, a call parameter, or a global read. The fold removes a guard only when it gives one answer for every value the holder can hold. A seed whose value is fixed in the file (`const S = 0x4f | 1`) folds exactly; a guard on a call parameter does not, and the call stays.

| BLA 3.6.1 weave piece | REA step it hits | What ReClarity does | Status |
| --- | --- | --- | --- |
| Decoy calls behind fixed-odd seeds (`const S = 0x4f | 1`) | `primitive-bytes`, `primitive-candidates`, `getter-expansion` | `fold-js.ts` reads the literal seed and folds the guards (added for 3.6.1). On the fixture build it folds 190 predicates and 280 branches, and the copy goes from 661520 B to 411926 B | built |
| Selector pyramid chain behind a call parameter (`const aN = _flag ? aN-1?.x : aN-1?.y`) | `alias-selections` (512) | Kept: `_flag` is a runtime value, so no static proof is dead. REA still reports `limited` with `alias-selections` on each file | documented (residual) |

On the fixture app (REA 6.10.1, seed `s1`), the REA output on the clean copy goes from 64.4 MB to 58.3 MB with the literal-seed fold. The per-file record keeps only `alias-selections`; `primitive-bytes` and `primitive-candidates` clear. REA's own `semantic_precision.*` parameters (next-call controls) reduce the budget further only inside each limit: raising them 8 to 16 times did not clear `alias-selections` or `primitive-candidates`, and a 1,000,000 / 1 GiB budget made REA exit 1 in its worker.

## What stays

A clean copy keeps everything it cannot prove dead:

- Code that only runs on rare input is "not run". It is kept.
- Not-run code that carries trap words but that kept code still names is kept.
- Code that ran is kept, bait words or not. It is marked `bait_ran`, so it never counts as an Observation. The exceptions are a sink call and a shadow-runtime block that `fold-js.ts` proves have no effect (see the table and `docs/proof.md`).
