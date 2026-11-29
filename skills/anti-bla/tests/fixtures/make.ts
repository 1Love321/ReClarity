// Hand-made, scaled-down copies of the BLA 3.1.0 shapes that are too big to commit
// (a real bankrupt ASAR is 17 MiB, a real fused binary 1.1 MiB). Shapes were read from a
// real `bla protect --intensity bankrupt` run; see references/signatures.md.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { buildAsar } from "../../scripts/lib/asar.ts";
import { SENTINEL } from "../../scripts/lib/fuses.ts";

export const FIXTURES = import.meta.dir;
export const readFixture = (name: string): Buffer => readFileSync(join(FIXTURES, name));

/** A stand-in for the entry file of a BLA `--sidecar-entangle` build without `--self-seal`: BLA's public seed tag and the text of its error (`shields/runtime/sidecar-entangle.js`, read in 3.6.1) in a check that never fires, and one seed predicate for the fold to remove. */
export const SIDECAR_SEALED_ENTRY = `const S = 4 | (1 === 1 ? 1 : 0);
if (S & 1) { console.log('x'); }
const tag = "scn1-602abb445a73216c8044bcdc78f3854b";
if (new Error("integrity binding mismatch").message.length < 0) throw 1;
`;

/** ASAR with the app files plus `decoys` "enclave shard" entries under one directory, with a header over REA's 16 MiB limit (the cleaner cuts only when REA refuses the archive as it is). */
export function floodAsar(decoys = 150): Buffer {
  const pad = "a".repeat(256);
  const real = [
    { path: "dist/main.js", node: {}, data: readFixture("main.js") },
    { path: "package.json", node: {}, data: Buffer.from('{"name":"tiny-notes","main":"dist/main.js"}') },
  ];
  const shards = Array.from({ length: decoys }, (_, i) => ({
    path: `enclave/shards/ring0-slot-a3e-${pad}_${i}.json`,
    node: { pad: "x".repeat(112 * 1024) } as never,
    data: Buffer.from(JSON.stringify({ shardId: i, enclaveCid: 16, attestationHash: "259b4b5f", delegated: true })),
  }));
  return buildAsar([...real, ...shards]);
}

/** Fake ELF holding one real fuse block (RunAsNode on) and `decoys` BLA decoy blocks. */
export function fuseBinary(decoys = 34): Buffer {
  const head = Buffer.alloc(4096);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(head);
  const block = (wire: string) => Buffer.concat([SENTINEL, Buffer.from([1, wire.length]), Buffer.from(wire, "latin1")]);
  const parts = [head, block("10110001")];
  for (let i = 0; i < decoys; i++) parts.push(Buffer.alloc(64), block(i % 2 ? "0100119r" : "01001199"));
  // pad past 1 MiB so the scan treats it as a native executable worth reading
  parts.push(Buffer.alloc(1 << 20));
  return Buffer.concat(parts);
}

// ---- data formats ----
// Real BLA 3.1.0 output (bla-agents, commit 41345ff, `intensity: balanced|stealth`, seed "fixture-1"), made once
// with the shield functions and saved next to the plain input it came from:
//   app.sqlite / app.bla.sqlite   buildSampleSqliteDatabase() / protectSqliteBuffer
//   tiny.safetensors / .bla.      buildSafetensorsBuffer() / protectSafetensorsBuffer
//   tiny.gguf / .bla.             a 3-key GGUF v3 / protectGgufBuffer
//   app.pcap / app.bla.pcap       one UDP frame / protectPcapCaptureBuffer (stealth: 4 HTTP + 4 DNS frames)
//   app.evm / app.bla.evm         solc-style runtime code / protectEvmBytecodeBuffer
// The bankrupt size of these shields is megabytes (EVM 4 MiB filler), so that part is built here from BLA's
// source shape instead: `evmWithFiller`.
// Flutter: app.flutter.so is BLA's own `buildMappedGoFlutterElfFixture()` (a 51 KB ELF64 with .go.buildinfo and
// .isolate sections); app.bla.flutter.so is `protectNativeBinary(plain, { intensity: "balanced", seed: "fixture-1" })`
// on it (182 KB: Dart trailer pool, mapped isolate pool, Go build info, chaff).

/** Tiny deterministic hex source, in place of BLA's seeded PRNG. */
const hexOf = (n: number, salt: number): string => (Math.imul(salt + 1, 2654435761) >>> 0).toString(16).padStart(8, "0").repeat(Math.ceil(n / 8)).slice(0, n);

/** BLA `maximum`/`bankrupt` EVM shape: real code, JUMPDEST filler, BLA trailer. */
export function evmWithFiller(fillerBytes: number): Buffer {
  const plain = readFixture("app.evm");
  const protectedCode = readFixture("app.bla.evm");
  // real balanced output is the plain code followed by BLA's trailer: lift the trailer off it
  return Buffer.concat([plain, Buffer.alloc(fillerBytes, 0x5b), protectedCode.subarray(plain.length)]);
}

/** A 1.1 MiB ELF-looking Flutter library with real Dart-like strings and no BLA plant: a look-alike that must have no decoys. */
export function flutterLookalike(): Buffer {
  const head = Buffer.alloc(4096);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(head);
  const body = Buffer.alloc(1 << 20);
  let at = 64;
  for (const t of ['Dart VM version: 3.5.4 (stable) (Mon Oct 14 2024) on "linux_x64"\0', "package:notes_app/main.dart\0", "NotesHomePage\0"]) {
    at += Buffer.from(t, "latin1").copy(body, at) + 16;
  }
  return Buffer.concat([head, body]);
}

// Real BLA output, small enough to commit (BLA 3.1.0, commit 41345ff, seed "fixture-1"):
//   tiny.wasm      hand-assembled module: add and mul over two i32
//   tiny.bla.wasm  protectWasmBinary(tiny.wasm, { intensity: "maximum", preserveExports: ["add", "mul"] })
//   tiny.beam      hand-assembled BEAM form: AtU8 (3 atoms), Code, StrT, ImpT, ExpT, LocT
//   tiny.bla.beam  protectErlangBeamBuffer(tiny.beam, { intensity: "balanced" })
//   go.elf         buildMappedGoFlutterElfFixture() from BLA: ELF64 with a .go.buildinfo and an .isolate section
//   go.bla.elf     protectNativeBinary(go.elf, { intensity: "balanced" })
// The oversize Go claim and the rustc flood below are rebuilt from the same BLA source shapes, because a real
// bankrupt build is 1.1 MiB.

/** Section of a WASM module. Bodies under 128 bytes, so every length is one LEB128 byte. */
export const wasmSection = (id: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([id, body.length]), body]);
export const wasmCustom = (name: string, body = Buffer.alloc(0)): Buffer => wasmSection(0, Buffer.concat([Buffer.from([name.length]), Buffer.from(name), body]));

/** `tiny.wasm` with its export section replaced: `[name, function index]` pairs, then extra sections at the end. */
export function wasmWith(exports: [string, number][], ...after: Buffer[]): Buffer {
  const tiny = readFixture("tiny.wasm");
  const entries = exports.map(([n, i]) => Buffer.concat([Buffer.from([n.length]), Buffer.from(n), Buffer.from([0, i])]));
  return Buffer.concat([tiny.subarray(0, 22), wasmSection(7, Buffer.concat([Buffer.from([exports.length]), ...entries])), tiny.subarray(37), ...after]);
}

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};
const pad4 = (b: Buffer): Buffer => Buffer.concat([b, Buffer.alloc((4 - (b.length % 4)) % 4)]);
export const beamChunk = (name: string, payload: Buffer): Buffer => Buffer.concat([Buffer.from(name, "latin1"), u32(payload.length), pad4(payload)]);
/** Classic atom table: count, then a length byte and name per atom. */
export const beamAtoms = (names: string[]): Buffer => Buffer.concat([u32(names.length), ...names.map((n) => Buffer.concat([Buffer.from([n.length]), Buffer.from(n)]))]);
/** OTP 28 atom table: negative count, then a compact length (one byte under 16, else two bytes) and name per atom. */
export const beamAtomsCompact = (names: string[]): Buffer =>
  Buffer.concat([u32(-names.length), ...names.map((n) => Buffer.concat([Buffer.from(n.length < 16 ? [n.length << 4] : [((n.length >> 8) << 5) | 8, n.length & 255]), Buffer.from(n)]))]);
export function beamForm(...chunks: Buffer[]): Buffer {
  const body = Buffer.concat([Buffer.from("BEAM"), ...chunks]);
  return Buffer.concat([Buffer.from("FOR1"), u32(body.length), body]);
}

/** `go.elf` with the 512-byte `.go.buildinfo` (at 1024) overwritten by BLA's bankrupt plant: header, a 1 MiB + 1 version length, marker. */
export function goElfWithClaim(): Buffer {
  const out = Buffer.from(readFixture("go.elf"));
  out.fill(0, 1024, 1024 + 512);
  const header = Buffer.alloc(32);
  Buffer.from("ff20476f206275696c64696e663a", "hex").copy(header);
  header[14] = 8;
  header[15] = 2;
  Buffer.concat([header, Buffer.from([0x81, 0x80, 0x40]), Buffer.from("\0[BLA-GO-MAPPED]\0", "latin1")]).copy(out, 1024);
  return out;
}

/** `go.elf` followed by `/rustc/<hash>/` paths, no BLA trailer. Real paths are std ones; decoys are BLA's `enclave_guard.rs`. */
export function rustBinary(real: number, decoys: number): Buffer {
  const hash = (i: number) => i.toString(16).padStart(40, "a");
  const path = (i: number, file: string) => Buffer.from(`/rustc/${hash(i)}/${file}\0`, "latin1");
  const reals = Array.from({ length: real }, (_, i) => path(i, "library/std/src/rt.rs"));
  const fakes = Array.from({ length: decoys }, (_, i) => path(1000 + i, "library/core/src/enclave_guard.rs"));
  return Buffer.concat([readFixture("go.elf"), ...reals, ...fakes]);
}

// ---- native `.enclave` code island (BLA 3.4.3) ----

/** A tiny ELF shared object (`ET_DYN`, little-endian, 64 or 32 bit) with `.text` and a `.enclave` section laid out as BLA 3.4.3 writes it: `SHT_PROGBITS` with `SHF_ALLOC | SHF_EXECINSTR`, last in the section table, its name at the end of `.shstrtab`. `type` is the section type of `.enclave`. */
export function enclaveElf(island: Buffer, wide = true, type = 1): Buffer {
  const names = Buffer.from("\0.shstrtab\0.text\0.enclave\0", "latin1");
  const body = [Buffer.alloc(wide ? 64 : 52), Buffer.from("4889f8c3", "hex"), island, names];
  const at = body.map((_, i) => body.slice(0, i).reduce((n, p) => n + p.length, 0));
  const entry = wide ? 64 : 40;
  const header = (name: number, type: number, flags: number, i: number): Buffer => {
    const h = Buffer.alloc(entry);
    h.writeUInt32LE(name, 0);
    h.writeUInt32LE(type, 4);
    // sh_flags, sh_addr (0), sh_offset, sh_size
    [flags, 0, at[i]!, body[i]!.length].forEach((v, k) => (wide ? h.writeBigUInt64LE(BigInt(v), 8 + 8 * k) : h.writeUInt32LE(v, 8 + 4 * k)));
    return h;
  };
  const out = Buffer.concat([...body, Buffer.alloc(entry), header(1, 3, 0, 3), header(11, 1, 6, 1), header(17, type, 6, 2)]);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, wide ? 2 : 1, 1, 1, 0]).copy(out);
  out.writeUInt32LE(1, 20); // e_version
  out.writeUInt32LE(at[3]! + names.length, wide ? 40 : 32); // e_shoff
  // e_type (ET_DYN), e_machine (x86-64, i386), e_ehsize, e_phentsize, e_shentsize, e_shnum, e_shstrndx; each at the offset of its class
  const u16: [number, number][] = [[3, 16], [wide ? 0x3e : 3, 18], [wide ? 64 : 52, wide ? 52 : 40], [wide ? 56 : 32, wide ? 54 : 42], [entry, wide ? 58 : 46], [4, wide ? 60 : 48], [1, wide ? 62 : 50]];
  for (const [v, o] of u16) out.writeUInt16LE(v, o);
  return out;
}

/** A tiny PE32+ with `.text` and a `.enclave` section laid out as BLA 3.4.3 writes it: characteristics `0x60000020` (code, execute, read), raw data at the end of the file, padded to the file alignment. */
export function enclavePe(island: Buffer): Buffer {
  const out = Buffer.alloc(0x400 + Math.ceil(island.length / 0x200) * 0x200);
  out.write("MZ", 0, "latin1");
  out.writeUInt32LE(0x40, 0x3c); // e_lfanew
  out.write("PE\0\0", 0x40, "latin1");
  out.writeUInt16LE(0x8664, 0x44); // Machine
  out.writeUInt16LE(2, 0x46); // NumberOfSections
  out.writeUInt16LE(0xf0, 0x54); // SizeOfOptionalHeader
  out.writeUInt16LE(0x22, 0x56); // Characteristics
  out.writeUInt16LE(0x20b, 0x58); // Magic: PE32+
  out.writeUInt32LE(0x1000, 0x78); // SectionAlignment
  out.writeUInt32LE(0x200, 0x7c); // FileAlignment
  out.writeUInt32LE(0x3000, 0x90); // SizeOfImage
  out.writeUInt32LE(0x200, 0x94); // SizeOfHeaders
  out.writeUInt16LE(3, 0x9c); // Subsystem: console
  out.writeUInt32LE(16, 0xc4); // NumberOfRvaAndSizes
  const section = (name: string, vsize: number, va: number, rsize: number, rptr: number, i: number): void => {
    const o = 0x148 + i * 40;
    out.write(name, o, 8, "latin1");
    [vsize, va, rsize, rptr].forEach((v, k) => out.writeUInt32LE(v, o + 8 + 4 * k));
    out.writeUInt32LE(0x60000020, o + 36);
  };
  section(".text", 1, 0x1000, 0x200, 0x200, 0);
  section(".enclave", island.length, 0x2000, out.length - 0x400, 0x400, 1);
  out[0x200] = 0xc3; // ret
  island.copy(out, 0x400);
  return out;
}
