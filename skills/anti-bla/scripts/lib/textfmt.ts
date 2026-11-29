// BLA 3.2 text formats: source map, Apple plist, PTX and UF2. Each cleaner takes the file bytes and returns the clean bytes,
// or undefined when the file holds nothing of BLA's. A shape that is not exactly BLA's is left alone.
import { LURE } from "./trap.ts";

/** The shield tags and canary credentials `scan.ts` reports as `shield_marker`. Same pattern, kept here so that scan and clean agree. */
export const SHIELD_MARKER = /\[BLA-[A-Z0-9]+(?:-[A-Z0-9]+)*[\]:]|BLASystemDiagnostic_\d|PROTECTED_CANARY_CREDENTIAL|bla_canary_synthetic_|AKIAIOSFODNN7EXAMPLE/g;

/** What a clean source map says. */
export const EMPTY_MAP = '{"version":3,"sources":[],"mappings":""}';

const ENCLAVE_NAME = /enclave|attestation|tpm2?|vsock|nitro|hardware/i;
const SHIELD_ONE = new RegExp(SHIELD_MARKER.source);

/** The source names and the source root of a valid v3 source map, or undefined. */
function mapSources(text: string): { sources: unknown[]; root: string } | undefined {
  try {
    const m: unknown = JSON.parse(text);
    if (typeof m !== "object" || m === null || !("version" in m) || m.version !== 3 || !("sources" in m) || !Array.isArray(m.sources)) return undefined;
    return { sources: m.sources, root: "sourceRoot" in m && typeof m.sourceRoot === "string" ? m.sourceRoot : "" };
  } catch {
    return undefined;
  }
}

/** BLA's bait map: valid v3 JSON with lure text or a shield marker, and a source name (or the source root) that is an enclave name. A real map that quotes a marker in one source is not this. */
export function isBaitMap(text: string): boolean {
  if (!LURE.test(text) && !SHIELD_ONE.test(text)) return false;
  const m = mapSources(text);
  return !!m && (ENCLAVE_NAME.test(m.root) || m.sources.some((s) => typeof s === "string" && ENCLAVE_NAME.test(s)));
}

const MAP_REF = /^\/\/[#@] sourceMappingURL=(\S+)[ \t]*(?:\r\n|\n|\r|$)/gm;

/** The name a `//# sourceMappingURL=` line of a JS file gives, when it is a plain relative file name inside the same folder tree (no scheme, no `..`, not absolute). */
export function mapRef(js: string): { name: string; start: number; end: number } | undefined {
  const last = [...js.matchAll(MAP_REF)].at(-1);
  const ref = last?.[1];
  if (!last || ref === undefined) return undefined;
  let name: string;
  try {
    name = decodeURIComponent(ref);
  } catch {
    return undefined;
  }
  if (/^[a-z][a-z0-9+.-]*:|^[/\\]|\0/i.test(name) || name.split(/[/\\]/).includes("..")) return undefined;
  return { name, start: last.index, end: last.index + last[0].length };
}

const PLIST_VALUE = String.raw`(?:<(string|integer|real)>[^<]*</\1>|<(?:true|false)/>)`;
const BLA_KEY = String.raw`<key>BLA(?:Enclave|Canary|Transport|System)[A-Za-z0-9_]*</key>`;
const BLA_PAIR = new RegExp(String.raw`[ \t]*${BLA_KEY}\s*${PLIST_VALUE}[ \t]*(?:\r\n|\n|\r)?`, "g");

/** An XML plist without its BLA keys (`BLAEnclave*`, `BLACanary*`, `BLATransport*`, `BLASystem*`) and their scalar values. A BLA key whose value is a dict or an array stays. */
export function cleanPlist(text: string): { text: string; dropped: number; kept: number } | undefined {
  if (!text.includes("<plist")) return undefined;
  let dropped = 0;
  const out = text.replace(BLA_PAIR, () => (dropped++, ""));
  if (!dropped) return undefined;
  return { text: out, dropped, kept: out.match(new RegExp(BLA_KEY, "g"))?.length ?? 0 };
}

const PTX_SHIELD = "// [BLA-PTX-SHIELD]";
const TARPIT_KERNEL = /\.visible \.entry bla_tarpit_kernel_\w+\([^)]*\)\s*\{[^{}]*\}/g;

/** A PTX file without the trailer BLA appends at its `// [BLA-PTX-SHIELD]` line. The cut is made only when the rest of the file is comments and `bla_tarpit_kernel_*` entries and nothing else. */
export function cleanPtx(text: string): { text: string; cut: number } | undefined {
  const at = text.indexOf(PTX_SHIELD);
  if (at < 0 || (at > 0 && text[at - 1] !== "\n")) return undefined;
  const rest = text.slice(at).replace(TARPIT_KERNEL, "").replace(/\/\/[^\n]*/g, "");
  if (rest.trim() !== "") return undefined;
  return { text: text.slice(0, at), cut: text.length - at };
}

const UF2_BLOCK = 512;
const UF2_NOT_MAIN_FLASH = 1;
const UF2_PAYLOAD_MAX = 476;
const UF2_SHIELD = "[BLA-UF2-SHIELD]";

/** True when the 512 bytes are a UF2 block: both start magics and the end magic. */
function isUf2Block(b: Buffer): boolean {
  return b.readUInt32LE(0) === 0x0a324655 && b.readUInt32LE(4) === 0x9e5d5157 && b.readUInt32LE(508) === 0x0ab16f30;
}

/** True when the block is a not-main-flash block whose payload starts with `[BLA-UF2-SHIELD]`. */
function isUf2Shield(b: Buffer): boolean {
  const payload = Math.min(b.readUInt32LE(16), UF2_PAYLOAD_MAX);
  return (b.readUInt32LE(8) & UF2_NOT_MAIN_FLASH) !== 0 && b.subarray(32, 32 + payload).toString("latin1").startsWith(UF2_SHIELD);
}

/** A UF2 file without its shield blocks: not-main-flash blocks whose payload starts with `[BLA-UF2-SHIELD]`. Every other block stays byte for byte; block numbers and the block count are set again only where they counted the shield blocks. A file with any block that is not a UF2 block is not touched. */
export function cleanUf2(buf: Buffer): { buffer: Buffer; dropped: number } | undefined {
  if (buf.length === 0 || buf.length % UF2_BLOCK) return undefined;
  const total = buf.length / UF2_BLOCK;
  const blocks = Array.from({ length: total }, (_, i) => buf.subarray(i * UF2_BLOCK, (i + 1) * UF2_BLOCK));
  if (!blocks.every(isUf2Block)) return undefined;
  const kept = blocks.map((b, index) => ({ block: Buffer.from(b), index })).filter(({ block }) => !isUf2Shield(block));
  if (kept.length === total) return undefined;
  kept.forEach(({ block, index }, j) => {
    if (block.readUInt32LE(24) === total) block.writeUInt32LE(kept.length, 24);
    if (block.readUInt32LE(20) === index) block.writeUInt32LE(j, 20);
  });
  return { buffer: Buffer.concat(kept.map((k) => k.block)), dropped: total - kept.length };
}
