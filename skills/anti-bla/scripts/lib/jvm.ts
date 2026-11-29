// BLA's JVM class shield: it appends constant-pool Utf8 entries nothing points at (tags, canary credentials, tarpit class names)
// and a class attribute named `BlaEnclave...`. A JVM ignores both. This cleaner empties the Utf8 entries that nothing in the file uses
// and drops that attribute. Pool indexes and every other byte stay, so no reference moves.
import { LURE } from "./trap.ts";
import { SHIELD_MARKER } from "./textfmt.ts";

const SHIELD_ONE = new RegExp(SHIELD_MARKER.source);
const BLA_ATTRIBUTE = /^BlaEnclave/;

/** Bytes after the opcode, for every opcode with a fixed length; the rest is 0 (wide, tableswitch and lookupswitch are read by hand). */
const OPERANDS = new Map<number, number>([
  ...[0x10, 0x12, 0xa9, 0xbc, ...range(0x15, 0x19), ...range(0x36, 0x3a)].map((o): [number, number] => [o, 1]),
  ...[0x11, 0x13, 0x14, 0x84, ...range(0x99, 0xa8), ...range(0xb2, 0xb8), 0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7].map((o): [number, number] => [o, 2]),
  [0xc5, 3],
  ...[0xb9, 0xba, 0xc8, 0xc9].map((o): [number, number] => [o, 4]),
]);
/** Opcodes whose first operand is a pool index: the u1 of `ldc`, the u2 of the rest. */
const POOL_U1 = 0x12;
const POOL_U2 = new Set([0x13, 0x14, ...range(0xb2, 0xba), 0xbb, 0xbd, 0xc0, 0xc1, 0xc5]);

/** Bytes of each constant-pool entry by tag; Utf8 (tag 1) adds its length. */
const POOL_SIZE: Record<number, number> = { 3: 5, 4: 5, 5: 9, 6: 9, 7: 3, 8: 3, 9: 5, 10: 5, 11: 5, 12: 5, 15: 4, 16: 3, 17: 5, 18: 5, 19: 3, 20: 3 };

function range(a: number, b: number): number[] {
  return Array.from({ length: b - a + 1 }, (_, i) => a + i);
}

/** A cleaned class file, or undefined when the file holds no BLA shield. Throws when the file is not a class file this reader can follow: the caller keeps the original. */
export function cleanClass(buf: Buffer): { buffer: Buffer; blanked: number; attributes: number } | undefined {
  if (buf.length < 10 || buf.readUInt32BE(0) !== 0xcafebabe) return undefined;
  const need = (p: number, n: number): number => {
    if (p + n > buf.length) throw new Error("class file cut short");
    return p;
  };
  const u2 = (p: number): number => buf.readUInt16BE(need(p, 2));
  const u4 = (p: number): number => buf.readUInt32BE(need(p, 4));
  const i4 = (p: number): number => buf.readInt32BE(need(p, 4));

  const count = u2(8);
  const pool: { tag: number; at: number; end: number }[] = new Array(count);
  const used = new Set<number>();
  let p = 10;
  for (let i = 1; i < count; i++) {
    const tag = buf[need(p, 1)]!;
    const at = p;
    const size = tag === 1 ? 3 + u2(p + 1) : POOL_SIZE[tag];
    if (!size) throw new Error(`pool tag ${tag}`);
    p = need(p + size, 0);
    pool[i] = { tag, at, end: p };
    if (tag === 7 || tag === 8 || tag === 16 || tag === 19 || tag === 20) used.add(u2(at + 1));
    else if (tag >= 9 && tag <= 12) used.add(u2(at + 1)).add(u2(at + 3));
    else if (tag === 15) used.add(u2(at + 2));
    else if (tag === 17 || tag === 18) used.add(u2(at + 3));
    if (tag === 5 || tag === 6) i++;
  }
  const poolEnd = p;
  const utf8 = (i: number): string => {
    const e = pool[i];
    return e?.tag === 1 ? buf.toString("latin1", e.at + 3, e.end) : "";
  };

  const windows = (from: number, to: number): void => {
    for (let q = from; q + 1 < to; q++) used.add(buf.readUInt16BE(q));
  };
  const code = (from: number, to: number): void => {
    for (let q = from; q < to; ) {
      const op = buf[q]!;
      if (op === POOL_U1) used.add(buf[need(q + 1, 1)]!);
      else if (POOL_U2.has(op)) used.add(u2(q + 1));
      if (op === 0xc4) q += buf[need(q + 1, 1)] === 0x84 ? 6 : 4;
      else if (op === 0xaa || op === 0xab) {
        const base = from + ((q - from + 4) & ~3); // the switch operands align to the start of the code array
        if (op === 0xaa) q = base + 12 + 4 * (i4(base + 8) - i4(base + 4) + 1);
        else q = base + 8 + 8 * i4(base + 4);
      } else q += 1 + (OPERANDS.get(op) ?? 0);
      need(q, 0);
    }
  };
  /** Marks every pool index an attribute list uses and returns where it ends. `dropAt` collects the attributes whose names are BLA's, at class level only. */
  const attributes = (at: number, drop?: [number, number][]): number => {
    let q = at + 2;
    for (let n = u2(at); n > 0; n--) {
      const name = u2(q);
      const len = u4(q + 2);
      const body = q + 6;
      const end = need(body + len, 0);
      if (drop && BLA_ATTRIBUTE.test(utf8(name))) drop.push([q, end]);
      else {
        used.add(name);
        const kind = utf8(name);
        if (kind === "Code") {
          const codeLen = u4(body + 4);
          code(body + 8, body + 8 + codeLen);
          let t = body + 8 + codeLen;
          for (let e = u2(t); e > 0; e--) used.add(u2(t + 2 + (e - 1) * 8 + 6));
          t += 2 + u2(t) * 8;
          attributes(t);
        } else if (kind === "SourceFile") used.add(u2(body));
        else if (kind !== "LineNumberTable") windows(body, end);
      }
      q = end;
    }
    return q;
  };

  p = poolEnd + 6;
  used.add(u2(poolEnd + 2)).add(u2(poolEnd + 4));
  const ifaces = u2(p);
  for (let i = 0; i < ifaces; i++) used.add(u2(p + 2 + 2 * i));
  p += 2 + 2 * ifaces;
  for (let pass = 0; pass < 2; pass++) {
    // fields, then methods: access, name, descriptor, attributes
    let q = p + 2;
    for (let n = u2(p); n > 0; n--) {
      used.add(u2(q + 2)).add(u2(q + 4));
      q = attributes(q + 6);
    }
    p = q;
  }
  const attrAt = p;
  const dropped: [number, number][] = [];
  const classEnd = attributes(attrAt, dropped);
  if (classEnd !== buf.length) throw new Error("bytes after the last attribute");

  const dead = pool.map((e, i) => (e?.tag === 1 && !used.has(i) ? i : 0)).filter(Boolean);
  const hasShield = dropped.length > 0 || dead.some((i) => LURE.test(utf8(i)) || SHIELD_ONE.test(utf8(i)));
  if (!hasShield) return undefined;

  const parts: Buffer[] = [buf.subarray(0, 10)];
  let from = 10;
  for (const i of dead) {
    const e = pool[i]!;
    parts.push(buf.subarray(from, e.at), Buffer.from([1, 0, 0]));
    from = e.end;
  }
  parts.push(buf.subarray(from, attrAt));
  const left = u2(attrAt) - dropped.length;
  parts.push(Buffer.from([left >> 8, left & 255]));
  from = attrAt + 2;
  for (const [s, e] of dropped) {
    parts.push(buf.subarray(from, s));
    from = e;
  }
  parts.push(buf.subarray(from));
  return { buffer: Buffer.concat(parts), blanked: dead.length, attributes: dropped.length };
}
