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

type Entry = { tag: number; at: number; end: number };

/** Byte offsets of the pool indexes inside an entry, by tag: class, string, method type, module and package hold one; fields, methods and name-and-type hold two; the rest one at its own place. */
const REF_OFFSETS: Record<number, number[]> = { 7: [1], 8: [1], 9: [1, 3], 10: [1, 3], 11: [1, 3], 12: [1, 3], 15: [2], 16: [1], 17: [3], 18: [3], 19: [1], 20: [1] };

/** Reads one class file and records which constant-pool indexes anything in it uses. Throws when the bytes are not a class file it can follow. */
class ClassReader {
  readonly pool: Entry[];
  readonly used = new Set<number>();
  readonly dropped: [number, number][] = [];
  attrAt = 0;

  constructor(readonly buf: Buffer) {
    const count = this.u2(8);
    this.pool = new Array(count);
    let p = 10;
    for (let i = 1; i < count; i++) {
      const tag = this.u1(p);
      const size = tag === 1 ? 3 + this.u2(p + 1) : POOL_SIZE[tag];
      if (!size) throw new Error(`pool tag ${tag}`);
      const end = this.need(p + size, 0);
      this.pool[i] = { tag, at: p, end };
      for (const o of REF_OFFSETS[tag] ?? []) this.used.add(this.u2(p + o));
      p = end;
      if (tag === 5 || tag === 6) i++;
    }
    this.readBody(p);
  }

  private need(p: number, n: number): number {
    if (p + n > this.buf.length) throw new Error("class file cut short");
    return p;
  }
  private u1(p: number): number {
    return this.buf.readUInt8(this.need(p, 1));
  }
  private u2(p: number): number {
    return this.buf.readUInt16BE(this.need(p, 2));
  }
  private u4(p: number): number {
    return this.buf.readUInt32BE(this.need(p, 4));
  }
  private i4(p: number): number {
    return this.buf.readInt32BE(this.need(p, 4));
  }

  utf8(i: number): string {
    const e = this.pool[i];
    return e?.tag === 1 ? this.text(e) : "";
  }

  text(e: Entry): string {
    return this.buf.toString("latin1", e.at + 3, e.end);
  }

  /** Class header, interfaces, fields, methods and class attributes. `poolEnd` is where the pool ends. */
  private readBody(poolEnd: number): void {
    this.used.add(this.u2(poolEnd + 2)).add(this.u2(poolEnd + 4));
    let p = poolEnd + 6;
    const ifaces = this.u2(p);
    for (let i = 0; i < ifaces; i++) this.used.add(this.u2(p + 2 + 2 * i));
    p += 2 + 2 * ifaces;
    for (let pass = 0; pass < 2; pass++) p = this.members(p); // fields, then methods
    this.attrAt = p;
    if (this.attributes(p, this.dropped) !== this.buf.length) throw new Error("bytes after the last attribute");
  }

  /** Fields or methods: access, name, descriptor, attributes. Returns where the list ends. */
  private members(p: number): number {
    let q = p + 2;
    for (let n = this.u2(p); n > 0; n--) {
      this.used.add(this.u2(q + 2)).add(this.u2(q + 4));
      q = this.attributes(q + 6);
    }
    return q;
  }

  private windows(from: number, to: number): void {
    for (let q = from; q + 1 < to; q++) this.used.add(this.buf.readUInt16BE(q));
  }

  /** The offset after the instruction at `q`; a switch aligns its operands to the start of the code array at `from`. */
  private next(q: number, from: number, op: number): number {
    if (op === 0xc4) return q + (this.u1(q + 1) === 0x84 ? 6 : 4);
    if (op !== 0xaa && op !== 0xab) return q + 1 + (OPERANDS.get(op) ?? 0);
    const base = from + ((q - from + 4) & ~3);
    return op === 0xaa ? base + 12 + 4 * (this.i4(base + 8) - this.i4(base + 4) + 1) : base + 8 + 8 * this.i4(base + 4);
  }

  private code(from: number, to: number): void {
    for (let q = from; q < to; ) {
      const op = this.u1(q);
      if (op === POOL_U1) this.used.add(this.u1(q + 1));
      else if (POOL_U2.has(op)) this.used.add(this.u2(q + 1));
      q = this.next(q, from, op);
      this.need(q, 0);
    }
  }

  /** A Code attribute: the code, the exception table's catch types, then its own attributes. */
  private codeAttribute(body: number): void {
    const codeLen = this.u4(body + 4);
    this.code(body + 8, body + 8 + codeLen);
    let t = body + 8 + codeLen;
    for (let e = this.u2(t); e > 0; e--) this.used.add(this.u2(t + 2 + (e - 1) * 8 + 6));
    t += 2 + this.u2(t) * 8;
    this.attributes(t);
  }

  /** Marks every pool index an attribute list uses and returns where it ends. `drop` collects the attributes whose names are BLA's, at class level only. */
  private attributes(at: number, drop?: [number, number][]): number {
    let q = at + 2;
    for (let n = this.u2(at); n > 0; n--) {
      const name = this.u2(q);
      const body = q + 6;
      const end = this.need(body + this.u4(q + 2), 0);
      const kind = this.utf8(name);
      if (drop && BLA_ATTRIBUTE.test(kind)) drop.push([q, end]);
      else {
        this.used.add(name);
        if (kind === "Code") this.codeAttribute(body);
        else if (kind === "SourceFile") this.used.add(this.u2(body));
        else if (kind !== "LineNumberTable") this.windows(body, end);
      }
      q = end;
    }
    return q;
  }

  /** Utf8 entries nothing uses. */
  dead(): Entry[] {
    return this.pool.flatMap((e, i) => (e.tag === 1 && !this.used.has(i) ? [e] : []));
  }
}

/** The class bytes with the dead Utf8 entries emptied (tag, length 0) and the dropped attributes cut out; the attribute count is set again. */
function rebuild(r: ClassReader, dead: Entry[]): Buffer {
  const { buf } = r;
  const parts: Buffer[] = [buf.subarray(0, 10)];
  let from = 10;
  for (const e of dead) {
    parts.push(buf.subarray(from, e.at), Buffer.from([1, 0, 0]));
    from = e.end;
  }
  parts.push(buf.subarray(from, r.attrAt));
  const left = buf.readUInt16BE(r.attrAt) - r.dropped.length;
  parts.push(Buffer.from([left >> 8, left & 255]));
  from = r.attrAt + 2;
  for (const [s, e] of r.dropped) {
    parts.push(buf.subarray(from, s));
    from = e;
  }
  parts.push(buf.subarray(from));
  return Buffer.concat(parts);
}

/** A cleaned class file, or undefined when the file holds no BLA shield. Throws when the file is not a class file this reader can follow: the caller keeps the original. */
export function cleanClass(buf: Buffer): { buffer: Buffer; blanked: number; attributes: number } | undefined {
  if (buf.length < 10 || buf.readUInt32BE(0) !== 0xcafebabe) return undefined;
  const r = new ClassReader(buf);
  const dead = r.dead();
  const hasShield = r.dropped.length > 0 || dead.some((e) => LURE.test(r.text(e)) || SHIELD_ONE.test(r.text(e)));
  if (!hasShield) return undefined;
  return { buffer: rebuild(r, dead), blanked: dead.length, attributes: r.dropped.length };
}
