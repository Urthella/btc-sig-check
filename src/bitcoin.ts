// Bitcoin's transaction format: parsing raw blocks and transactions, the hashes signatures use,
// and the serialization helpers the signature hashes are built from.

import { createHash } from "node:crypto";

export const sha256 = (...parts: Uint8Array[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
export const sha256d = (...parts: Uint8Array[]) => sha256(sha256(...parts));
export const hash160 = (data: Uint8Array) => createHash("ripemd160").update(sha256(data)).digest();

/** Bitcoin prints hashes byte-reversed. */
export const display = (hash: Uint8Array) => Buffer.from(hash).reverse().toString("hex");

export function varint(n: number): Buffer {
  if (n < 0xfd) return Buffer.of(n);
  if (n <= 0xffff) return Buffer.concat([Buffer.of(0xfd), u16(n)]);
  return Buffer.concat([Buffer.of(0xfe), u32(n)]);
}
const u16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
};
export const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};
export const u64 = (n: bigint) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(n);
  return b;
};
/** A script or other byte string, prefixed with its length. */
export const varbytes = (data: Uint8Array) => Buffer.concat([varint(data.length), data]);

class Reader {
  buf: Buffer;
  pos: number;
  constructor(buf: Buffer, pos = 0) {
    this.buf = buf;
    this.pos = pos;
  }
  take(n: number): Buffer {
    if (this.pos + n > this.buf.length) throw new Error(`the data ends ${this.pos + n - this.buf.length} bytes early`);
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  u32 = () => this.take(4).readUInt32LE(0);
  varint(): number {
    const first = this.take(1)[0];
    if (first < 0xfd) return first;
    if (first === 0xfd) return this.take(2).readUInt16LE(0);
    if (first === 0xfe) return this.u32();
    const n = this.take(8).readBigUInt64LE(0);
    if (n > BigInt(this.buf.length)) throw new Error(`a count of ${n} can't fit in the data`);
    return Number(n);
  }
  bytes = () => this.take(this.varint());
}

export interface Input {
  /** The spent output: its transaction's ID in internal byte order, and its index. */
  prevTxid: Buffer;
  vout: number;
  scriptSig: Buffer;
  sequence: number;
  witness: Buffer[];
}

export interface Output {
  value: bigint;
  script: Buffer;
}

export interface Tx {
  version: number;
  inputs: Input[];
  outputs: Output[];
  lockTime: number;
  /** Internal byte order. */
  txid: Buffer;
  /** Its bytes as they appear, witnesses included. */
  raw: Buffer;
}

function parseTx(r: Reader): Tx {
  const start = r.pos;
  const version = r.u32();
  const hasWitness = r.buf[r.pos] === 0x00;
  if (hasWitness) {
    const [, flag] = r.take(2);
    if (flag !== 0x01) throw new Error(`a transaction with witness flag ${flag}`);
  }
  const bodyStart = r.pos;
  const inputs: Input[] = [];
  for (let i = r.varint(); i > 0; i--) inputs.push({ prevTxid: r.take(32), vout: r.u32(), scriptSig: r.bytes(), sequence: r.u32(), witness: [] });
  const outputs: Output[] = [];
  for (let i = r.varint(); i > 0; i--) outputs.push({ value: r.take(8).readBigUInt64LE(0), script: r.bytes() });
  const bodyEnd = r.pos;
  if (hasWitness) for (const input of inputs) for (let i = r.varint(); i > 0; i--) input.witness.push(r.bytes());
  const lockTime = r.u32();
  // The txid leaves the marker, flag and witnesses out.
  const base = hasWitness ? Buffer.concat([r.buf.subarray(start, start + 4), r.buf.subarray(bodyStart, bodyEnd), u32(lockTime)]) : r.buf.subarray(start, r.pos);
  return { version, inputs, outputs, lockTime, txid: sha256d(base), raw: r.buf.subarray(start, r.pos) };
}

export function parseTransaction(raw: Buffer): Tx {
  const r = new Reader(raw);
  const tx = parseTx(r);
  if (r.pos !== raw.length) throw new Error(`${raw.length - r.pos} bytes after the transaction`);
  return tx;
}

/** A block's transactions; the 80-byte header is skipped. */
export function parseBlock(raw: Buffer): Tx[] {
  const r = new Reader(raw, 80);
  const txs: Tx[] = [];
  for (let i = r.varint(); i > 0; i--) txs.push(parseTx(r));
  if (r.pos !== raw.length) throw new Error(`${raw.length - r.pos} bytes after the last transaction`);
  return txs;
}

export const isCoinbase = (tx: Tx) => tx.inputs.length === 1 && tx.inputs[0].vout === 0xffffffff && tx.inputs[0].prevTxid.every((b) => b === 0);
