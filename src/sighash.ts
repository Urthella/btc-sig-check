// What a signature signs, by the rules of the output it spends: the legacy algorithm, BIP143's for
// SegWit v0, and BIP341's for Taproot.

import { type Output, type Tx, sha256, sha256d, u32, u64, varbytes, varint } from "./bitcoin.ts";
import { taggedHash } from "./secp256k1.ts";

export const ALL = 1;
export const NONE = 2;
export const SINGLE = 3;
export const ANYONECANPAY = 0x80;

const ZERO = Buffer.alloc(32);
const output = (o: Output) => Buffer.concat([u64(o.value), varbytes(o.script)]);
const outpoint = (tx: Tx, i: number) => Buffer.concat([tx.inputs[i].prevTxid, u32(tx.inputs[i].vout)]);

/**
 * The legacy preimage for ALL, with or without ANYONECANPAY: the transaction with the spent script
 * code in this input and no script in the others (with ANYONECANPAY, no other inputs at all), then
 * the type.
 */
export function legacyPreimage(tx: Tx, i: number, scriptCode: Buffer, hashType: number): Buffer {
  const signed = hashType & ANYONECANPAY ? [i] : tx.inputs.map((_, j) => j);
  const inputs = signed.map((j) => Buffer.concat([tx.inputs[j].prevTxid, u32(tx.inputs[j].vout), varbytes(j === i ? scriptCode : Buffer.alloc(0)), u32(tx.inputs[j].sequence)]));
  return Buffer.concat([u32(tx.version), varint(inputs.length), ...inputs, varint(tx.outputs.length), ...tx.outputs.map(output), u32(tx.lockTime), u32(hashType)]);
}

/** BIP143's preimage, for ALL or SINGLE, with or without ANYONECANPAY. */
export function bip143Preimage(tx: Tx, i: number, scriptCode: Buffer, amount: bigint, hashType: number): Buffer {
  const acp = hashType & ANYONECANPAY;
  const base = hashType & 0x1f;
  const hashPrevouts = acp ? ZERO : sha256d(...tx.inputs.map((_, j) => outpoint(tx, j)));
  const hashSequence = acp || base !== ALL ? ZERO : sha256d(...tx.inputs.map((input) => u32(input.sequence)));
  const hashOutputs = base === ALL ? sha256d(...tx.outputs.map(output)) : i < tx.outputs.length ? sha256d(output(tx.outputs[i])) : ZERO;
  const input = tx.inputs[i];
  return Buffer.concat([u32(tx.version), hashPrevouts, hashSequence, outpoint(tx, i), varbytes(scriptCode), u64(amount), u32(input.sequence), hashOutputs, u32(tx.lockTime), u32(hashType)]);
}

/**
 * BIP341's signature hash for a key path spend with no annex, for DEFAULT, ALL or SINGLE, with or
 * without ANYONECANPAY: a tagged hash over the transaction's parts and every spent output.
 */
export function bip341Hash(tx: Tx, i: number, spent: Output[], hashType: number): Buffer {
  const acp = hashType & ANYONECANPAY;
  const single = (hashType & 3) === SINGLE;
  const parts: Buffer[] = [Buffer.of(0x00, hashType), u32(tx.version), u32(tx.lockTime)];
  if (!acp) {
    parts.push(sha256(...tx.inputs.map((_, j) => outpoint(tx, j))), sha256(...spent.map((o) => u64(o.value))), sha256(...spent.map((o) => varbytes(o.script))), sha256(...tx.inputs.map((input) => u32(input.sequence))));
  }
  if (!single) parts.push(sha256(...tx.outputs.map(output)));
  // Spend type 0: a key path spend with no annex.
  parts.push(Buffer.of(0));
  if (acp) parts.push(outpoint(tx, i), u64(spent[i].value), varbytes(spent[i].script), u32(tx.inputs[i].sequence));
  else parts.push(u32(i));
  if (single) {
    if (i >= tx.outputs.length) throw new Error("SIGHASH_SINGLE with no output at this input's index");
    parts.push(sha256(output(tx.outputs[i])));
  }
  return taggedHash("TapSighash", Buffer.concat(parts));
}
