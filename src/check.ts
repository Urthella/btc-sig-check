// Checks each input's signature by the kind of output it spends: P2PKH, P2WPKH, P2WPKH inside
// P2SH, multisig in P2WSH, in P2WSH inside P2SH and in P2SH, and Taproot key path spends.
// Anything else is reported as not checked, with why.

import { type Output, type Tx, hash160, isCoinbase, sha256 } from "./bitcoin.ts";
import { ecdsaVerify, schnorrVerify } from "./secp256k1.ts";
import { bip143Preimage, bip341Hash, legacyPreimage } from "./sighash.ts";

export type Spent = Output;

export interface InputResult {
  index: number;
  kind: string;
  /** The signature hash type, by name. */
  hashType?: string;
  /** true or false when checked; absent when not, with the reason. */
  ok?: boolean;
  reason?: string;
}

const TYPE_NAMES: Record<number, string> = { 0: "DEFAULT", 1: "ALL", 2: "NONE", 3: "SINGLE", 0x81: "ALL|ANYONECANPAY", 0x82: "NONE|ANYONECANPAY", 0x83: "SINGLE|ANYONECANPAY" };
const typeName = (t: number) => TYPE_NAMES[t] ?? `0x${t.toString(16)}`;

/** The hash types each algorithm is checked under: the ones real mainnet signatures showed, and verified. */
const CHECKED = { legacy: [0x01, 0x81], bip143: [0x01, 0x81, 0x83], bip341: [0x00, 0x01, 0x83] };
const unseen = (hashType: number) => `hash type ${typeName(hashType)}, which no mainnet input of this kind this saw uses, isn't checked`;

/** A scriptSig made only of data pushes, as its pushed items; null if it does anything else. */
function pushes(script: Buffer): Buffer[] | null {
  const items: Buffer[] = [];
  for (let pos = 0; pos < script.length; ) {
    const op = script[pos++];
    let size: number;
    if (op === 0x00) size = 0;
    else if (op >= 1 && op <= 75) size = op;
    else if (op === 0x4c) size = script[pos++];
    else if (op === 0x4d) [size, pos] = [script.readUInt16LE(pos), pos + 2];
    else return null;
    if (pos + size > script.length) return null;
    items.push(script.subarray(pos, pos + size));
    pos += size;
  }
  return items;
}

const p2pkhScript = (hash: Buffer) => Buffer.concat([Buffer.from("76a914", "hex"), hash, Buffer.from("88ac", "hex")]);
const isP2PKH = (s: Buffer) => s.length === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac;
const isP2WPKH = (s: Buffer) => s.length === 22 && s[0] === 0x00 && s[1] === 0x14;
const isP2SH = (s: Buffer) => s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87;
const isP2WSH = (s: Buffer) => s.length === 34 && s[0] === 0x00 && s[1] === 0x20;
const isP2TR = (s: Buffer) => s.length === 34 && s[0] === 0x51 && s[1] === 0x20;
const P2A = Buffer.from("51024e73", "hex");

/** An ECDSA signature with its hash type byte at the end, against a key that must hash to `program`. */
function segwitV0(tx: Tx, i: number, kind: string, witness: Buffer[], program: Buffer, amount: bigint): InputResult {
  if (witness.length !== 2) return { index: i, kind, ok: false, reason: `a witness of ${witness.length} items, not a signature and a key` };
  const [sig, key] = witness;
  const hashType = sig.at(-1) ?? 0;
  const result: InputResult = { index: i, kind, hashType: typeName(hashType) };
  if (!hash160(key).equals(program)) return { ...result, ok: false, reason: "the key doesn't hash to the output's key hash" };
  if (!sig.length) return { ...result, ok: false, reason: "an empty signature" };
  if (!CHECKED.bip143.includes(hashType)) return { ...result, reason: unseen(hashType) };
  const ok = ecdsaVerify(key, bip143Preimage(tx, i, p2pkhScript(program), amount, hashType), sig.subarray(0, -1));
  return { ...result, ok, reason: ok ? undefined : "the signature doesn't verify" };
}

interface Multisig {
  m: number;
  keys: Buffer[];
}

/** OP_m <key>... OP_n OP_CHECKMULTISIG, as its threshold and keys; null for any other script. */
function parseMultisig(script: Buffer): Multisig | null {
  const [m, n] = [script[0] - 0x50, (script.at(-2) ?? 0) - 0x50];
  if (script.at(-1) !== 0xae || m < 1 || n < m || n > 16) return null;
  const keys: Buffer[] = [];
  let pos = 1;
  while (pos < script.length - 2) {
    const size = script[pos];
    if (size !== 33 && size !== 65) return null;
    keys.push(script.subarray(pos + 1, pos + 1 + size));
    pos += 1 + size;
  }
  return pos === script.length - 2 && keys.length === n ? { m, keys } : null;
}

/**
 * OP_CHECKMULTISIG: an empty dummy item, then m signatures, each verifying against a key after the
 * last one that did, in the keys' order. `preimage` gives what a signature of each hash type signs.
 */
function multisig(i: number, kind: string, items: Buffer[], ms: Multisig, legacy: boolean, preimage: (hashType: number) => Buffer): InputResult {
  // Only a witness script must leave a clean stack (BIP141): a legacy one may leave items under the dummy.
  const [dummy, ...sigs] = legacy ? items.slice(-(ms.m + 1)) : items;
  const checked = legacy ? CHECKED.legacy : CHECKED.bip143;
  const types = sigs.map((sig) => sig.at(-1) ?? 0);
  const result: InputResult = { index: i, kind, hashType: new Set(types).size === 1 ? typeName(types[0]) : "mixed" };
  if (sigs.length !== ms.m) return { ...result, ok: false, reason: `${sigs.length} signatures for a ${ms.m}-of-${ms.keys.length}` };
  // BIP147 made a dummy that isn't empty invalid from SegWit's activation, at block 481,824.
  if (dummy.length) return legacy ? { ...result, reason: "a legacy dummy item that isn't empty, which blocks before SegWit allowed, isn't checked" } : { ...result, ok: false, reason: "the dummy item isn't empty" };
  if (sigs.some((sig) => !sig.length)) return { ...result, ok: false, reason: "an empty signature" };
  const other = types.find((t) => !checked.includes(t));
  if (other !== undefined) return { ...result, reason: unseen(other) };
  let k = 0;
  for (const [j, sig] of sigs.entries()) {
    const message = preimage(types[j]);
    while (k < ms.keys.length && !ecdsaVerify(ms.keys[k], message, sig.subarray(0, -1))) k++;
    if (k === ms.keys.length) return { ...result, ok: false, reason: "the signatures don't match the keys in their order" };
    k++;
  }
  return { ...result, ok: true };
}

/** A P2WSH spend: the witness script, last, must hash to `program`; multisig is checked, other scripts aren't. */
function p2wsh(tx: Tx, i: number, kind: string, witness: Buffer[], program: Buffer, amount: bigint): InputResult {
  const script = witness.at(-1) ?? Buffer.alloc(0);
  if (!sha256(script).equals(program)) return { index: i, kind, ok: false, reason: "the witness script doesn't hash to the output's script hash" };
  const ms = parseMultisig(script);
  if (!ms) return { index: i, kind, reason: "a P2WSH script other than multisig isn't checked" };
  return multisig(i, `${kind}-multisig`, witness.slice(0, -1), ms, false, (hashType) => bip143Preimage(tx, i, script, amount, hashType));
}

function checkInput(tx: Tx, i: number, spent: Spent[]): InputResult {
  const input = tx.inputs[i];
  const { script, value } = spent[i];
  if (isP2PKH(script)) {
    const items = pushes(input.scriptSig);
    if (!items || items.length !== 2) return { index: i, kind: "p2pkh", ok: false, reason: "the scriptSig isn't a signature and a key" };
    const [sig, key] = items;
    const hashType = sig.at(-1) ?? 0;
    const result: InputResult = { index: i, kind: "p2pkh", hashType: typeName(hashType) };
    if (!hash160(key).equals(script.subarray(3, 23))) return { ...result, ok: false, reason: "the key doesn't hash to the output's key hash" };
    // A script may push an empty signature, which has no hash type and always fails.
    if (!sig.length) return { ...result, ok: false, reason: "an empty signature" };
    if (!CHECKED.legacy.includes(hashType)) return { ...result, reason: unseen(hashType) };
    const ok = ecdsaVerify(key, legacyPreimage(tx, i, script, hashType), sig.subarray(0, -1));
    return { ...result, ok, reason: ok ? undefined : "the signature doesn't verify" };
  }
  if (isP2WPKH(script)) return segwitV0(tx, i, "p2wpkh", input.witness, script.subarray(2), value);
  if (isP2SH(script)) {
    const items = pushes(input.scriptSig);
    const redeem = items?.at(-1);
    const other: InputResult = { index: i, kind: "p2sh", reason: "a P2SH script other than P2WPKH, P2WSH or multisig isn't checked" };
    if (!items || !redeem) return other;
    if (!hash160(redeem).equals(script.subarray(2, 22))) return { index: i, kind: "p2sh", ok: false, reason: "the redeem script doesn't hash to the output's script hash" };
    if (isP2WPKH(redeem) || isP2WSH(redeem)) {
      const kind = isP2WPKH(redeem) ? "p2sh-p2wpkh" : "p2sh-p2wsh";
      // BIP141: anything else in the scriptSig would change the txid without breaking a signature.
      if (input.scriptSig.length !== redeem.length + 1) return { index: i, kind, ok: false, reason: "the scriptSig must push the SegWit program alone" };
      return (isP2WPKH(redeem) ? segwitV0 : p2wsh)(tx, i, kind, input.witness, redeem.subarray(2), value);
    }
    const ms = parseMultisig(redeem);
    return ms ? multisig(i, "p2sh-multisig", items.slice(0, -1), ms, true, (hashType) => legacyPreimage(tx, i, redeem, hashType)) : other;
  }
  if (isP2TR(script)) {
    // BIP341: with two or more witness items, a last one starting 0x50 is an annex, which no
    // mainnet input this saw carries.
    if (input.witness.length >= 2 && input.witness.at(-1)![0] === 0x50) return { index: i, kind: "p2tr", reason: "a Taproot witness with an annex isn't checked" };
    if (input.witness.length !== 1) return { index: i, kind: "p2tr", reason: "a Taproot script path spend isn't checked" };
    const sig = input.witness[0];
    if (sig.length !== 64 && sig.length !== 65) return { index: i, kind: "p2tr", ok: false, reason: `a ${sig.length}-byte signature` };
    const hashType = sig.length === 64 ? 0 : sig[64];
    const result: InputResult = { index: i, kind: "p2tr", hashType: typeName(hashType) };
    if (sig.length === 65 && hashType === 0) return { ...result, ok: false, reason: "a 65-byte signature can't carry hash type 0" };
    if (!TYPE_NAMES[hashType]) return { ...result, ok: false, reason: `hash type ${typeName(hashType)} isn't one BIP341 knows` };
    if (!CHECKED.bip341.includes(hashType)) return { ...result, reason: unseen(hashType) };
    let message: Buffer;
    try {
      message = bip341Hash(tx, i, spent, hashType);
    } catch (error) {
      return { ...result, ok: false, reason: (error as Error).message };
    }
    const ok = schnorrVerify(script.subarray(2), message, sig.subarray(0, 64));
    return { ...result, ok, reason: ok ? undefined : "the signature doesn't verify" };
  }
  if (isP2WSH(script)) return p2wsh(tx, i, "p2wsh", input.witness, script.subarray(2), value);
  // BIP431's pay-to-anchor, OP_1 <0x4e73>: anyone can spend it, to bump a transaction's fee.
  if (script.equals(P2A)) return { index: i, kind: "p2a", reason: "a pay-to-anchor output has no signature" };
  return { index: i, kind: "other", reason: "an output of a kind this doesn't check" };
}

/** Each input's result; a coinbase has no signatures to check. `spent[i]` is what input i spends. */
export function checkTransaction(tx: Tx, spent: (Spent | null)[]): InputResult[] {
  if (isCoinbase(tx)) return [];
  if (spent.length !== tx.inputs.length || spent.some((s) => !s)) throw new Error(`${spent.length} spent outputs for ${tx.inputs.length} inputs`);
  return tx.inputs.map((_, i) => checkInput(tx, i, spent as Spent[]));
}
