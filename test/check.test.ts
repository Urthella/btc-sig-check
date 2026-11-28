// Checks the saved mainnet transactions' signatures, then breaks them.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";

import { type Input, hash160, parseTransaction } from "../src/bitcoin.ts";
import { type Spent, checkTransaction } from "../src/check.ts";

interface Saved {
  txid: string;
  hex: string;
  spent: ({ script: string; value: string } | null)[];
}
const load = (): { kinds: Record<string, Saved>; page: Saved[] } => JSON.parse(gunzipSync(readFileSync(new URL("fixtures/mainnet.json.gz", import.meta.url))).toString());
const spentOf = (s: Saved): (Spent | null)[] => s.spent.map((o) => o && { script: Buffer.from(o.script, "hex"), value: BigInt(o.value) });
const check = (s: Saved) => checkTransaction(parseTransaction(Buffer.from(s.hex, "hex")), spentOf(s));

test("each saved transaction parses to its own txid", () => {
  const { kinds, page } = load();
  for (const s of [...Object.values(kinds), ...page]) assert.equal(Buffer.from(parseTransaction(Buffer.from(s.hex, "hex")).txid).reverse().toString("hex"), s.txid);
});

test("every kind of input this checks verifies, under each signature hash type found on mainnet", () => {
  const { kinds } = load();
  for (const [name, s] of Object.entries(kinds)) {
    const [kind, hashType] = name.split(" ");
    const results = check(s);
    if (["script", undefined].includes(hashType) || name.includes("multisig") || name === "p2a") continue;
    assert.ok(results.some((r) => r.kind === kind && r.hashType === hashType && r.ok), `${name}: ${JSON.stringify(results.filter((r) => !r.ok).slice(0, 2))}`);
    for (const r of results.filter((r) => r.ok !== undefined)) assert.equal(r.ok, true, `${name} input ${r.index}: ${r.reason}`);
  }
});

test("inputs this doesn't check are reported with why, never passed", () => {
  const { kinds } = load();
  const reasons = (name: string) => check(kinds[name]).filter((r) => r.ok === undefined).map((r) => r.reason);
  assert.ok(reasons("p2tr script path").some((r) => /a Taproot script path/.test(r!)));
  assert.ok(reasons("p2wsh script").some((r) => /a P2WSH script other than multisig/.test(r!)));
  assert.ok(reasons("p2a").includes("a pay-to-anchor output has no signature"));
});

test("every checkable input of a block's first 25 transactions verifies", () => {
  const { page } = load();
  let checked = 0;
  for (const s of page) {
    for (const r of check(s)) {
      if (r.ok === undefined) continue;
      assert.equal(r.ok, true, `${s.txid}:${r.index} ${r.kind} ${r.hashType}: ${r.reason}`);
      checked++;
    }
  }
  assert.equal(checked, 33, "the page's 33 inputs of kinds this checks, two of them multisig");
});

/** The results of a saved transaction after `change` edits its parsed form or spent outputs. */
function changed(name: string, change: (tx: ReturnType<typeof parseTransaction>, spent: Spent[]) => void) {
  const s = load().kinds[name];
  const tx = parseTransaction(Buffer.from(Buffer.from(s.hex, "hex")));
  const spent = spentOf(s) as Spent[];
  change(tx, spent);
  return checkTransaction(tx, spent);
}
const first = (results: ReturnType<typeof checkTransaction>, kind: string) => results.find((r) => r.kind === kind)!;

test("a changed signature fails, whatever the kind", () => {
  for (const [name, kind] of [["p2pkh ALL", "p2pkh"], ["p2wpkh ALL", "p2wpkh"], ["p2sh-p2wpkh ALL", "p2sh-p2wpkh"], ["p2tr DEFAULT", "p2tr"]]) {
    const r = first(
      changed(name, (tx) => {
        const i = tx.inputs.findIndex((input) => input.witness.length || input.scriptSig.length);
        const sig = tx.inputs[i].witness[0] ?? tx.inputs[i].scriptSig;
        sig[10] ^= 1;
      }),
      kind,
    );
    assert.deepEqual([r.ok, r.reason], [false, "the signature doesn't verify"], name);
  }
});

test("what each algorithm commits to: legacy not the amount, BIP143 its own, BIP341 every input's", () => {
  const bump = (spent: Spent[], i: number) => (spent[i] = { ...spent[i], value: spent[i].value + 1n });
  // Legacy signatures don't cover the amount spent: the reason SegWit added it.
  assert.equal(first(changed("p2pkh ALL", (tx, spent) => bump(spent, 0)), "p2pkh").ok, true);
  assert.equal(first(changed("p2wpkh ALL", (tx, spent) => bump(spent, 0)), "p2wpkh").ok, false);
  // This one has four Taproot inputs signed with DEFAULT, and input 2, a P2SH-P2WPKH one signed
  // SINGLE|ANYONECANPAY. A Taproot signature covers every input's amount; ANYONECANPAY, its own.
  const name = "p2sh-p2wpkh SINGLE|ANYONECANPAY";
  assert.deepEqual(check(load().kinds[name]).map((r) => `${r.kind} ${r.hashType}`), ["p2tr DEFAULT", "p2tr DEFAULT", "p2sh-p2wpkh SINGLE|ANYONECANPAY", "p2tr DEFAULT", "p2tr DEFAULT"]);
  const afterFirst = changed(name, (tx, spent) => bump(spent, 0));
  assert.deepEqual(afterFirst.map((r) => r.ok), [false, false, true, false, false]);
  const afterAcp = changed(name, (tx, spent) => bump(spent, 2));
  assert.deepEqual(afterAcp.map((r) => r.ok), [false, false, false, false, false], "input 2 covers its own amount, and the others cover every one");
});

test("a key that doesn't hash to the output, or a redeem script that doesn't, fails", () => {
  const swapped = changed("p2wpkh ALL", (tx) => {
    tx.inputs[0].witness[1] = Buffer.concat([Buffer.of(tx.inputs[0].witness[1][0] ^ 1), tx.inputs[0].witness[1].subarray(1)]);
  });
  assert.equal(first(swapped, "p2wpkh").reason, "the key doesn't hash to the output's key hash");
  const redeemed = changed("p2sh-p2wpkh ALL", (tx, spent) => {
    const i = tx.inputs.findIndex((input) => input.scriptSig.length === 23);
    spent[i] = { ...spent[i], script: Buffer.concat([Buffer.from("a914", "hex"), Buffer.alloc(20, 1), Buffer.from("87", "hex")]) };
  });
  assert.ok(redeemed.some((r) => r.reason === "the redeem script doesn't hash to the output's script hash"));
});

test("an output spent without the outputs it needs can't be checked", () => {
  const s = load().kinds["p2wpkh ALL"];
  assert.throws(() => checkTransaction(parseTransaction(Buffer.from(s.hex, "hex")), []), /0 spent outputs for \d+ inputs/);
});

test("a 65-byte Taproot signature can't carry hash type 0", () => {
  const r = first(
    changed("p2tr DEFAULT", (tx) => {
      tx.inputs[0].witness[0] = Buffer.concat([tx.inputs[0].witness[0], Buffer.of(0)]);
    }),
    "p2tr",
  );
  assert.deepEqual([r.ok, r.reason], [false, "a 65-byte signature can't carry hash type 0"]);
});

test("hash types no mainnet input showed aren't checked, and one BIP341 doesn't know fails", () => {
  const typed = (name: string, kind: string, hashType: number) =>
    first(
      changed(name, (tx) => {
        const i = tx.inputs.findIndex((input) => input.witness.length || input.scriptSig.length);
        const sig = tx.inputs[i].witness[0] ?? tx.inputs[i].scriptSig;
        if (kind === "p2tr") tx.inputs[i].witness[0] = Buffer.concat([sig.subarray(0, 64), Buffer.of(hashType)]);
        else sig[sig.length - 1] = hashType;
      }),
      kind,
    );
  for (const [name, kind, hashType, shown] of [["p2wpkh ALL", "p2wpkh", 0x03, "SINGLE"], ["p2wpkh ALL", "p2wpkh", 0x02, "NONE"], ["p2tr DEFAULT", "p2tr", 0x81, "ALL|ANYONECANPAY"], ["p2tr DEFAULT", "p2tr", 0x02, "NONE"]] as const) {
    const r = typed(name, kind, hashType);
    assert.deepEqual([r.ok, r.reason], [undefined, `hash type ${shown}, which no mainnet input of this kind this saw uses, isn't checked`], `${kind} ${shown}`);
  }
  const invalid = typed("p2tr DEFAULT", "p2tr", 0x04);
  assert.deepEqual([invalid.ok, invalid.reason], [false, "hash type 0x4 isn't one BIP341 knows"]);
});

test("a P2PKH key that doesn't hash to the output fails", () => {
  const r = first(
    changed("p2pkh ALL", (tx) => {
      const sig = tx.inputs[0].scriptSig;
      // The key is the last push: flip its last byte.
      sig[sig.length - 1] ^= 1;
    }),
    "p2pkh",
  );
  assert.equal(r.reason, "the key doesn't hash to the output's key hash");
});

const MULTISIG = ["p2wsh-multisig", "p2sh-p2wsh-multisig", "p2sh-multisig"];

test("multisig verifies, bare P2WSH, inside P2SH, and legacy P2SH", () => {
  const { kinds } = load();
  const seen = new Set<string>();
  for (const name of ["p2wsh-multisig 2-of-3", "p2wsh-multisig 2-of-2", "p2wsh-multisig 3-of-7", "p2sh-p2wsh-multisig 2-of-3"]) {
    const results = check(kinds[name]).filter((r) => MULTISIG.includes(r.kind));
    assert.ok(results.length, name);
    for (const r of results) {
      assert.equal(r.ok, true, `${name} input ${r.index}: ${r.reason}`);
      seen.add(r.kind);
    }
  }
  assert.deepEqual([...seen].sort(), [...MULTISIG].sort());
  assert.equal(check(kinds[LEGACY])[12].kind, "p2sh-multisig", "input 12 is a legacy P2SH 2-of-3");
});

test("scripts other than multisig stay unchecked, bare or inside P2SH", () => {
  const { kinds } = load();
  assert.ok(check(kinds["p2wsh script"]).some((r) => r.reason === "a P2WSH script other than multisig isn't checked"));
  assert.ok(check(kinds["p2sh-p2wsh script"]).some((r) => r.kind === "p2sh-p2wsh" && r.reason === "a P2WSH script other than multisig isn't checked"));
});

/** The result of a saved transaction's first input of `kind`, after `change` edits that input. */
function inputAfter(name: string, kind: string, change: (input: Input) => void) {
  const i = check(load().kinds[name]).find((r) => r.kind === kind)!.index;
  return changed(name, (tx) => change(tx.inputs[i]))[i];
}
// Its input 12 is the one legacy P2SH multisig saved.
const LEGACY = "p2wsh-multisig 2-of-3";

test("multisig follows OP_CHECKMULTISIG: signatures in the keys' order, an empty dummy, a script that hashes to the output", () => {
  const after = (change: (w: Buffer[]) => void) => inputAfter("p2wsh-multisig 2-of-3", "p2wsh-multisig", (input) => change(input.witness));
  const swapped = after((w) => ([w[1], w[2]] = [w[2], w[1]]));
  assert.deepEqual([swapped.ok, swapped.reason], [false, "the signatures don't match the keys in their order"]);
  const short = after((w) => w.splice(2, 1));
  assert.deepEqual([short.ok, short.reason], [false, "1 signatures for a 2-of-3"]);
  const dummy = after((w) => (w[0] = Buffer.of(1)));
  assert.deepEqual([dummy.ok, dummy.reason], [false, "the dummy item isn't empty"]);
  const script = after((w) => (w.at(-1)![5] ^= 1));
  assert.deepEqual([script.ok, script.reason], [false, "the witness script doesn't hash to the output's script hash"]);
  const forged = after((w) => (w[1][10] ^= 1));
  assert.equal(forged.ok, false);
  // One signature twice: a key can't be matched again.
  const twice = after((w) => (w[2] = w[1]));
  assert.deepEqual([twice.ok, twice.reason], [false, "the signatures don't match the keys in their order"]);
  const unseen = after((w) => (w[2][w[2].length - 1] = 0x02));
  assert.deepEqual([unseen.ok, unseen.reason], [undefined, "hash type NONE, which no mainnet input of this kind this saw uses, isn't checked"]);
});

test("a legacy script may leave items under the dummy, a witness script may not", () => {
  const legacy = inputAfter(LEGACY, "p2sh-multisig", (input) => (input.scriptSig = Buffer.concat([Buffer.of(0), input.scriptSig])));
  assert.deepEqual([legacy.kind, legacy.ok], ["p2sh-multisig", true]);
  const witness = inputAfter("p2wsh-multisig 2-of-3", "p2wsh-multisig", ({ witness: w }) => w.unshift(Buffer.alloc(0)));
  assert.deepEqual([witness.ok, witness.reason], [false, "3 signatures for a 2-of-3"]);
});

test("an empty signature fails, whatever the kind", () => {
  // P2PKH's scriptSig: OP_0 for the signature, then the key's push as it was.
  const p2pkh = inputAfter("p2pkh ALL", "p2pkh", (input) => (input.scriptSig = Buffer.concat([Buffer.of(0), input.scriptSig.subarray(1 + input.scriptSig[0])])));
  const p2wpkh = inputAfter("p2wpkh ALL", "p2wpkh", ({ witness: w }) => (w[0] = Buffer.alloc(0)));
  const multisig = inputAfter("p2wsh-multisig 2-of-3", "p2wsh-multisig", ({ witness: w }) => (w[1] = Buffer.alloc(0)));
  for (const r of [p2pkh, p2wpkh, multisig]) assert.deepEqual([r.ok, r.reason], [false, "an empty signature"], r.kind);
});

test("multisig fails inside P2SH and in legacy P2SH too, and signatures may mix hash types", () => {
  const nested = inputAfter("p2sh-p2wsh-multisig 2-of-3", "p2sh-p2wsh-multisig", ({ witness: w }) => (w[1][10] ^= 1));
  assert.deepEqual([nested.ok, nested.reason], [false, "the signatures don't match the keys in their order"]);
  // After OP_0 comes the first signature's push: flip a byte of it.
  const legacy = inputAfter(LEGACY, "p2sh-multisig", (input) => (input.scriptSig[12] ^= 1));
  assert.deepEqual([legacy.ok, legacy.reason], [false, "the signatures don't match the keys in their order"]);
  // Each signature is checked under its own hash type: ALL|ANYONECANPAY signs another hash than the ALL this was signed with.
  const mixed = inputAfter("p2wsh-multisig 2-of-3", "p2wsh-multisig", ({ witness: w }) => (w[2][w[2].length - 1] = 0x81));
  assert.deepEqual([mixed.hashType, mixed.ok], ["mixed", false]);
});

test("a P2SH script other than P2WPKH, P2WSH or multisig isn't checked", () => {
  // OP_1 as the redeem script, which anyone can spend, in place of a P2PKH input.
  const redeem = Buffer.of(0x51);
  const r = changed("p2pkh ALL", (tx, spent) => {
    tx.inputs[0].scriptSig = Buffer.concat([Buffer.of(1), redeem]);
    spent[0] = { ...spent[0], script: Buffer.concat([Buffer.from("a914", "hex"), hash160(redeem), Buffer.from("87", "hex")]) };
  })[0];
  assert.deepEqual([r.kind, r.ok, r.reason], ["p2sh", undefined, "a P2SH script other than P2WPKH, P2WSH or multisig isn't checked"]);
});

test("a SegWit program inside P2SH must be the scriptSig's one push", () => {
  // Its scriptSig is 0x16 and the program: 0x4c in front makes that an OP_PUSHDATA1 push.
  const pushdata = inputAfter("p2sh-p2wpkh ALL", "p2sh-p2wpkh", (input) => (input.scriptSig = Buffer.concat([Buffer.of(0x4c), input.scriptSig])));
  const extra = inputAfter("p2sh-p2wsh-multisig 2-of-3", "p2sh-p2wsh-multisig", (input) => (input.scriptSig = Buffer.concat([Buffer.of(0), input.scriptSig])));
  for (const r of [pushdata, extra]) assert.deepEqual([r.ok, r.reason], [false, "the scriptSig must push the SegWit program alone"], r.kind);
});

test("a legacy dummy that isn't empty, which blocks before SegWit allowed, isn't checked", () => {
  // The scriptSig starts with OP_0, the dummy: push one byte instead.
  const r = inputAfter(LEGACY, "p2sh-multisig", (input) => (input.scriptSig = Buffer.concat([Buffer.of(1, 1), input.scriptSig.subarray(1)])));
  assert.deepEqual([r.ok, r.reason], [undefined, "a legacy dummy item that isn't empty, which blocks before SegWit allowed, isn't checked"]);
});
