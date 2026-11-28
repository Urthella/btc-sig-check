// Checks the saved mainnet transactions' signatures, then breaks them.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";

import { parseTransaction } from "../src/bitcoin.ts";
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
    if (["script", undefined].includes(hashType) || name === "p2sh multisig" || name === "p2a") continue;
    assert.ok(results.some((r) => r.kind === kind && r.hashType === hashType && r.ok), `${name}: ${JSON.stringify(results.filter((r) => !r.ok).slice(0, 2))}`);
    for (const r of results.filter((r) => r.ok !== undefined)) assert.equal(r.ok, true, `${name} input ${r.index}: ${r.reason}`);
  }
});

test("inputs this doesn't check are reported with why, never passed", () => {
  const { kinds } = load();
  const reasons = (name: string) => check(kinds[name]).filter((r) => r.ok === undefined).map((r) => r.reason);
  assert.ok(reasons("p2tr script path").some((r) => /a Taproot script path/.test(r!)));
  assert.ok(reasons("p2wsh").some((r) => /a P2WSH script/.test(r!)));
  assert.ok(reasons("p2sh multisig").some((r) => /a P2SH script other than P2WPKH/.test(r!)));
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
  assert.equal(checked, 31, "the page's 31 inputs of kinds this checks");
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
