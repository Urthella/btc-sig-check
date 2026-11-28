import assert from "node:assert/strict";
import { test } from "node:test";

import { ecdsaVerify, schnorrVerify } from "../src/secp256k1.ts";

const hex = (s: string) => Buffer.from(s, "hex");

test("BIP-340's test vectors verify, and a changed one doesn't", () => {
  // Vectors 0 and 1 of BIP-340's test-vectors.csv.
  const v0 = { key: "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9", msg: "0".repeat(64), sig: "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0" };
  const v1 = { key: "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", msg: "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", sig: "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A" };
  for (const v of [v0, v1]) assert.equal(schnorrVerify(hex(v.key), hex(v.msg), hex(v.sig)), true, v.key);
  const bad = hex(v1.sig);
  bad[40] ^= 1;
  assert.equal(schnorrVerify(hex(v1.key), hex(v1.msg), bad), false);
  assert.equal(schnorrVerify(hex(v1.key), hex(v0.msg), hex(v1.sig)), false, "another message");
  // BIP-340 vector 5: a public key not on the curve.
  assert.equal(schnorrVerify(hex("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34"), hex(v1.msg), hex(v1.sig)), false);
});

test("ECDSA verifies a signature over the double SHA-256 of a preimage, with either key form", async () => {
  const { generateKeyPairSync, sign, createHash } = await import("node:crypto");
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const point = publicKey.export({ format: "der", type: "spki" }).subarray(-65);
  const compressed = Buffer.concat([Buffer.of(2 + (point[64] & 1)), point.subarray(1, 33)]);
  const preimage = Buffer.from("a sighash preimage");
  // Signed over sha256(sha256(preimage)), as Bitcoin signs.
  const der = sign("sha256", createHash("sha256").update(preimage).digest(), privateKey);
  assert.equal(ecdsaVerify(compressed, preimage, der), true);
  assert.equal(ecdsaVerify(point, preimage, der), true);
  assert.equal(ecdsaVerify(compressed, Buffer.from("another preimage"), der), false);
  assert.equal(ecdsaVerify(Buffer.alloc(33, 2), preimage, der), false, "a key not on the curve");
});

test("a signature whose R has an odd y fails, though its x matches: BIP-340 wants it even", async () => {
  const { ORDER, taggedHash, timesG } = await import("../src/secp256k1.ts");
  const int = (b: Uint8Array) => BigInt(`0x${Buffer.from(b).toString("hex")}`);
  const bytes = (n: bigint) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
  // A key with an even y, as x-only keys have.
  let d = 7n;
  if (timesG(d).y & 1n) d = ORDER - d;
  const key = bytes(timesG(d).x);
  const message = Buffer.alloc(32, 5);
  // Sign the way BIP-340 does with nonce k: s = k + e·d, where R = k·G and e = H(R.x ++ P ++ m).
  const signWith = (k: bigint) => {
    const r = bytes(timesG(k).x);
    const e = int(taggedHash("BIP0340/challenge", r, key, message)) % ORDER;
    return Buffer.concat([r, bytes((k + e * d) % ORDER)]);
  };
  let k = 11n;
  while (!(timesG(k).y & 1n)) k++;
  assert.equal(schnorrVerify(key, message, signWith(k)), false, "R has an odd y");
  assert.equal(schnorrVerify(key, message, signWith(ORDER - k)), true, "-R has the same x and an even y");
});
