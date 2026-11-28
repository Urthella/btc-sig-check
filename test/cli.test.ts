// Runs the real CLI against a fake Esplora API serving the saved transactions, which can be told
// to misbehave.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

import { parseTransaction, varint } from "../src/bitcoin.ts";

interface Saved {
  txid: string;
  hex: string;
  spent: ({ script: string; value: string } | null)[];
}
const MAIN = fileURLToPath(new URL("../src/main.ts", import.meta.url));
const { kinds, page }: { kinds: Record<string, Saved>; page: Saved[] } = JSON.parse(gunzipSync(readFileSync(new URL("fixtures/mainnet.json.gz", import.meta.url))).toString());
const HASH = "00".repeat(32);
const all = new Map([...Object.values(kinds), ...page].map((s) => [s.txid, s]));
// The saved page as a 25-transaction block: a header, then the transactions.
const block = Buffer.concat([Buffer.alloc(80), varint(page.length), ...page.map((s) => Buffer.from(s.hex, "hex"))]);
const esplora = (s: Saved) => ({ txid: s.txid, vin: s.spent.map((o) => (o ? { is_coinbase: false, prevout: { scriptpubkey: o.script, value: Number(o.value) } } : { is_coinbase: true, prevout: null })) });

let rateLimits = 0;
/** Flip a byte of this transaction's first witness item: its txid stays, its signature breaks. */
let badWitness: string | undefined;
/** Change this transaction's lock time: its bytes no longer hash to its txid. */
let badBytes: string | undefined;

const server = createServer((request, response) => {
  const url = request.url!;
  const send = (status: number, body: string | Buffer) => response.writeHead(status).end(body);
  if (rateLimits > 0) {
    rateLimits--;
    return send(429, "Too Many Requests");
  }
  let m: RegExpMatchArray | null;
  if (url === "/api/blocks/tip/hash" || url === "/api/block-height/977915") return send(200, HASH);
  if (url === `/api/block/${HASH}`) return send(200, JSON.stringify({ id: HASH, height: 977_915 }));
  if (url === `/api/block/${HASH}/raw`) return send(200, block);
  if ((m = url.match(/^\/api\/block\/0{64}\/txs\/(\d+)$/))) return send(200, JSON.stringify(page.slice(Number(m[1]), Number(m[1]) + 25).map(esplora)));
  if ((m = url.match(/^\/api\/tx\/([0-9a-f]{64})(\/raw)?$/)) && all.has(m[1])) {
    const s = all.get(m[1])!;
    if (!m[2]) return send(200, JSON.stringify(esplora(s)));
    const raw = Buffer.from(s.hex, "hex");
    if (badBytes === m[1]) raw.writeUInt32LE(raw.readUInt32LE(raw.length - 4) + 1, raw.length - 4);
    if (badWitness === m[1]) {
      const item = parseTransaction(raw).inputs[0].witness[0];
      item[8] ^= 1;
    }
    return send(200, raw);
  }
  send(404, "Not Found");
});
await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
server.unref();
const API = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api`;

function run(...args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(process.execPath, [MAIN, "--api", API, ...args], (error, stdout, stderr) => resolve({ code: error ? Number(error.code) : 0, stdout, stderr }));
  });
}

test("checks a block's transactions, exit 0", async () => {
  const { code, stdout, stderr } = await run();
  assert.equal(code, 0, stderr);
  assert.match(stdout, new RegExp(`^the first 25 of block 977,915's 25 transactions, ${HASH}: [\\d,]+ inputs\n`));
  // Counted by input: a multisig input's signatures pass or fail together.
  assert.match(stdout, /\n  P2WPKH: (\d+) of \1 inputs verify \(ALL \d+/);
  assert.match(stdout, /\n  check: 33 of 33 inputs verify$/m);
  assert.match(stdout, /\n  P2WSH multisig: 1 of 1 inputs verify \(ALL 1\)\n/);
});

test("--block and --txs pick which transactions", async () => {
  const { code, stdout } = await run("--block", "977915", "--txs", "10");
  assert.equal(code, 0, stdout);
  assert.match(stdout, /^the first 10 of block 977,915's 25 transactions/);
});

test("--tx checks transactions by ID, and --json prints the report", async () => {
  const ids = ["p2pkh ALL|ANYONECANPAY", "p2tr SINGLE|ANYONECANPAY", "p2a"].map((k) => kinds[k].txid);
  const { code, stdout, stderr } = await run(...ids.flatMap((id) => ["--tx", id]), "--json");
  assert.equal(code, 0, stderr);
  const report = JSON.parse(stdout);
  assert.equal(report.transactions, 3);
  assert.equal(report.kinds.p2pkh.hashTypes["ALL|ANYONECANPAY"], 1);
  assert.equal(report.kinds.p2tr.hashTypes["SINGLE|ANYONECANPAY"], 1);
  assert.equal(report.unchecked["a pay-to-anchor output has no signature"], 1);
});

test("a signature that doesn't verify exits 1 and names the input", async () => {
  badWitness = kinds["p2wpkh ALL"].txid;
  try {
    const { code, stdout } = await run("--tx", badWitness);
    assert.equal(code, 1, stdout);
    assert.match(stdout, new RegExp(`\n    ${badWitness}:0: the signature doesn't verify\n`));
  } finally {
    badWitness = undefined;
  }
});

test("bytes that don't hash to the transaction asked for exit 2", async () => {
  badBytes = kinds["p2pkh ALL"].txid;
  try {
    const { code, stderr } = await run("--tx", badBytes);
    assert.equal(code, 2);
    assert.match(stderr, new RegExp(`btc-sig-check: the API's bytes for ${badBytes} hash to [0-9a-f]{64}`));
  } finally {
    badBytes = undefined;
  }
});

test("an API that rate-limits is asked again", async () => {
  rateLimits = 2;
  const { code, stderr } = await run("--tx", kinds["p2tr DEFAULT"].txid);
  assert.equal(code, 0, stderr);
  assert.equal(rateLimits, 0);
});

test("bad arguments and an unreachable API exit 2", async () => {
  for (const args of [["--txs", "0"], ["--txs", "10001"], ["--block", "tip"], ["--tx", "abc"], ["--tx", kinds["p2a"].txid, "--block", "1"], ["--depth", "1"]]) {
    const bad = await run(...args);
    assert.equal(bad.code, 2, `${args}: ${bad.stderr}`);
    assert.match(bad.stderr, /usage: btc-sig-check/);
  }
  const closed = await new Promise<number>((resolve) => execFile(process.execPath, [MAIN, "--api", "http://127.0.0.1:1"], (error) => resolve(error ? Number(error.code) : 0)));
  assert.equal(closed, 2);
});
