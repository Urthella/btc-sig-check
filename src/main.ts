#!/usr/bin/env node
// btc-sig-check: checks Bitcoin transactions' signatures from their raw bytes and the outputs they
// spend, as an Esplora API serves them: each input's legacy, BIP143 or BIP341 signature hash
// rebuilt, and its ECDSA or Schnorr signature verified. Exits 1 if one doesn't, 2 if it couldn't check.

import { parseArgs } from "node:util";

import { audit, collectBlock, collectTransactions, describe, exitCode } from "./audit.ts";
import { Esplora } from "./esplora.ts";

const USAGE = "usage: btc-sig-check [--api URL] [--block HEIGHT|HASH] [--txs N] [--tx TXID]... [--json]";
const HASH = /^[0-9a-f]{64}$/;

async function main(): Promise<number> {
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        api: { type: "string", default: "https://mempool.space/api" },
        block: { type: "string" },
        txs: { type: "string", default: "100" },
        tx: { type: "string", multiple: true, default: [] },
        json: { type: "boolean" },
        help: { type: "boolean", short: "h" },
      },
    }));
  } catch (error) {
    console.error(`${(error as Error).message}\n${USAGE}`);
    return 2;
  }
  if (values.help) {
    console.error(USAGE);
    return 0;
  }
  const bad = (why: string) => {
    console.error(`${why}\n${USAGE}`);
    return 2;
  };
  const count = Number(values.txs);
  if (!Number.isInteger(count) || count < 1 || count > 10_000) return bad(`--txs must be 1 to 10,000: ${values.txs}`);
  if (values.block !== undefined && !/^\d+$/.test(values.block) && !HASH.test(values.block)) return bad(`--block must be a height or a block hash: ${values.block}`);
  const wrong = values.tx.find((t) => !HASH.test(t));
  if (wrong) return bad(`--tx must be a transaction ID: ${wrong}`);
  if (values.tx.length && values.block !== undefined) return bad("--tx and --block don't go together");
  try {
    const api = new Esplora(values.api);
    const fetched = values.tx.length ? await collectTransactions(api, values.tx) : await collectBlock(api, values.block, count);
    const report = audit(fetched);
    console.log(values.json ? JSON.stringify(report, null, 2) : describe(report));
    return exitCode(report);
  } catch (error) {
    console.error(`btc-sig-check: ${(error as Error).message}`);
    return 2;
  }
}

// Not process.exit(): it can trip a libuv assertion on Windows.
process.exitCode = await main();
