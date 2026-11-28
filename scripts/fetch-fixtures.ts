// Saves the transactions the tests check, each as its raw hex with every input's spent output:
// one per kind of input and signature hash type found on mainnet, and the first 25 transactions
// of block 977,915. Run: node scripts/fetch-fixtures.ts

import { writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

import { Esplora } from "../src/esplora.ts";

const api = new Esplora("https://mempool.space/api");

/** Found by scanning blocks 820,000 to 820,002 and 977,914 to 977,916. */
const KINDS: Record<string, string> = {
  "p2pkh ALL": "f43bd81ea1839f7ebe8761a37f1113a8b9890d8a10bf664a1ed022426e660c9c",
  "p2pkh ALL|ANYONECANPAY": "e8bd5289fe10fe365e7378bb63089945d2bf1bbf190475c3b83dc07b50b9e3b2",
  "p2wpkh ALL": "54ddddff9075eaad2c12f0c5fd365d2ca7d9150d9f96ccd1d7e828be28b86173",
  "p2wpkh ALL|ANYONECANPAY": "a314f88d445fd3c5fc7b9e133e750000908da57dcc7b1d0cc3ce6f0073a4b6d1",
  "p2wpkh SINGLE|ANYONECANPAY": "919c6e46a4ef14b68a328a91ede784afb0a3d8708c3c461f45560f6bf8e0fd21",
  "p2sh-p2wpkh ALL": "ddca15ccc1a0920ffc9881db5140280975c37d311724c8e32b75936d38b87abe",
  "p2sh-p2wpkh SINGLE|ANYONECANPAY": "28616f29bae404407b68710d16b69ac5306caa2eb4d021a2215901988222e7cf",
  "p2tr DEFAULT": "befea13d2abd1fd63de3f49248d9cf08d03ec788505504e37bd84f2e0e3ab029",
  "p2tr ALL": "c773e0ae41d0dc85e53136bc4c7a14d84f10f9ea720f35eede36eea5a58eaa7b",
  "p2tr SINGLE|ANYONECANPAY": "5f8433fd0c426c917533260e1cf44d86bb0f326bc0a5aca2a380714f9fe058e1",
  "p2tr script path": "27a71076cfb2ba0900a56d316c197ff5617d92fe1d9e1be55848c7d14fe30642",
  "p2wsh": "3f4885504324b09966d4e59e487c65f309ccdb1201d27846c83204652d92d63c",
  "p2sh multisig": "11ad00ef4b142728f3b18375fab4bd4e3a704c6d85a15043c797eb1c51a24edb",
  "p2a": "a987461033502c1aa4e7da126763c873da8068cd05b145d3e16a59e0b20ec9e0",
  // Multisig, from block 977,916: bare P2WSH 2-of-3 (with a legacy P2SH one at input 12), 2-of-2
  // and 3-of-7, and P2WSH inside P2SH; and scripts that aren't multisig, bare and nested.
  "p2wsh-multisig 2-of-3": "5933990fab4d2ce9a3bd98e7d1d29fbc7f5037e94a847f7733c5594c30a793c1",
  "p2wsh-multisig 2-of-2": "8461092f8a443a8847bd05ba641a98c9138aea623f1ad6740db9ee2a1e02d1c3",
  "p2wsh-multisig 3-of-7": "eb517a277cc3e7eb3dcc46dd882fb9ff29315487a876b7e7c55e4b44fb34987d",
  "p2sh-p2wsh-multisig 2-of-3": "f8c955d044caa46f8110238b83cfd89a140373e17cd58ed5f8c43f4eb2c2cc9a",
  "p2wsh script": "0e103e21cdbccbc8f8613800af4faf44a725d1de1719f18377fa80980a55db8b",
  "p2sh-p2wsh script": "130661e6b4daa35704ba79500e0a2beec541b6eb82c6da25ca4311149b68cd94",
};

interface EsploraTx {
  txid: string;
  vin: { is_coinbase: boolean; prevout: { scriptpubkey: string; value: number } | null }[];
}

const spent = (t: EsploraTx) => t.vin.map((v) => (v.is_coinbase ? null : { script: v.prevout!.scriptpubkey, value: String(v.prevout!.value) }));

const kinds: Record<string, unknown> = {};
for (const [kind, txid] of Object.entries(KINDS)) {
  const t = await api.json<EsploraTx>(`/tx/${txid}`);
  kinds[kind] = { txid, hex: await api.text(`/tx/${txid}/hex`), spent: spent(t) };
}
const hash = await api.text("/block-height/977915");
const page = [];
for (const t of await api.json<EsploraTx[]>(`/block/${hash}/txs/0`)) page.push({ txid: t.txid, hex: await api.text(`/tx/${t.txid}/hex`), spent: spent(t) });
writeFileSync(new URL("../test/fixtures/mainnet.json.gz", import.meta.url), gzipSync(JSON.stringify({ kinds, page }), { level: 9 }));
console.log(`${Object.keys(kinds).length} kinds, ${page.length} transactions of block 977,915`);
