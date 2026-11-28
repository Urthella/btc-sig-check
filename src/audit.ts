// Fetches transactions with the outputs they spend from an Esplora API, checks every input, and
// sums up by kind of input and signature hash type.

import { type Tx, display, parseBlock, parseTransaction } from "./bitcoin.ts";
import { type InputResult, type Spent, checkTransaction } from "./check.ts";
import type { Esplora } from "./esplora.ts";

/** Esplora's view of a transaction: only what's needed of each input's spent output. */
interface EsploraTx {
  txid: string;
  vin: { is_coinbase: boolean; prevout: { scriptpubkey: string; value: number } | null }[];
}

export interface Fetched {
  block?: { height: number; hash: string; transactions: number };
  txs: { tx: Tx; spent: (Spent | null)[] }[];
}

const spentOf = (t: EsploraTx) => t.vin.map((v) => (v.is_coinbase || !v.prevout ? null : { script: Buffer.from(v.prevout.scriptpubkey, "hex"), value: BigInt(v.prevout.value) }));
const PAGE = 25;

/** The first `count` transactions of a block, with their spent outputs, 25 to a page. */
export async function collectBlock(api: Esplora, id: string | undefined, count: number): Promise<Fetched> {
  const hash = id === undefined ? await api.text("/blocks/tip/hash") : /^\d+$/.test(id) ? await api.text(`/block-height/${id}`) : id;
  const { height } = await api.json<{ height: number }>(`/block/${hash}`);
  const all = parseBlock(await api.bytes(`/block/${hash}/raw`));
  const wanted = all.slice(0, count);
  const spent = new Map<string, (Spent | null)[]>();
  for (let start = 0; start < wanted.length; start += PAGE) for (const t of await api.json<EsploraTx[]>(`/block/${hash}/txs/${start}`)) spent.set(t.txid, spentOf(t));
  return {
    block: { height, hash, transactions: all.length },
    txs: wanted.map((tx) => {
      const s = spent.get(display(tx.txid));
      if (!s) throw new Error(`the API listed no spent outputs for ${display(tx.txid)}`);
      return { tx, spent: s };
    }),
  };
}

export async function collectTransactions(api: Esplora, txids: string[]): Promise<Fetched> {
  const txs = [];
  for (const txid of txids) {
    const tx = parseTransaction(await api.bytes(`/tx/${txid}/raw`));
    // The bytes must be the transaction asked for: its ID is their hash.
    if (display(tx.txid) !== txid) throw new Error(`the API's bytes for ${txid} hash to ${display(tx.txid)}`);
    txs.push({ tx, spent: spentOf(await api.json<EsploraTx>(`/tx/${txid}`)) });
  }
  return { txs };
}

export interface Report {
  block?: Fetched["block"];
  transactions: number;
  inputs: number;
  /** By kind: inputs whose signatures verify, those whose don't, and each hash type seen. */
  kinds: Record<string, { verified: number; failed: number; hashTypes: Record<string, number> }>;
  /** Inputs not checked, by why. */
  unchecked: Record<string, number>;
  failures: (InputResult & { txid: string })[];
}

export function audit({ block, txs }: Fetched): Report {
  const report: Report = { block, transactions: txs.length, inputs: 0, kinds: {}, unchecked: {}, failures: [] };
  for (const { tx, spent } of txs) {
    for (const r of checkTransaction(tx, spent)) {
      report.inputs++;
      if (r.ok === undefined) {
        report.unchecked[r.reason!] = (report.unchecked[r.reason!] ?? 0) + 1;
        continue;
      }
      const k = (report.kinds[r.kind] ??= { verified: 0, failed: 0, hashTypes: {} });
      if (r.ok) k.verified++;
      else {
        k.failed++;
        report.failures.push({ ...r, txid: display(tx.txid) });
      }
      if (r.hashType) k.hashTypes[r.hashType] = (k.hashTypes[r.hashType] ?? 0) + 1;
    }
  }
  return report;
}

export const exitCode = (report: Report) => (report.failures.length ? 1 : 0);

const number = (n: number) => n.toLocaleString("en-US");
const KIND_NAMES: Record<string, string> = { p2pkh: "P2PKH", p2wpkh: "P2WPKH", p2sh: "P2SH", p2wsh: "P2WSH", "p2sh-p2wpkh": "P2WPKH in P2SH", "p2sh-p2wsh": "P2WSH in P2SH", p2tr: "Taproot key path", "p2wsh-multisig": "P2WSH multisig", "p2sh-p2wsh-multisig": "P2WSH multisig in P2SH", "p2sh-multisig": "P2SH multisig" };

export function describe(report: Report): string {
  const of = report.block ? `the first ${number(report.transactions)} of block ${number(report.block.height)}'s ${number(report.block.transactions)} transactions, ${report.block.hash}` : `${number(report.transactions)} transactions`;
  const lines = [`${of}: ${number(report.inputs)} inputs`];
  for (const [kind, k] of Object.entries(report.kinds).sort((a, b) => b[1].verified + b[1].failed - (a[1].verified + a[1].failed))) {
    const types = Object.entries(k.hashTypes).sort((a, b) => b[1] - a[1]).map(([t, n]) => `${t} ${number(n)}`).join(", ");
    lines.push(`  ${KIND_NAMES[kind] ?? kind}: ${number(k.verified)} of ${number(k.verified + k.failed)} inputs verify (${types})`);
  }
  for (const f of report.failures.slice(0, 10)) lines.push(`    ${f.txid}:${f.index}: ${f.reason}`);
  const skipped = Object.entries(report.unchecked).sort((a, b) => b[1] - a[1]);
  if (skipped.length) lines.push(`  not checked: ${skipped.map(([why, n]) => `${number(n)} × ${why}`).join("; ")}`);
  const checked = Object.values(report.kinds).reduce((s, k) => s + k.verified + k.failed, 0);
  lines.push(`  check: ${number(checked - report.failures.length)} of ${number(checked)} inputs verify`);
  return lines.join("\n");
}
