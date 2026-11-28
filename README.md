# btc-sig-check

Checks Bitcoin transactions' signatures from their raw bytes and the outputs they spend, as a
public Esplora API serves them (mempool.space by default), with no node and no library. For each
input, `btc-sig-check`:

1. **tells what it spends** from the spent output's script: P2PKH, P2WPKH, P2WPKH inside P2SH,
   or a Taproot key;
2. **rebuilds what was signed**, by that output's rules: the legacy signature hash, BIP143's for
   SegWit v0, or BIP341's for Taproot, under the signature's own hash type;
3. **verifies the signature**: ECDSA through Node's crypto, BIP-340 Schnorr in its own BigInt
   secp256k1, since Node has none.

Inputs it doesn't check, like scripts and multisig, are counted with why. It exits 1 if a
signature doesn't verify.

## Why

A block explorer shows that a transaction was signed. Checking the signature takes knowing what
was signed, and that changes with each output type: three signature hash algorithms, six hash
types, and which parts of the transaction each one covers. `btc-sig-check` rebuilds them all from
the bytes, and shows what each covers on real transactions:

- **Legacy signatures don't cover the amount spent.** Changing a P2PKH input's amount leaves its
  signature valid, which is why SegWit's BIP143 added the amount to what's signed.
- **A Taproot signature covers every input's amount**, not only its own: change any input's, and
  every Taproot signature without ANYONECANPAY fails, while an ANYONECANPAY one still verifies.
- **SINGLE|ANYONECANPAY sells one input for one output:** the hash type that ordinals listings
  sign with, found on Taproot, P2WPKH and P2SH-P2WPKH inputs.
- **Pay-to-anchor outputs are everywhere:** in block 977,916, 393 of the 2,200 transactions spent a
  BIP431 pay-to-anchor output, which anyone can spend to bump a transaction's fee. It has no
  signature.

## Quick start

Needs Node 24 or later, and nothing else.

```sh
git clone https://github.com/Urthella/btc-sig-check && cd btc-sig-check
node src/main.ts --block 977916 --txs 10000
```

```text
the first 2,200 of block 977,916's 2,200 transactions, 0000000000000000000165a200059fb955efb8bac81fdb1c718b254b2b5c8ea5: 9,601 inputs
  P2WPKH: 5,009 of 5,009 signatures verify (ALL 5,008, ALL|ANYONECANPAY 1)
  Taproot key path: 1,607 of 1,607 signatures verify (DEFAULT 1,077, ALL 518, SINGLE|ANYONECANPAY 12)
  P2PKH: 1,546 of 1,546 signatures verify (ALL 1,545, ALL|ANYONECANPAY 1)
  P2WPKH in P2SH: 701 of 701 signatures verify (ALL 701)
  not checked: 393 × a pay-to-anchor output has no signature; 169 × a Taproot script path spend isn't checked; 89 × a P2WSH script isn't checked; 87 × a P2SH script other than P2WPKH isn't checked
  check: 8,863 of 8,863 signatures verify
```

- `--block HEIGHT|HASH` picks the block: the newest by default.
- `--txs N` checks its first N transactions, 25 to a page of the API: 100 by default, up to
  10,000, enough for any block.
- `--tx TXID` checks transactions by ID instead; repeat it for more.
- `--api URL` picks the Esplora API: `https://mempool.space/api` by default.
- `--json` prints the report as JSON.

Exit codes: 0 when every signature checked verifies, 1 when one doesn't, and 2 when it couldn't
check: bytes that don't hash to the transaction asked for, or bad arguments.

## What it does

- **Reads the block's raw bytes**, and the outputs each transaction spends from the API's
  transaction list. With `--tx`, a transaction's raw bytes must hash to its ID.
- **P2PKH**: the scriptSig pushes a signature and a key, the key must hash to the output's key
  hash, and the signature covers the legacy hash: the transaction with this input's script code
  and no other input's script. ALL and ALL|ANYONECANPAY are checked.
- **P2WPKH, bare or inside P2SH**: the witness holds a signature and a key that must hash to the
  program (inside P2SH, the redeem script must hash to the output's hash too), and the signature
  covers BIP143's hash: the input's own amount, the prevouts, sequences and outputs as the hash
  type says. ALL, ALL|ANYONECANPAY and SINGLE|ANYONECANPAY are checked.
- **Taproot key paths**: the witness's one item is a 64-byte signature, DEFAULT, or 65 bytes with
  its hash type. It's checked against the output's key, over BIP341's tagged hash of every spent
  amount and script, the transaction and its outputs, as the hash type says. DEFAULT, ALL and
  SINGLE|ANYONECANPAY are checked; a type BIP341 doesn't define fails.
- **Only the hash types real signatures showed:** each algorithm is checked under the types found
  on mainnet, so a real signature backs every path. Any other type is counted as not checked.
- **Not checked, and counted:** Taproot script paths, P2WSH and P2SH scripts other than P2WPKH,
  pay-to-anchor outputs, a Taproot annex, and the hash types above.

## How it's checked

- **The building blocks:**
  - BIP-340's test vectors, a key off the curve, and a signature built here whose R has an odd y,
    which must fail though its x matches;
  - ECDSA over the double SHA-256 of a preimage, with compressed and uncompressed keys.
- **Real transactions**, saved with their spent outputs by
  [`scripts/fetch-fixtures.ts`](scripts/fetch-fixtures.ts): one of each kind and hash type found
  by scanning blocks 820,000 to 820,002 and 977,914 to 977,916, and the first 25 of block 977,915.
  - Every saved transaction parses to its own ID, and every signature of a kind this checks
    verifies.
  - Then they're changed: a signature, a key or redeem script that doesn't hash to the output,
    an amount, a 65-byte signature with hash type 0. Each fails where its algorithm says it
    should, and only there.
  - A hash type no mainnet input showed, like NONE or plain SINGLE, is reported as not checked,
    and one BIP341 doesn't define fails.
- **End to end:** the CLI runs against a fake Esplora API serving those transactions:
  - a block's first transactions, or ones by `--tx`, are checked;
  - a signature that doesn't verify exits 1, and bytes that don't hash to the transaction asked
    for exit 2;
  - a rate-limited API is asked again;
  - bad arguments and an unreachable API exit 2.
- **Mutation testing:** thirty-two deliberate bugs were planted one at a time, and the tests
  caught every one.
- **Live**, on 2026-11-28: all 8,863 signatures of block 977,916 that this checks verified.

## Limits

- **Signatures only.** It doesn't run scripts, so a P2WSH, a multisig or a Taproot script path
  isn't checked, and neither are timelocks or whether an output was already spent.
- **The spent outputs come from the API.** A legacy signature doesn't commit to the spent amount,
  but SegWit and Taproot signatures do, so a wrong amount from the API fails them.
- **Mainnet's hash types as found:** NONE, plain SINGLE, Taproot ALL|ANYONECANPAY and the
  annex are left unchecked until a real input shows them. In blocks 820,000 to 820,002 and
  977,914 to 977,916, none did.

## License

MIT
