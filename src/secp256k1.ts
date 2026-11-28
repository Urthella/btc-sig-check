// Signature checks on secp256k1: ECDSA through Node's crypto, and BIP-340 Schnorr, which Node
// doesn't have, in BigInt arithmetic.

import { createHash, createPublicKey, verify } from "node:crypto";

const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G: Point = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n, 1n];

/** Jacobian coordinates: (X / Z², Y / Z³); Z of 0 is the point at infinity. */
type Point = [bigint, bigint, bigint];
const INFINITY: Point = [0n, 1n, 0n];

const mod = (a: bigint) => ((a % P) + P) % P;
function pow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  for (let b = mod(base), e = exp; e > 0n; e >>= 1n, b = (b * b) % P) if (e & 1n) result = (result * b) % P;
  return result;
}

function double([x, y, z]: Point): Point {
  if (z === 0n || y === 0n) return INFINITY;
  const a = (x * x) % P;
  const b = (y * y) % P;
  const c = (b * b) % P;
  const d = mod(2n * ((x + b) ** 2n - a - c));
  const e = mod(3n * a);
  const x3 = mod(e * e - 2n * d);
  return [x3, mod(e * (d - x3) - 8n * c), mod(2n * y * z)];
}

function add(p: Point, q: Point): Point {
  if (p[2] === 0n) return q;
  if (q[2] === 0n) return p;
  const [z1z1, z2z2] = [(p[2] * p[2]) % P, (q[2] * q[2]) % P];
  const [u1, u2] = [(p[0] * z2z2) % P, (q[0] * z1z1) % P];
  const [s1, s2] = [(p[1] * q[2] * z2z2) % P, (q[1] * p[2] * z1z1) % P];
  if (u1 === u2) return s1 === s2 ? double(p) : INFINITY;
  const h = mod(u2 - u1);
  const r = mod(s2 - s1);
  const hh = (h * h) % P;
  const hhh = (h * hh) % P;
  const x3 = mod(r * r - hhh - 2n * u1 * hh);
  return [x3, mod(r * (u1 * hh - x3) - s1 * hhh), (h * p[2] * q[2]) % P];
}

function multiply(k: bigint, point: Point): Point {
  let result = INFINITY;
  for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) {
    result = double(result);
    if ((k >> i) & 1n) result = add(result, point);
  }
  return result;
}

const affine = ([x, y, z]: Point) => {
  const zi = pow(z, P - 2n);
  return { x: (x * zi * zi) % P, y: (y * zi * zi * zi) % P };
};

const int = (b: Uint8Array) => BigInt(`0x${Buffer.from(b).toString("hex") || "0"}`);
const sha256 = (...parts: Uint8Array[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

/** BIP-340's tagged hash: sha256(sha256(tag) ++ sha256(tag) ++ data). */
export const taggedHash = (tag: string, ...data: Uint8Array[]) => {
  const t = sha256(Buffer.from(tag));
  return sha256(t, t, ...data);
};

/** The point with this x and an even y, or null if x isn't on the curve. */
function liftX(x: bigint): Point | null {
  if (x >= P) return null;
  const c = mod(x ** 3n + 7n);
  const y = pow(c, (P + 1n) / 4n);
  if ((y * y) % P !== c) return null;
  return [x, y & 1n ? P - y : y, 1n];
}

/** k·G in affine coordinates: what a test needs to build a signature of its own. */
export const timesG = (k: bigint) => affine(multiply(k, G));
export const ORDER = N;

/** BIP-340: R = s·G − e·P must have an even y and r as its x, e = H(r ++ P ++ m). */
export function schnorrVerify(key: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (key.length !== 32 || signature.length !== 64) return false;
  const point = liftX(int(key));
  const [r, s] = [int(signature.subarray(0, 32)), int(signature.subarray(32))];
  if (!point || r >= P || s >= N) return false;
  const e = int(taggedHash("BIP0340/challenge", signature.subarray(0, 32), key, message)) % N;
  const R = add(multiply(s, G), multiply(N - e, point));
  if (R[2] === 0n) return false;
  const { x, y } = affine(R);
  return !(y & 1n) && x === r;
}

const SPKI = { 33: "3036301006072a8648ce3d020106052b8104000a032200", 65: "3056301006072a8648ce3d020106052b8104000a034200" } as Record<number, string>;

/** ECDSA over sha256(sha256(preimage)), Bitcoin's sighash, with a compressed or uncompressed key. */
export function ecdsaVerify(key: Uint8Array, preimage: Uint8Array, der: Uint8Array): boolean {
  if (!SPKI[key.length]) return false;
  try {
    const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from(SPKI[key.length], "hex"), key]), format: "der", type: "spki" });
    // Node hashes what it's given once more: sha256 of sha256(preimage) is the sighash.
    return verify("sha256", sha256(preimage), publicKey, der);
  } catch {
    return false;
  }
}
