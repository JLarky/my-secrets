// Wire protocol v1, shared by the server (Vercel) and the VPS client (kra).
// No imports on purpose: the client runs this file directly with Node's type stripping.
// See PROTOCOL.md for the spec.

export const PROTOCOL = 'kra-v1';
export const MAX_CLOCK_SKEW_MS = 60_000;
export const REQUEST_TTL_MS = 120_000;
export const UNLOCK_WINDOW_MS = 60 * 60_000;

/** Bytes backed by a plain ArrayBuffer (what WebCrypto's BufferSource type wants). */
type Bytes = Uint8Array<ArrayBuffer>;

const enc = new TextEncoder();
const subtle = globalThis.crypto.subtle;

export const b64u = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64u = (s: string): Bytes =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) =>
    c.charCodeAt(0),
  ) as Bytes;
export const randomB64u = (n: number) => b64u(crypto.getRandomValues(new Uint8Array(n)));

const concat = (...parts: Uint8Array[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) (out.set(p, o), (o += p.length));
  return out;
};
const sha256 = async (data: Bytes): Promise<Bytes> => new Uint8Array(await subtle.digest('SHA-256', data));
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

// ---------- request signing (Ed25519) ----------

/** Bytes that get signed: protocol, method, path and the SHA-256 of the exact body bytes. */
export async function signingInput(method: string, path: string, body: string) {
  return enc.encode(`${PROTOCOL}\n${method.toUpperCase()}\n${path}\n${hex(await sha256(enc.encode(body)))}`);
}

export async function verifySignature(publicKeyB64u: string, signatureB64u: string, input: Bytes) {
  try {
    const key = await subtle.importKey('raw', unb64u(publicKeyB64u), { name: 'Ed25519' }, false, ['verify']);
    return await subtle.verify({ name: 'Ed25519' }, key, unb64u(signatureB64u), input);
  } catch {
    return false;
  }
}

// ---------- matching code ----------

const B32 = 'ABCDEFGHJKMNPQRSTVWXYZ0123456789'; // no I, L, O, U: easy to read aloud
/** 8-character code both sides compute independently, shown as XXXX-XXXX. */
export async function requestCode(r: { id: string; machine: string; scope: string; name: string; nonce: string }) {
  const d = await sha256(enc.encode([PROTOCOL, r.id, r.machine, r.scope, r.name, r.nonce].join('\n')));
  let bits = 0, acc = 0, out = '';
  for (const byte of d) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < 8) out += B32[(acc >>> (bits -= 5)) & 31];
    if (out.length === 8) break;
  }
  return `${out.slice(0, 4)}-${out.slice(4)}`;
}

// ---------- key derivation ----------
// Root key (KEYRING_ROOT_KEY, server only) -> keyring key (per machine + keyring name), which
// becomes secretsd's master key on the machine. The *_id values are short public fingerprints.

async function hkdf(ikm: Bytes, salt: Bytes, info: Bytes, bytes = 32): Promise<Bytes> {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, bytes * 8));
}

/** Keyring key: stable per (root key, machine, keyring name). Stored nowhere; rotating the root key changes all of them. */
export function deriveKeyringKey(rootKey: string, machine: string, name: string) {
  return hkdf(enc.encode(rootKey), enc.encode('kra/keyring/v1'), concat(enc.encode(machine), new Uint8Array([0]), enc.encode(name)));
}

/** Root key id: the same for every machine; changes only when the root key is rotated. */
export const rootKeyId = async (rootKey: string) => hex(await sha256(enc.encode(`kra-kid\n${rootKey}`))).slice(0, 8);

/** Keyring key id: differs per machine and keyring name. Computed by the client from the key it received. */
export const keyringKeyId = async (keyringKey: Bytes) =>
  hex(await sha256(concat(enc.encode('kra-keyring-key-id\n'), keyringKey))).slice(0, 8);

// ---------- sealing the result to the machine (X25519 + HKDF + AES-256-GCM) ----------

export type Sealed = { epk: string; iv: string; ct: string };

const sealInfo = (id: string, machine: string, name: string, epk: Bytes, recipient: Bytes) =>
  concat(enc.encode(`${PROTOCOL} keyring ${machine} ${name}\n`), epk, recipient);

async function aesKey(shared: Bytes, id: string, info: Bytes) {
  const raw = await hkdf(shared, enc.encode(id), info);
  return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function seal(recipientB64u: string, ctx: { id: string; machine: string; name: string }, plaintext: string): Promise<Sealed> {
  const recipient = unb64u(recipientB64u);
  const pub = await subtle.importKey('raw', recipient, { name: 'X25519' }, false, []);
  const eph = (await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, eph.privateKey, 256));
  const epk = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const key = await aesKey(shared, ctx.id, sealInfo(ctx.id, ctx.machine, ctx.name, epk, recipient));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(ctx.id) }, key, enc.encode(plaintext)));
  return { epk: b64u(epk), iv: b64u(iv), ct: b64u(ct) };
}

export async function open(
  privateKey: CryptoKey,
  recipientB64u: string,
  ctx: { id: string; machine: string; name: string },
  sealed: Sealed,
): Promise<string> {
  const epk = unb64u(sealed.epk);
  const pub = await subtle.importKey('raw', epk, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, privateKey, 256));
  const key = await aesKey(shared, ctx.id, sealInfo(ctx.id, ctx.machine, ctx.name, epk, unb64u(recipientB64u)));
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(sealed.iv), additionalData: enc.encode(ctx.id) }, key, unb64u(sealed.ct));
  return new TextDecoder().decode(pt);
}

// ---------- message shapes ----------

export type UnlockBody = { v: 1; machine: string; ts: number; nonce: string; scope: 'keyring'; name: string };
export type ResultBody = { v: 1; machine: string; ts: number; nonce: string; id: string };
export type UnlockAccepted = { id: string; code: string; approveUrl: string; expiresAt: number; clientIp: string };
export type ResultPlaintext = {
  v: 1; id: string; machine: string; scope: 'keyring'; name: string; rootKeyId: string; keyringKey: string; unlockUntil: number;
};

export const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
