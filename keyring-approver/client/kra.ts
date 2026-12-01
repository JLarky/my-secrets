#!/usr/bin/env node
// kra: VPS-side client for keyring-approver. Runs with plain Node (>= 22.18, type stripping).
//
//   kra init <machine-name> --server https://...   create machine keys + config, print the MACHINES entry
//   kra fetch [--name login]                        request an unlock, wait for approval, print the
//                                                   keyring secret (standard base64) on stdout
//
// Status and the code to match go to the terminal (stderr and /dev/tty), never stdout.
// Exit codes: 0 ok, 2 denied/expired/failed. Never prints private keys or the secret except to stdout of `fetch`.
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  b64u, open, randomB64u, requestCode, signingInput, unb64u, NAME_RE,
  type ResultPlaintext, type Sealed, type UnlockAccepted,
} from '../src/protocol.ts';

const subtle = globalThis.crypto.subtle;
const CONFIG_DIR = process.env.KRA_CONFIG_DIR ?? join(process.env.XDG_CONFIG_HOME ?? join(homedir(), '.config'), 'kra');
const CONFIG = join(CONFIG_DIR, 'machine.json');

type Config = { server: string; machine: string; sigPriv: string; sigPub: string; encPriv: string; encPub: string };

function say(msg: string) {
  // Visible to a human even when stderr is captured (e.g. by secretsd's logger).
  process.stderr.write(msg + '\n');
  try {
    const fd = openSync('/dev/tty', 'w');
    writeSync(fd, msg + '\n');
    closeSync(fd);
  } catch {}
}
function die(msg: string, code = 2): never {
  say(`kra: ${msg}`);
  process.exit(code);
}
function arg(name: string) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}

function writePrivateFile(path: string, data: string) {
  mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  const fd = openSync(path, 'wx', 0o600); // never overwrite existing keys
  writeSync(fd, data);
  closeSync(fd);
}

async function init() {
  const machine = process.argv[3];
  const server = arg('server');
  if (!machine || !NAME_RE.test(machine)) die('usage: kra init <machine-name> --server https://...');
  if (!server || !/^https?:\/\/[^/]+$/.test(server)) die('--server must be an origin like https://example.vercel.app');
  if (existsSync(CONFIG)) die(`${CONFIG} already exists; refusing to replace machine keys`);
  const sig = (await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const encKp = (await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const raw = async (k: CryptoKey, fmt: 'raw' | 'pkcs8') => b64u(new Uint8Array(await subtle.exportKey(fmt, k)));
  const cfg: Config = {
    server, machine,
    sigPriv: await raw(sig.privateKey, 'pkcs8'), sigPub: await raw(sig.publicKey, 'raw'),
    encPriv: await raw(encKp.privateKey, 'pkcs8'), encPub: await raw(encKp.publicKey, 'raw'),
  };
  writePrivateFile(CONFIG, JSON.stringify(cfg, null, 2) + '\n');
  say(`Created ${CONFIG} (mode 600). Public part for the server's MACHINES env var (add this machine's IP):`);
  process.stdout.write(JSON.stringify({ [machine]: { sig: cfg.sigPub, enc: cfg.encPub, ips: ['<this machine public IP>'] } }) + '\n');
}

function loadConfig(): Config {
  try {
    return JSON.parse(readFileSync(CONFIG, 'utf8')) as Config;
  } catch {
    die(`no machine config at ${CONFIG}; run kra init first`);
  }
}

async function signedPost<T>(cfg: Config, key: CryptoKey, path: string, body: object) {
  const raw = JSON.stringify(body);
  const sig = new Uint8Array(await subtle.sign({ name: 'Ed25519' }, key, await signingInput('POST', path, raw)));
  const res = await fetch(cfg.server + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-KRA-Signature': b64u(sig) },
    body: raw,
    signal: AbortSignal.timeout(15_000),
  });
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {}
  return { status: res.status, data: data as T & { error?: string; clientIp?: string } };
}

async function fetchSecret() {
  const cfg = loadConfig();
  const name = arg('name') ?? 'login';
  if (!NAME_RE.test(name)) die('invalid keyring name');
  const sigKey = await subtle.importKey('pkcs8', unb64u(cfg.sigPriv), { name: 'Ed25519' }, false, ['sign']);
  const encKey = await subtle.importKey('pkcs8', unb64u(cfg.encPriv), { name: 'X25519' }, false, ['deriveBits']);

  const nonce = randomB64u(16);
  const req = await signedPost<UnlockAccepted>(cfg, sigKey, '/api/v1/unlock', {
    v: 1, machine: cfg.machine, ts: Date.now(), nonce, scope: 'keyring', name,
  });
  if (req.status !== 202) {
    die(`unlock request refused (${req.status} ${req.data?.error ?? ''})${req.data?.clientIp ? `; server sees this machine as ${req.data.clientIp}` : ''}`);
  }
  const { id, code, approveUrl, expiresAt } = req.data;
  // The server's code must match ours: proves it bound the request to our nonce, machine and keyring.
  const expected = await requestCode({ id, machine: cfg.machine, scope: 'keyring', name, nonce });
  if (code !== expected) die(`server returned code ${code}, expected ${expected}; refusing`);
  say(`\nkra: unlock keyring "${name}" on ${cfg.machine}\n     code: ${code}\n     approve at: ${approveUrl}\n     (expires in ${Math.round((expiresAt - Date.now()) / 1000)} s)\n`);

  while (Date.now() < expiresAt + 5_000) {
    await new Promise((r) => setTimeout(r, 2_000));
    let res;
    try {
      res = await signedPost<{ status: string } & Sealed>(cfg, sigKey, `/api/v1/unlock/${id}/result`, {
        v: 1, machine: cfg.machine, ts: Date.now(), nonce: randomB64u(16), id,
      });
    } catch (e) {
      say(`kra: poll failed (${(e as Error).message}); retrying`);
      continue;
    }
    if (res.status === 202) continue;
    if (res.status !== 200) die(`unlock ${res.data?.error ?? `failed (${res.status})`}`);
    let plain: ResultPlaintext;
    try {
      plain = JSON.parse(await open(encKey, cfg.encPub, { id, machine: cfg.machine, name }, res.data)) as ResultPlaintext;
    } catch {
      die('could not decrypt the result (wrong machine key?)');
    }
    if (plain.id !== id || plain.machine !== cfg.machine || plain.name !== name || plain.scope !== 'keyring') {
      die('result does not match the request; refusing');
    }
    const secret = unb64u(plain.secret);
    if (secret.length !== 32) die('secret has the wrong length');
    say(`kra: approved (key id ${plain.kid}); unlocked until ${new Date(plain.unlockUntil).toISOString()}`);
    process.stdout.write(Buffer.from(secret).toString('base64') + '\n'); // secretsd expects standard base64
    secret.fill(0);
    return;
  }
  die('timed out waiting for approval');
}

const cmd = process.argv[2];
if (cmd === 'init') await init();
else if (cmd === 'fetch') await fetchSecret();
else die('usage: kra init <machine-name> --server <origin> | kra fetch [--name <keyring>]', 64);
