#!/usr/bin/env node
// kra: VPS-side client for keyring-approver. Runs with plain Node (>= 22.18, type stripping).
//
//   kra init <machine-name> --server https://... [--ip <public IPv4>]
//                                                   create machine keys + config, print the MACHINES entry
//   kra unlock [--name login] [--minutes N]         request the keyring key (one approval) and start secretsd with it;
//                                                   creates the keyring DB on first use; stays unlocked
//                                                   until `kra lock` or reboot, or N minutes if given
//   kra lock | kra status
//
// Status and the code to match go to the terminal (stderr and /dev/tty), never stdout.
// Exit codes: 0 ok, 2 denied/expired/failed. Never prints private keys or the keyring key.
import { spawn, spawnSync } from 'node:child_process';
import { closeSync, constants, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  b64u, keyringKeyId, open, randomB64u, requestCode, signingInput, unb64u, NAME_RE,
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
  const ip = arg('ip');
  if (ip !== undefined && !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) die('--ip must be an IPv4 address like 203.0.113.7');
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
  say(`Created ${CONFIG} (mode 600). Public part for the server's MACHINES env var${ip ? '' : ' (no --ip given: fill in "ips" before using it)'}:`);
  process.stdout.write(JSON.stringify({ [machine]: { sig: cfg.sigPub, enc: cfg.encPub, ips: ip ? [ip] : [] } }) + '\n');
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

/** Full request → approval → decrypt flow. Returns the 32-byte keyring key (caller must wipe it). */
async function requestKeyringKey(name: string): Promise<Uint8Array> {
  const cfg = loadConfig();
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
    const keyringKey = unb64u(plain.keyringKey);
    if (keyringKey.length !== 32) die('keyring key has the wrong length');
    say(`kra: approved (root key ${plain.rootKeyId}, keyring key ${await keyringKeyId(keyringKey)})`);
    return keyringKey;
  }
  die('timed out waiting for approval');
}

function keyringName() {
  const name = arg('name') ?? 'login';
  if (!NAME_RE.test(name)) die('invalid keyring name');
  return name;
}

// ---------- local keyring daemon (secretsd) ----------
// Unlocked = secretsd running on the session bus with the keyring key as its master key.
// Locked = not running. By default it stays unlocked until it is stopped (`kra lock`) or the
// machine reboots (nothing restarts it). With --minutes N systemd stops it after N minutes.

const DATA_DIR = process.env.KRA_DATA_DIR ?? join(process.env.XDG_DATA_HOME ?? join(homedir(), '.local/share'), 'kra');
const SECRETSD_SRC = join(DATA_DIR, 'secretsd');
const RUN_DIR = process.env.KRA_RUN_DIR ?? join(process.env.XDG_RUNTIME_DIR ?? `/run/user/${process.getuid?.()}`, 'kra');
const STATE = join(RUN_DIR, 'state.json');
const CLIENT_DIR = dirname(fileURLToPath(import.meta.url));
const dbPath = (name: string) => join(DATA_DIR, `keyring-${name}.db`);

/** unlockUntil null = until `kra lock` or reboot. */
type State = { name: string; unit: string; unlockUntil: number | null };
const untilText = (st: State) =>
  st.unlockUntil ? `until ${new Date(st.unlockUntil).toISOString()}` : 'until reboot or `kra lock`';
// secretsd runs as a transient systemd *user* unit, not as our child. A child would stay in the
// caller's cgroup (an SSH session, an agent's scope…) and be killed with it; the user manager
// keeps running until reboot (with lingering on), so the unit does too.
const unitName = (name: string) => `kra-secretsd-${name}`;
const unitActive = (unit: string) => spawnSync('systemctl', ['--user', 'is-active', '--quiet', unit]).status === 0;

function daemonUp(): boolean {
  const r = spawnSync('dbus-send', ['--session', '--print-reply', '--dest=org.freedesktop.DBus', '/',
    'org.freedesktop.DBus.NameHasOwner', 'string:org.freedesktop.secrets'], { encoding: 'utf8' });
  return r.status === 0 && r.stdout.includes('boolean true');
}

function readState(): State | null {
  try {
    return JSON.parse(readFileSync(STATE, 'utf8')) as State;
  } catch {
    return null;
  }
}

/**
 * Hands the key to one reader through a private FIFO (mode 600 in XDG_RUNTIME_DIR), so it never
 * touches disk or a command line. Waits for the reader to open the pipe (non-blocking retries).
 */
async function serveKeyOnce(fifo: string, keyB64: string, alive: () => boolean, what: string, timeoutMs = 20_000) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    try {
      const fd = openSync(fifo, constants.O_WRONLY | constants.O_NONBLOCK);
      writeSync(fd, keyB64 + '\n');
      closeSync(fd);
      return;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENXIO') throw e;
      if (!alive()) die(`${what} exited before reading the key; see ${join(DATA_DIR, 'secretsd.log')}`);
      if (Date.now() > until) die(`${what} never read the key`);
      await new Promise((r) => setTimeout(r, 100));
    }
  }
}

async function unlockCmd() {
  const name = keyringName();
  if (daemonUp()) {
    const st = readState();
    return say(`kra: already unlocked${st ? ` (keyring "${st.name}" ${untilText(st)})` : ' (by another secret service)'}`);
  }
  if (!existsSync(join(SECRETSD_SRC, 'secretsd', '__main__.py'))) die(`secretsd not installed at ${SECRETSD_SRC}`);
  const bus = process.env.DBUS_SESSION_BUS_ADDRESS;
  if (!bus) die('DBUS_SESSION_BUS_ADDRESS is not set (no session bus)');
  const minutes = Number(arg('minutes') ?? 0); // optional auto-lock window
  if (!Number.isFinite(minutes) || minutes < 0) die('--minutes must be a positive number');
  const unit = unitName(name);
  if (unitActive(unit)) die(`${unit} is running but not on this session bus; run \`kra lock --name ${name}\` first`);

  const keyringKey = await requestKeyringKey(name);
  const keyB64 = Buffer.from(keyringKey).toString('base64');
  keyringKey.fill(0);
  const unlockUntil = minutes > 0 ? Date.now() + minutes * 60_000 : null;

  mkdirSync(RUN_DIR, { recursive: true, mode: 0o700 });
  mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  const fifo = join(RUN_DIR, `key-${process.pid}.fifo`);
  if (spawnSync('mkfifo', ['-m', '600', fifo]).status !== 0) die('could not create key pipe');
  try {
    if (!existsSync(dbPath(name))) {
      say(`kra: creating keyring database ${dbPath(name)}`);
      const init = spawn('python3', ['-I', join(CLIENT_DIR, 'secretsd-init-db.py'), SECRETSD_SRC, dbPath(name), `file:${fifo}`], {
        stdio: ['ignore', 'inherit', 'inherit'],
      });
      let running = true;
      const done = new Promise<number | null>((r) => init.on('exit', (code) => ((running = false), r(code))));
      await serveKeyOnce(fifo, keyB64, () => running, 'database setup');
      if ((await done) !== 0) die('creating the keyring database failed');
    }

    const logPath = join(DATA_DIR, 'secretsd.log');
    closeSync(openSync(logPath, 'a', 0o600));
    const run = spawnSync('systemd-run', [
      '--user', '--quiet', '--collect', `--unit=${unit}`, `--working-directory=${SECRETSD_SRC}`,
      '-E', `DBUS_SESSION_BUS_ADDRESS=${bus}`,
      '-p', `StandardOutput=append:${logPath}`, '-p', `StandardError=append:${logPath}`, '-p', 'LimitCORE=0',
      // With a window, systemd stops the unit (= locks the keyring) when it's over.
      ...(unlockUntil ? ['-p', `RuntimeMaxSec=${Math.max(1, Math.floor((unlockUntil - Date.now()) / 1000))}`] : []),
      'python3', '-m', 'secretsd', '-F', '-d', dbPath(name), '-k', `file:${fifo}`,
    ], { stdio: ['ignore', 'ignore', 'inherit'] });
    if (run.status !== 0) die('could not start secretsd as a systemd user unit (is the user manager running? see SETUP.md 2.2)');
    await serveKeyOnce(fifo, keyB64, () => unitActive(unit), 'secretsd');
    for (let i = 0; i < 50 && !daemonUp(); i++) await new Promise((r) => setTimeout(r, 200));
    if (!daemonUp()) die(`secretsd did not start; see ${logPath}`);
    const st: State = { name, unit, unlockUntil };
    writeFileSync(STATE, JSON.stringify(st), { mode: 0o600 });
    say(`kra: keyring "${name}" unlocked ${untilText(st)}${unlockUntil ? ' (auto-locks then; `kra lock` to lock now)' : ''}`);
  } finally {
    rmSync(fifo, { force: true });
  }
}

function lockCmd() {
  const st = readState();
  const unit = st?.unit ?? unitName(keyringName());
  spawnSync('systemctl', ['--user', 'stop', unit]);
  rmSync(STATE, { force: true });
  for (let i = 0; i < 25 && daemonUp(); i++) spawnSync('sleep', ['0.2']);
  if (daemonUp()) die('keyring still unlocked (a secret service not started by kra is running)');
  say('kra: locked');
}

function statusCmd() {
  const up = daemonUp();
  const st = readState();
  if (!up) return say('kra: locked');
  say(st && unitActive(st.unit) ? `kra: keyring "${st.name}" unlocked ${untilText(st)}` : 'kra: a secret service is running, but not one started by kra');
}

const cmd = process.argv[2];
if (cmd === 'init') await init();
else if (cmd === 'unlock') await unlockCmd();
else if (cmd === 'lock') lockCmd();
else if (cmd === 'status') statusCmd();
else die('usage: kra init <machine> --server <origin> [--ip <IPv4>] | unlock [--minutes N] | lock | status   [--name <keyring>]', 64);
