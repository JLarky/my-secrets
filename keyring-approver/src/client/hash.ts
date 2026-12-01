// Browser code for /hash. Everything runs locally: the password never leaves the device.
// Bundled to public/hash.js by `npm run build:client`.
import { hashPassword, verifyPassword } from '../password.js';

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

async function copy(text: string, button: HTMLButtonElement) {
  await navigator.clipboard.writeText(text);
  const label = button.textContent;
  button.textContent = 'Copied';
  setTimeout(() => (button.textContent = label), 1500);
}

function wireCopy(buttonId: string, outputId: string) {
  const button = $<HTMLButtonElement>(buttonId);
  button.addEventListener('click', () => {
    const text = $<HTMLElement>(outputId).textContent ?? '';
    if (text) void copy(text, button);
  });
}

$<HTMLFormElement>('hash-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const password = $<HTMLInputElement>('pw').value;
  const confirm = $<HTMLInputElement>('pw2').value;
  const status = $<HTMLElement>('hash-status');
  const out = $<HTMLElement>('hash-out');
  out.textContent = '';
  $<HTMLButtonElement>('hash-copy').disabled = true;
  if (password.length < 12) return void (status.textContent = 'Use at least 12 characters.');
  if (password !== confirm) return void (status.textContent = "Passwords don't match.");
  status.textContent = 'Hashing… (argon2id, can take a few seconds on a phone)';
  // Let the status paint before the CPU-heavy hash blocks the main thread.
  setTimeout(() => {
    const hash = hashPassword(password, crypto.getRandomValues(new Uint8Array(16)));
    if (!verifyPassword(password, hash)) return void (status.textContent = 'Self-check failed; nothing to copy.');
    out.textContent = hash;
    status.textContent = 'Done. Paste this into ADMIN_PASSWORD_HASH.';
    $<HTMLButtonElement>('hash-copy').disabled = false;
  }, 30);
});

$<HTMLButtonElement>('secret-gen').addEventListener('click', () => {
  const bytes = crypto.getRandomValues(new Uint8Array(48)); // 384 bits → 64 base64url chars
  const secret = btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  $<HTMLElement>('secret-out').textContent = secret;
  $<HTMLButtonElement>('secret-copy').disabled = false;
});

wireCopy('hash-copy', 'hash-out');
wireCopy('secret-copy', 'secret-out');
