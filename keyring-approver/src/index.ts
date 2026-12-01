import { type Context, Hono } from 'hono';
import { appEnv } from './env.js';
import { esc, page } from './html.js';
import { verifyPassword } from './password.js';
import { currentSession, endSession, sameOrigin, sessionSecret, startSession } from './session.js';

// Vercel's Hono preset deploys this default export as one function.
const app = new Hono();

const configured = (c: Context) => Boolean(appEnv(c).ADMIN_PASSWORD_HASH && sessionSecret(c));

function loginPage(error?: string, status = 200) {
  return page(
    'Sign in',
    `<h1>Keyring approver</h1>
<p class="muted">Sign in to review unlock requests.</p>
${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
<form method="post" action="/login">
  <label for="password">Admin password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
  <button type="submit">Sign in</button>
</form>`,
    status,
  );
}

app.get('/', (c) => c.redirect('/dashboard', 303));

// Setup helper: hashes a password and makes random secrets entirely in the browser (public/hash.js).
// Nothing is posted to the server, so it's safe to leave public.
app.get('/hash', () =>
  page(
    'Generate secrets',
    `<h1>Generate secrets</h1>
<p class="muted">Runs only in this browser. Nothing you type here is sent anywhere.</p>
<noscript><p class="error">This page needs JavaScript.</p></noscript>

<h2>Admin password hash</h2>
<form id="hash-form">
  <label for="pw">Password</label>
  <input id="pw" type="password" autocomplete="new-password" minlength="12" required>
  <label for="pw2">Confirm password</label>
  <input id="pw2" type="password" autocomplete="new-password" minlength="12" required>
  <button type="submit">Hash</button>
</form>
<p id="hash-status" class="muted" role="status"></p>
<output id="hash-out" aria-label="ADMIN_PASSWORD_HASH"></output>
<button id="hash-copy" class="secondary" type="button" disabled>Copy hash</button>

<h2>Random secret</h2>
<p class="muted">64 characters (384 bits). Use it for SESSION_SECRET.</p>
<button id="secret-gen" type="button">Generate</button>
<output id="secret-out" aria-label="Random secret"></output>
<button id="secret-copy" class="secondary" type="button" disabled>Copy secret</button>`,
    200,
    '/hash.js',
  ),
);

app.get('/login', async (c) => ((await currentSession(c)) ? c.redirect('/dashboard', 303) : loginPage()));

app.post('/login', sameOrigin, async (c) => {
  if (!configured(c)) return loginPage('Login is disabled: the server is not configured yet.', 503);
  const form = await c.req.parseBody();
  const password = typeof form.password === 'string' ? form.password : '';
  if (password && password.length <= 1024 && verifyPassword(password, appEnv(c).ADMIN_PASSWORD_HASH!)) {
    await startSession(c);
    return c.redirect('/dashboard', 303);
  }
  return loginPage('Wrong password.', 401);
});

app.get('/dashboard', async (c) => {
  const session = await currentSession(c);
  if (!session) return c.redirect('/login', 303);
  const expires = new Date(session.expiresAt).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  return page(
    'Dashboard',
    `<div class="row">
  <h1>Unlock requests</h1>
  <form method="post" action="/logout"><button class="secondary" type="submit">Sign out</button></form>
</div>
<p class="muted">Signed in until ${esc(expires)}</p>
<div class="empty">No pending requests.<br><span class="muted">Requests from the VPS will appear here with a code to match. (Not built yet.)</span></div>`,
  );
});

app.post('/logout', sameOrigin, (c) => {
  endSession(c);
  return c.redirect('/login', 303);
});

export default app;
