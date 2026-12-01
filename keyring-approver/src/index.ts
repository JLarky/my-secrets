import { type Context, Hono } from 'hono';
import { appEnv, clientIp } from './env.js';
import { esc, page } from './html.js';
import { verifyPassword } from './password.js';
import { currentSession, endSession, sameOrigin, sessionSecret, startSession } from './session.js';
import { api } from './api.js';
import { getRequest, loginBlockedFor, putRequest, recentRequests, recordLoginFailure, type UnlockRequest } from './store.js';

// Vercel's Hono preset deploys this default export as one function.
const app = new Hono();

const configured = (c: Context) => Boolean(appEnv(c).ADMIN_PASSWORD_HASH && sessionSecret(c));

function loginPage(error?: string, status = 200, next = '/dashboard') {
  return page(
    'Sign in',
    `<h1>Keyring approver</h1>
<p class="muted">Sign in to review unlock requests.</p>
${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
<form method="post" action="/login">
  <input type="hidden" name="next" value="${esc(next)}">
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
<p class="muted">64 characters (384 bits). Use a fresh one each for SESSION_SECRET and KEYRING_ROOT_KEY.</p>
<button id="secret-gen" type="button">Generate</button>
<output id="secret-out" aria-label="Random secret"></output>
<button id="secret-copy" class="secondary" type="button" disabled>Copy secret</button>`,
    200,
    '/hash.js',
  ),
);

/** Where to go after login: only our own request pages, never an arbitrary URL. */
const safeNext = (next: unknown) =>
  typeof next === 'string' && /^\/requests\/[A-Za-z0-9_-]{1,64}$/.test(next) ? next : '/dashboard';

app.get('/login', async (c) => {
  const next = safeNext(c.req.query('next'));
  return (await currentSession(c)) ? c.redirect(next, 303) : loginPage(undefined, 200, next);
});

app.post('/login', sameOrigin, async (c) => {
  const form = await c.req.parseBody();
  const next = safeNext(form.next);
  if (!configured(c)) return loginPage('Login is disabled: the server is not configured yet.', 503, next);
  const ip = clientIp(c);
  // Checked before the (slow) argon2id verify, so a blocked caller costs us nothing.
  const wait = await loginBlockedFor(ip);
  if (wait > 0) {
    const res = loginPage(`Too many failed sign-ins. Try again in ${Math.ceil(wait / 60)} min.`, 429, next);
    res.headers.set('Retry-After', String(wait));
    return res;
  }
  const password = typeof form.password === 'string' ? form.password : '';
  if (password && password.length <= 1024 && verifyPassword(password, appEnv(c).ADMIN_PASSWORD_HASH!)) {
    await startSession(c);
    return c.redirect(next, 303);
  }
  await recordLoginFailure(ip);
  return loginPage('Wrong password.', 401, next);
});

const utc = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
const ago = (ms: number) => {
  const s = Math.round((Date.now() - ms) / 1000);
  return s < 90 ? `${s}s ago` : `${Math.round(s / 60)} min ago`;
};
const effectiveStatus = (r: UnlockRequest) => (r.status === 'pending' && Date.now() > r.expiresAt ? 'expired' : r.status);

app.get('/dashboard', async (c) => {
  const session = await currentSession(c);
  if (!session) return c.redirect('/login', 303);
  const reqs = await recentRequests();
  const anyPending = reqs.some((r) => effectiveStatus(r) === 'pending');
  const list = reqs.length
    ? `<ul class="reqs">${reqs
        .map((r) => {
          const st = effectiveStatus(r);
          const label = `${esc(r.scope)} · ${esc(r.name)} · ${esc(r.machine)}`;
          return `<li><div class="row">${st === 'pending' ? `<a href="/requests/${esc(r.id)}">${label}</a>` : `<span>${label}</span>`}<span class="pill">${esc(st)}</span></div><span class="muted">${esc(ago(r.createdAt))} from ${esc(r.ip)}</span></li>`;
        })
        .join('')}</ul>`
    : `<div class="empty">No requests yet.<br><span class="muted">Unlock requests from your machines appear here with a code to match.</span></div>`;
  return page(
    'Dashboard',
    `<div class="row">
  <h1>Unlock requests</h1>
  <form method="post" action="/logout"><button class="secondary" type="submit">Sign out</button></form>
</div>
<p class="muted">Signed in until ${esc(utc(session.expiresAt))}${anyPending ? ' · refreshing every 5 s' : ''}</p>
${list}`,
    200,
    undefined,
    anyPending ? 5 : undefined,
  );
});

app.get('/requests/:id', async (c) => {
  const id = c.req.param('id');
  if (!(await currentSession(c))) return c.redirect(`/login?next=${encodeURIComponent(safeNext(`/requests/${id}`))}`, 303);
  const r = await getRequest(id);
  if (!r) return page('Not found', `<h1>Request not found</h1><p class="muted">It may have expired.</p><p><a href="/dashboard">Back</a></p>`, 404);
  const st = effectiveStatus(r);
  const actions =
    st === 'pending'
      ? `<p>Approve only if this code matches the one on the machine's screen.</p>
<div class="actions">
  <form method="post" action="/requests/${esc(r.id)}/approve"><button type="submit">Approve</button></form>
  <form method="post" action="/requests/${esc(r.id)}/deny"><button class="danger" type="submit">Deny</button></form>
</div>`
      : `<p class="muted">This request is <strong>${esc(st)}</strong>.</p>`;
  return page(
    `Request ${r.code}`,
    `<h1>Unlock request</h1>
<div class="code" aria-label="Request code">${esc(r.code)}</div>
<dl>
  <dt>Machine</dt><dd>${esc(r.machine)}</dd>
  <dt>From IP</dt><dd>${esc(r.ip)}</dd>
  <dt>Scope</dt><dd>${esc(r.scope)}</dd>
  <dt>Keyring</dt><dd>${esc(r.name)}</dd>
  <dt>Requested</dt><dd>${esc(utc(r.createdAt))} (${esc(ago(r.createdAt))})</dd>
  <dt>Expires</dt><dd>${esc(utc(r.expiresAt))}</dd>
</dl>
${actions}
<p><a href="/dashboard">Back to requests</a></p>`,
  );
});

app.post('/requests/:id/:decision{approve|deny}', sameOrigin, async (c) => {
  if (!(await currentSession(c))) return c.redirect('/login', 303);
  const r = await getRequest(c.req.param('id') ?? '');
  if (!r || effectiveStatus(r) !== 'pending') return c.redirect(r ? `/requests/${r.id}` : '/dashboard', 303);
  r.status = c.req.param('decision') === 'approve' ? 'approved' : 'denied';
  r.decidedAt = Date.now();
  await putRequest(r);
  return c.redirect(`/requests/${r.id}`, 303);
});

app.route('/api/v1', api);

app.post('/logout', sameOrigin, (c) => {
  endSession(c);
  return c.redirect('/login', 303);
});

export default app;
