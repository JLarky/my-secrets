// Tiny HTML helpers: no framework, no client JS.

const ESC: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (v: unknown) => String(v).replace(/[&<>"']/g, (ch) => ESC[ch]);

export const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  // same-origin, not no-referrer: no-referrer makes Chrome send `Origin: null` on form posts.
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

/** `script` is a same-origin module URL (e.g. '/hash.js'); inline scripts stay blocked by the CSP. */
export function page(title: string, body: string, status = 200, script?: string, refreshSeconds?: number) {
  const headers: Record<string, string> = { ...SECURITY_HEADERS };
  if (script) headers['Content-Security-Policy'] = headers['Content-Security-Policy'].replace("default-src 'none'", "default-src 'none'; script-src 'self'");
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">${refreshSeconds ? `\n<meta http-equiv="refresh" content="${refreshSeconds}">` : ''}
<title>${esc(title)} · Keyring approver</title>
<style>
  :root { color-scheme: light dark; --bg:#f6f7f9; --card:#fff; --fg:#16181d; --muted:#5d6470; --line:#dde1e7; --accent:#2f5fd0; --bad:#b42318; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0f1115; --card:#171a21; --fg:#e8eaee; --muted:#9aa2ae; --line:#2a2f3a; --accent:#7aa2ff; --bad:#ff8a80; } }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.5 system-ui, sans-serif; }
  main { max-width: 34rem; margin: 10vh auto; padding: 0 16px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:24px; }
  h1 { font-size:1.25rem; margin:0 0 4px; }
  p.muted, .muted { color:var(--muted); font-size:.9rem; }
  label { display:block; font-weight:600; margin:16px 0 6px; }
  output, .out { display:block; width:100%; margin-top:8px; padding:10px 12px; border:1px solid var(--line); border-radius:8px; background:var(--bg); font:13px/1.4 ui-monospace, monospace; word-break:break-all; min-height:2.6em; }
  h2 { font-size:1rem; margin:24px 0 4px; }
  input[type=password] { width:100%; padding:10px 12px; font:inherit; border:1px solid var(--line); border-radius:8px; background:var(--bg); color:var(--fg); }
  button { margin-top:16px; padding:10px 16px; font:inherit; font-weight:600; border:0; border-radius:8px; background:var(--accent); color:#fff; cursor:pointer; }
  button.secondary { background:transparent; color:var(--fg); border:1px solid var(--line); }
  .error { color:var(--bad); font-weight:600; }
  .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; justify-content:space-between; }
  .empty { border:1px dashed var(--line); border-radius:8px; padding:20px; text-align:center; color:var(--muted); margin-top:16px; }
  code { font-family: ui-monospace, monospace; }
  .code { font: 700 2rem/1.2 ui-monospace, monospace; letter-spacing: .08em; text-align:center; padding:16px; border:2px solid var(--accent); border-radius:10px; margin:16px 0; }
  ul.reqs { list-style:none; padding:0; margin:16px 0 0; }
  ul.reqs li { border:1px solid var(--line); border-radius:8px; padding:10px 12px; margin-bottom:8px; }
  ul.reqs a { color:var(--accent); font-weight:600; text-decoration:none; }
  dl { display:grid; grid-template-columns:auto 1fr; gap:4px 12px; margin:0; }
  dt { color:var(--muted); } dd { margin:0; word-break:break-all; }
  .actions { display:flex; gap:8px; flex-wrap:wrap; }
  button.danger { background:var(--bad); }
  .pill { font-size:.8rem; padding:1px 8px; border-radius:99px; border:1px solid var(--line); color:var(--muted); }
</style>
</head>
<body><main><div class="card">${body}</div></main>${script ? `<script type="module" src="${esc(script)}"></script>` : ''}</body>
</html>`;
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', ...headers } });
}
