// Local dev server (Vercel isn't needed locally). Reads env from the shell, e.g.
//   ADMIN_PASSWORD_HASH='...' SESSION_SECRET='...' npm run dev
// On Vercel, files in public/ are served by the CDN; here we serve them ourselves.
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';
import app from '../src/index.js';

const local = new Hono();
local.use('/hash.js', serveStatic({ root: './public' }));
local.route('/', app);

const port = Number(process.env.PORT ?? 5181);
serve({ fetch: local.fetch, port }, () => console.log(`http://localhost:${port}`));
