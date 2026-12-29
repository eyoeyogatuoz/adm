const COOKIE_NAME = 'bbfs_admin_session';
const SESSION_SECONDS = 60 * 60 * 12;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });
}

function base64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function fromBase64url(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
async function hmac(value, secret) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value)));
}
async function makeSession(secret) {
  const payload = base64url(new TextEncoder().encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })));
  const signature = base64url(await hmac(payload, secret));
  return `${payload}.${signature}`;
}
async function validSession(request, secret) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
  if (!match) return false;
  const parts = match[1].split('.');
  if (parts.length !== 2) return false;
  try {
    const expected = await hmac(parts[0], secret);
    const supplied = fromBase64url(parts[1]);
    if (expected.length !== supplied.length) return false;
    let diff = 0;
    for (let i = 0; i < expected.length; i++) diff |= expected[i] ^ supplied[i];
    if (diff !== 0) return false;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64url(parts[0])));
    return payload.exp > Math.floor(Date.now() / 1000);
  } catch { return false; }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return new Response('Not found', { status: 404 });
    if (!env.MY_DB || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) return json({ error: 'Server belum dikonfigurasi.' }, 503);

    if (url.pathname === '/api/texts' && request.method === 'GET') {
      const row = await env.MY_DB.prepare('SELECT value FROM site_settings WHERE key = ?').bind('texts').first();
      let texts = {};
      if (row?.value) { try { texts = JSON.parse(row.value); } catch {} }
      return json(texts);
    }

    if (url.pathname === '/api/login' && request.method === 'POST') {
      let body;
      try { body = await request.json(); } catch { return json({ error: 'Invalid request' }, 400); }
      if (typeof body.password !== 'string' || body.password !== env.ADMIN_PASSWORD) return json({ error: 'Unauthorized' }, 401);
      const token = await makeSession(env.SESSION_SECRET);
      return json({ ok: true }, 200, { 'Set-Cookie': `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=${SESSION_SECONDS}` });
    }

    if (url.pathname === '/api/session' && request.method === 'GET') {
      return json({ authenticated: await validSession(request, env.SESSION_SECRET) });
    }

    if (url.pathname === '/api/logout' && request.method === 'POST') {
      return json({ ok: true }, 200, { 'Set-Cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0` });
    }

    if (url.pathname === '/api/texts' && request.method === 'PUT') {
      if (!(await validSession(request, env.SESSION_SECRET))) return json({ error: 'Unauthorized' }, 401);
      let body;
      try { body = await request.json(); } catch { return json({ error: 'Invalid JSON' }, 400); }
      if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length > 100) return json({ error: 'Invalid data' }, 400);
      const clean = {};
      for (const [key, value] of Object.entries(body)) {
        if (!/^[a-zA-Z0-9_-]{1,64}$/.test(key) || typeof value !== 'string' || value.length > 500) return json({ error: 'Invalid text' }, 400);
        clean[key] = value;
      }
      await env.MY_DB.prepare(`INSERT INTO site_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
        .bind('texts', JSON.stringify(clean)).run();
      return json({ ok: true });
    }

    return json({ error: 'Not found' }, 404);
  },
};
