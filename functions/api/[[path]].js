const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS },
  });
}

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function makeToken(password, secret) {
  const ts = Date.now();
  const h = await hmac(secret, `${password}:${ts}`);
  return `${ts}.${h}`;
}

async function verifyToken(token, password, secret) {
  if (!token) return false;
  const [ts, hash] = token.split('.');
  if (!ts || !hash) return false;
  if (Date.now() - parseInt(ts) > 24 * 60 * 60 * 1000) return false;
  return (await hmac(secret, `${password}:${ts}`)) === hash;
}

async function requireAuth(request, env, fn) {
  const auth = request.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!(await verifyToken(token, env.ADMIN_PASSWORD, env.ADMIN_SECRET))) {
    return json({ error: 'unauthorized' }, 401);
  }
  return fn();
}

async function getApis(env) {
  const raw = await env.API_STORE.get('apis');
  if (!raw) {
    const demo = [{
      id: 'demo-deeposint',
      name: 'DeepOSINT Demo',
      category: 'phone',
      endpoint: 'https://deeposint.felixrdx.xyz/api/developer/Cyb3rB4nn3r/',
      key: env.DEMO_API_KEY || '',
      method: 'GET',
      request_params: { query: '{{query}}' },
      headers: {},
      auth_type: 'query',
      auth_header: 'key',
      credit_cost_regular: 1,
      credit_cost_premium: 1,
      timeout_ms: 15000,
      enabled: false,
      created_at: Date.now(),
    }];
    await env.API_STORE.put('apis', JSON.stringify(demo));
    return demo;
  }
  return JSON.parse(raw);
}

async function saveApis(env, apis) {
  await env.API_STORE.put('apis', JSON.stringify(apis));
}

function renderTemplate(str, vars) {
  return String(str).replace(/\{\{(\w+)\}\}/g, (_, k) => vars[k] ?? '');
}

async function executeApi(cfg, query) {
  const start = Date.now();
  try {
    const vars = { query, api_key: cfg.key };
    const url = new URL(cfg.endpoint);
    const headers = { ...(cfg.headers || {}) };

    if (cfg.auth_type === 'query') url.searchParams.set(cfg.auth_header || 'key', cfg.key);
    else if (cfg.auth_type === 'bearer') headers['Authorization'] = `Bearer ${cfg.key}`;
    else if (cfg.auth_type === 'header') headers[cfg.auth_header || 'X-API-Key'] = cfg.key;

    let body;
    if (cfg.method === 'GET') {
      for (const [k, v] of Object.entries(cfg.request_params || {})) {
        url.searchParams.set(k, renderTemplate(v, vars));
      }
    } else {
      body = JSON.stringify(Object.fromEntries(
        Object.entries(cfg.request_params || {}).map(([k, v]) => [k, renderTemplate(v, vars)])
      ));
      if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), cfg.timeout_ms || 15000);
    let res;
    try {
      res = await fetch(url.toString(), { method: cfg.method, headers, body, signal: ctrl.signal });
    } finally { clearTimeout(timer); }

    const text = await res.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }

    return {
      status: res.status,
      data,
      responseTimeMs: Date.now() - start,
      error: res.ok ? null : `HTTP ${res.status}`,
      requestUrl: url.toString().replace(cfg.key, '***'),
    };
  } catch (e) {
    return { status: 0, data: null, responseTimeMs: Date.now() - start, error: e.message };
  }
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const path = (params.path || []).join('/');
  const method = request.method;

  if (method === 'OPTIONS') return new Response(null, { headers: CORS });

  if (path === 'login' && method === 'POST') {
    const { username, password } = await request.json().catch(() => ({}));
    if (username !== env.ADMIN_USERNAME || password !== env.ADMIN_PASSWORD) {
      return json({ error: 'invalid credentials' }, 401);
    }
    return json({ token: await makeToken(password, env.ADMIN_SECRET) });
  }

  if (path === 'apis' && method === 'GET') {
    return requireAuth(request, env, async () => json({ apis: await getApis(env) }));
  }

  if (path === 'apis' && method === 'POST') {
    return requireAuth(request, env, async () => {
      const b = await request.json();
      const apis = await getApis(env);
      const newApi = {
        id: 'api-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8),
        name: b.name,
        category: b.category,
        endpoint: b.endpoint,
        key: b.key,
        method: b.method || 'GET',
        request_params: b.request_params || { query: '{{query}}' },
        headers: b.headers || {},
        auth_type: b.auth_type || 'query',
        auth_header: b.auth_header || 'key',
        credit_cost_regular: b.credit_cost_regular ?? 1,
        credit_cost_premium: b.credit_cost_premium ?? 1,
        timeout_ms: b.timeout_ms ?? 15000,
        enabled: b.enabled !== false,
        created_at: Date.now(),
      };
      apis.push(newApi);
      await saveApis(env, apis);
      return json({ api: newApi });
    });
  }

  const parts = path.split('/').filter(Boolean);
  if (parts[0] === 'apis' && parts[1]) {
    const id = parts[1];

    if (method === 'PUT') {
      return requireAuth(request, env, async () => {
        const b = await request.json();
        const apis = await getApis(env);
        const i = apis.findIndex(a => a.id === id);
        if (i === -1) return json({ error: 'not found' }, 404);
        apis[i] = { ...apis[i], ...b, id };
        await saveApis(env, apis);
        return json({ api: apis[i] });
      });
    }

    if (method === 'DELETE') {
      return requireAuth(request, env, async () => {
        const apis = await getApis(env);
        await saveApis(env, apis.filter(a => a.id !== id));
        return json({ ok: true });
      });
    }

    if (parts[2] === 'test' && method === 'POST') {
      return requireAuth(request, env, async () => {
        const { query } = await request.json().catch(() => ({}));
        const apis = await getApis(env);
        const cfg = apis.find(a => a.id === id);
        if (!cfg) return json({ error: 'not found' }, 404);
        return json(await executeApi(cfg, query || ''));
      });
    }
  }

  return json({ error: 'not found' }, 404);
}
