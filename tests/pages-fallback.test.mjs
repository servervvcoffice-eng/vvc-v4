import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const workerSource = readFileSync(new URL('../frontend/functions/[[path]].js', import.meta.url), 'utf8');
const { onRequest } = await import(`data:text/javascript;base64,${Buffer.from(workerSource).toString('base64')}`);
const fallbackHtml = readFileSync(new URL('../frontend/server-sleep.html', import.meta.url), 'utf8');

function makeContext({ path = '/home', accept = 'text/html', method = 'GET' } = {}) {
  const assetRequests = [];
  return {
    assetRequests,
    request: new Request(`https://vvc-office.pages.dev${path}`, {
      method,
      headers: { accept },
    }),
    env: {
      BACKEND_ORIGIN: 'https://vvc-office.onrender.com',
      VVC_GATEWAY_SECRET: 'local-test-secret',
      ASSETS: {
        async fetch(request) {
          assetRequests.push(request);
          assert.equal(new URL(request.url).pathname, '/server-sleep.html');
          return new Response(fallbackHtml, {
            status: 200,
            headers: { 'content-type': 'text/html; charset=utf-8' },
          });
        },
      },
    },
  };
}

async function withFetch(mock, callback) {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = mock;
  try {
    return await callback();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test('failed HTML navigation serves the static sleep page with retry and no-store headers', async () => {
  const context = makeContext({ path: '/reports?range=day' });
  const response = await withFetch(async (request) => {
    assert.equal(new URL(request.url).hostname, 'vvc-office.onrender.com');
    assert.equal(request.headers.get('x-vvc-gateway'), 'local-test-secret');
    throw new Error('origin sleeping');
  }, () => onRequest(context));

  assert.equal(response.status, 503);
  assert.match(await response.text(), /VVC Office is waking up/);
  assert.equal(response.headers.get('retry-after'), '20');
  assert.match(response.headers.get('cache-control'), /no-store/);
  assert.equal(context.assetRequests.length, 1);
});

test('an upstream 503 or Cloudflare verification page becomes the custom page', async (t) => {
  for (const originResponse of [
    new Response('starting', { status: 503, headers: { 'content-type': 'text/plain' } }),
    new Response('<h1>Performing security verification</h1><p>Unable to connect to the website</p>', {
      status: 403,
      headers: { 'content-type': 'text/html; charset=utf-8' },
    }),
  ]) {
    await t.test(`origin ${originResponse.status}`, async () => {
      const context = makeContext();
      const response = await withFetch(async () => originResponse.clone(), () => onRequest(context));
      assert.equal(response.status, 503);
      assert.match(await response.text(), /VVC Office is waking up/);
    });
  }
});

test('ordinary authorization 403 is passed through and not confused with a challenge', async () => {
  const context = makeContext();
  const response = await withFetch(async () => new Response('<h1>Forbidden</h1>', {
    status: 403,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  }), () => onRequest(context));

  assert.equal(response.status, 403);
  assert.equal(await response.text(), '<h1>Forbidden</h1>');
  assert.equal(context.assetRequests.length, 0);
});

test('API, CSS, and JavaScript failures do not return the HTML page', async (t) => {
  for (const [path, accept] of [
    ['/api/me', 'application/json'],
    ['/assets/home.css', 'text/css,*/*;q=0.1'],
    ['/assets/home.js', '*/*'],
  ]) {
    await t.test(path, async () => {
      const context = makeContext({ path, accept });
      const response = await withFetch(async () => { throw new Error('origin unavailable'); }, () => onRequest(context));
      assert.equal(response.status, 502);
      assert.equal(await response.text(), 'Backend unavailable');
      assert.equal(context.assetRequests.length, 0);
    });
  }
});

test('the dedicated fallback URL is served from Pages assets without contacting Render', async () => {
  const context = makeContext({ path: '/server-sleep.html' });
  const response = await withFetch(async () => { throw new Error('must not fetch origin'); }, () => onRequest(context));

  assert.equal(response.status, 200);
  assert.match(await response.text(), /VVC Office is waking up/);
  assert.equal(context.assetRequests.length, 1);
});

test('HEAD requests return fallback headers without an HTML body', async () => {
  const context = makeContext({ method: 'HEAD' });
  const response = await withFetch(async () => { throw new Error('origin sleeping'); }, () => onRequest(context));

  assert.equal(response.status, 503);
  assert.equal(await response.text(), '');
  assert.equal(response.headers.get('retry-after'), '20');
});
