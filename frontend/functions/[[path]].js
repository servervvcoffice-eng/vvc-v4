const HOP_BY_HOP = new Set([
  'connection',
  'content-length',
  'content-encoding',
  'host',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);
const FALLBACK_PATH = '/server-sleep.html';
const RETRY_SECONDS = 20;

function isPageNavigation(request) {
  if (!['GET', 'HEAD'].includes(request.method)) return false;
  if (!request.headers.get('accept')?.toLowerCase().includes('text/html')) return false;
  const path = new URL(request.url).pathname;
  return !path.startsWith('/api/') && !path.startsWith('/assets/');
}

async function serveFallback(context, request, status = 503) {
  const unavailableHeaders = new Headers({
    'cache-control': 'no-store, max-age=0',
    'content-type': 'text/html; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  });
  if (status >= 500) unavailableHeaders.set('retry-after', String(RETRY_SECONDS));

  const assetFetcher = context.env.ASSETS;
  if (!assetFetcher || typeof assetFetcher.fetch !== 'function') {
    return new Response('VVC Office is temporarily unavailable. Please try again shortly.', {
      status,
      headers: unavailableHeaders,
    });
  }
  try {
    const assetUrl = new URL(FALLBACK_PATH, request.url);
    const asset = await assetFetcher.fetch(new Request(assetUrl, { method: 'GET' }));
    if (!asset.ok) throw new Error('fallback asset unavailable');
    const headers = new Headers(asset.headers);
    for (const [name, value] of unavailableHeaders) headers.set(name, value);
    return new Response(request.method === 'HEAD' ? null : asset.body, { status, headers });
  } catch (_error) {
    return new Response('VVC Office is temporarily unavailable. Please try again shortly.', {
      status,
      headers: unavailableHeaders,
    });
  }
}

async function isCloudflareOriginChallenge(response) {
  if (response.status !== 403 || !response.headers.get('content-type')?.toLowerCase().includes('text/html')) {
    return false;
  }
  const reader = response.clone().body?.getReader();
  if (!reader) return false;
  const decoder = new TextDecoder();
  let text = '';
  try {
    while (text.length < 16_384) {
      const { value, done } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (text.length > 16_384) text = text.slice(0, 16_384);
    }
  } catch (_error) {
    return false;
  } finally {
    await reader.cancel().catch(() => {});
  }
  return /performing security verification|unable to connect to the website|__cf_chl_|cf-challenge/i.test(text);
}

export async function onRequest(context) {
  const { request, env } = context;
  const incoming = new URL(request.url);
  if (incoming.pathname === FALLBACK_PATH) {
    return serveFallback(context, request, 200);
  }

  const gatewaySecret = env.VVC_GATEWAY_SECRET;
  const backendOrigin = env.BACKEND_ORIGIN;
  if (!gatewaySecret || !backendOrigin) {
    return new Response('Cloudflare Pages proxy is not configured', { status: 503 });
  }
  let backend;
  try {
    backend = new URL(backendOrigin);
    if (backend.protocol !== 'https:') throw new Error('backend must use HTTPS');
  } catch (_error) {
    return new Response('Cloudflare Pages proxy is not configured', { status: 503 });
  }
  backend.pathname = `${backend.pathname.replace(/\/$/, '')}${incoming.pathname}`;
  backend.search = incoming.search;

  const headers = new Headers(request.headers);
  for (const name of [
    ...HOP_BY_HOP,
    'x-vvc-gateway',
    'x-user-id',
    'x-user-role',
    'x-forwarded-for',
    'x-forwarded-host',
    'x-forwarded-proto',
    'x-vvc-request-id',
    // See backend/cloudflare/worker/index.js: never forward a
    // client-supplied IP header.
    'cf-connecting-ip',
    'x-real-ip',
  ]) {
    headers.delete(name);
  }
  headers.set('x-vvc-gateway', gatewaySecret);
  headers.set('x-forwarded-proto', 'https');
  headers.set('x-forwarded-host', incoming.host);
  headers.set('x-vvc-request-id', crypto.randomUUID());

  let response;
  try {
    response = await fetch(new Request(backend, {
      method: request.method,
      headers,
      body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
      redirect: 'manual',
    }));
  } catch (_error) {
    if (isPageNavigation(request)) return serveFallback(context, request);
    return new Response('Backend unavailable', { status: 502 });
  }

  if (isPageNavigation(request)) {
    if ([502, 503, 504].includes(response.status) || await isCloudflareOriginChallenge(response)) {
      return serveFallback(context, request);
    }
  }
  const responseHeaders = new Headers(response.headers);
  for (const name of HOP_BY_HOP) responseHeaders.delete(name);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: responseHeaders,
  });
}
