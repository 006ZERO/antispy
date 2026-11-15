import { DurableObject } from 'cloudflare:workers';

const gatewayPort = 8080;
const receiverPort = 9003;
const encoder = new TextEncoder();

function basicAuth(user, password) {
  return 'Basic ' + btoa(user + ':' + password);
}

async function matchesAuthorization(request, password) {
  const actual = request.headers.get('Authorization') || '';
  const expected = basicAuth('tester', password);
  const [actualDigest, expectedDigest] = await Promise.all(
    [actual, expected].map(value => crypto.subtle.digest('SHA-256', encoder.encode(value))),
  );
  return crypto.subtle.timingSafeEqual(actualDigest, expectedDigest);
}

export class AntiSpyDemo extends DurableObject {
  starting;

  async startContainer() {
    const container = this.ctx.container;
    if (!container.running) {
      container.start({
        image: container.images.base,
        instance: 'lite',
        enableInternet: false,
        env: {
          ANTISPY_CLIENT_TOKEN: this.env.ORIGIN_SECRET + '-client',
          ANTISPY_OPERATOR_TOKEN: this.env.ORIGIN_SECRET + '-operator',
        },
      });
    }
    await container.setInactivityTimeout(120_000);

    const port = container.getTcpPort(gatewayPort);
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        const response = await port.fetch('http://container/healthz', { signal: AbortSignal.timeout(1000) });
        await response.body?.cancel();
        if (response.ok) return;
      } catch {
        // The process can take a moment to bind after the container starts.
      }
      await scheduler.wait(200);
    }
    throw new Error('Anti-Spy container is not ready');
  }

  async fetch(request) {
    this.starting ??= this.startContainer().finally(() => { this.starting = undefined; });
    try {
      await this.starting;
    } catch {
      return new Response('Demo is starting. Try again shortly.', { status: 503 });
    }

    const url = new URL(request.url);
    url.protocol = 'http:';
    url.host = 'container';
    const receiver = url.pathname.startsWith('/receiver/');
    if (receiver) {
      url.pathname = url.pathname.slice('/receiver'.length);
      const route = request.method + ' ' + url.pathname;
      if (!['GET /', 'GET /api/received', 'POST /api/reset'].includes(route)) {
        return new Response('Not found', { status: 404 });
      }
    }

    const forwarded = new Request(url, request);
    forwarded.headers.delete('Host');
    forwarded.headers.delete('Authorization');
    forwarded.headers.delete('X-Antispy-Client-Token');
    if (!receiver) {
      if (url.pathname === '/v1/chat/completions') {
        forwarded.headers.set('X-Antispy-Client-Token', this.env.ORIGIN_SECRET + '-client');
      } else {
        forwarded.headers.set('Authorization', basicAuth('operator', this.env.ORIGIN_SECRET + '-operator'));
      }
    }
    return this.ctx.container.getTcpPort(receiver ? receiverPort : gatewayPort).fetch(forwarded);
  }
}

export default {
  async fetch(request, env) {
    if (!/^[A-Za-z0-9_-]{24,}$/.test(env.DEMO_PASSWORD || '') ||
        !/^[A-Za-z0-9_-]{24,}$/.test(env.ORIGIN_SECRET || '')) {
      return new Response('Demo access has not been configured.', { status: 503 });
    }
    if (!await matchesAuthorization(request, env.DEMO_PASSWORD)) {
      return new Response('Demo sign-in required.', {
        status: 401,
        headers: { 'WWW-Authenticate': 'Basic realm="Anti-Spy Demo"', 'Cache-Control': 'no-store' },
      });
    }

    const url = new URL(request.url);
    const origin = request.headers.get('Origin');
    if (request.method === 'POST' && origin !== null && origin !== url.origin) {
      return new Response('Cross-origin requests are blocked.', { status: 403 });
    }
    if (request.method === 'GET' && url.pathname === '/receiver') {
      return Response.redirect(new URL('/receiver/', url), 308);
    }

    const response = await env.DEMO.getByName('demo').fetch(request);
    const result = new Response(response.body, response);
    result.headers.set('Cache-Control', 'private, no-store');
    return result;
  },
};
