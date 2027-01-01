// Dependency-free, local-only regression tests. No real requests or user data.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import test from 'node:test';
import { getSupportAiEndpoint, requestSupportAi } from '../assets/wyt-support-ai.mjs';
import { SUPPORT_AI_URL } from '../assets/wyt-support-ai-config.mjs';

const root = new URL('../', import.meta.url);
const workerSource = readFileSync(new URL('sw.js', root), 'utf8');
const origin = 'https://site.example';
const cachePrefix = workerSource.match(/const CACHE_PREFIX = ['"](wanyutong-pwa-)['"];/)?.[1];
const cacheVersion = workerSource.match(/const CACHE_NAME = CACHE_PREFIX \+ ['"]([^'"]+)['"];/)?.[1];
assert.ok(cachePrefix && cacheVersion, 'Worker must declare a versioned WanyuTong public cache');
const currentCache = cachePrefix + cacheVersion;
const keyFor = (request) => typeof request === 'string' ? new URL(request, origin).href : request.url;

function makeHarness() {
  const listeners = {};
  const stores = new Map();
  const calls = [];
  const deleted = [];
  let network = async () => new Response('public', { headers: { 'cache-control': 'public, max-age=600' } });
  let storageFails = false;
  const caches = {
    async open(name) {
      if (storageFails) throw new Error('storage unavailable');
      if (!stores.has(name)) stores.set(name, new Map());
      const store = stores.get(name);
      return {
        async put(request, response) { store.set(keyFor(request), response); },
        async match(request) { return store.get(keyFor(request))?.clone(); },
        async delete(request) { return store.delete(keyFor(request)); }
      };
    },
    async keys() { return [...stores.keys()]; },
    async delete(name) { deleted.push(name); return stores.delete(name); }
  };
  const sandbox = {
    URL, Request, Response, Set, Promise, caches,
    self: {
      location: new URL('/sw.js', origin),
      addEventListener(name, listener) { listeners[name] = listener; },
      async skipWaiting() {},
      clients: { async claim() {} }
    },
    fetch: async (request) => { calls.push(request); return network(request); }
  };
  vm.runInNewContext(workerSource, sandbox, { filename: 'sw.js' });
  return {
    calls, stores, deleted, caches,
    setNetwork(fn) { network = fn; },
    failStorage() { storageFails = true; },
    async lifecycle(name) {
      const work = [];
      listeners[name]({ waitUntil(promise) { work.push(promise); } });
      await Promise.all(work);
    },
    async dispatch(path, options = {}) {
      const { destination = '', navigate = false, ...init } = options;
      const request = new Request(new URL(path, origin), init);
      Object.defineProperty(request, 'destination', { value: destination });
      if (navigate) Object.defineProperty(request, 'mode', { value: 'navigate' });
      let result;
      const work = [];
      listeners.fetch({ request, respondWith(promise) { result = promise; }, waitUntil(promise) { work.push(promise); } });
      if (result === undefined) return { intercepted: false };
      const response = await result;
      await Promise.all(work);
      return { intercepted: true, response };
    }
  };
}

test('PWA install caches only existing public files without cookies', async () => {
  const h = makeHarness();
  await h.lifecycle('install');
  assert.ok(h.calls.length > 40);
  const versionedAssets = new Map([
    ['/assets/wanyutong-line-bot-tutorial-20261110.vtt', '?v=content-sync-20261110'],
    ['/assets/wanyutong-secretary-tutorial-20261110.vtt', '?v=content-sync-20261110'],
    ['/assets/wanyutong-activation-flow-20261110.vtt', '?v=content-sync-20261110'],
    ['/assets/guides/line-bot-add.jpg', '?v=content-sync-20261110'],
    ['/assets/guides/language-setting.jpg', '?v=content-sync-20261110'],
    ['/assets/guides/multilingual-reply.jpg', '?v=content-sync-20261110'],
    ['/assets/guides/group-confirmation.jpg', '?v=content-sync-20261110'],
    ['/assets/guides/plan-and-activation.jpg', '?v=content-sync-20261110'],
    ['/assets/guides/secretary-status.jpg', '?v=content-sync-20261110'],
    ['/assets/wanyutong-app.js', ['?v=content-sync-20261110', '?v=group-scope-20261118', '?v=20261220-official-line-id']],
    ['/assets/wanyutong-analytics.js', ['?v=20261110-v2', '?v=20261220-official-line-id', '?v=20261226-guides', '?v=20261226-media-v3']],
    ['/assets/wanyutong-card.js', '?v=20261220-official-line-id'],
    ['/assets/wanyutong-line-qr.png', '?v=20261220-official-line-id'],
  ]);
  for (const request of h.calls) {
    assert.equal(request.credentials, 'omit');
    assert.equal(request.redirect, 'error');
    const url = new URL(request.url);
    if (url.search) {
      assert.ok(versionedAssets.has(url.pathname), `unexpected versioned asset: ${url.pathname}`);
      assert.ok([].concat(versionedAssets.get(url.pathname)).includes(url.search));
    }
    assert.ok(existsSync(fileURLToPath(new URL('.' + url.pathname, root))));
  }
});

test('pricing script revision is available offline without permitting arbitrary queries', async () => {
  const h = makeHarness();
  await h.lifecycle('install');
  h.setNetwork(async () => { throw new Error('offline'); });
  for (const revision of ['content-sync-20261110', 'group-scope-20261118']) {
    const result = await h.dispatch('/assets/wanyutong-app.js?v=' + revision, { destination: 'script' });
    assert.equal(result.intercepted, true);
    assert.equal(await result.response.text(), 'public');
  }
  assert.equal((await h.dispatch('/assets/wanyutong-app.js?v=unknown', { destination: 'script' })).intercepted, false);
  const mediaAnalytics = await h.dispatch('/assets/wanyutong-analytics.js?v=20261226-media-v3', { destination: 'script' });
  assert.equal(mediaAnalytics.intercepted, true);
  assert.equal(await mediaAnalytics.response.text(), 'public');
  const guideAnalytics = await h.dispatch('/assets/wanyutong-analytics.js?v=20261226-guides', { destination: 'script' });
  assert.equal(guideAnalytics.intercepted, true);
  assert.equal(await guideAnalytics.response.text(), 'public');
  assert.equal((await h.dispatch('/assets/wanyutong-analytics.js?v=unknown', { destination: 'script' })).intercepted, false);
  for (const script of ['wanyutong-app.js', 'wanyutong-card.js', 'wanyutong-analytics.js']) {
    const result = await h.dispatch('/assets/' + script + '?v=20261220-official-line-id', { destination: 'script' });
    assert.equal(result.intercepted, true, script);
    assert.equal(await result.response.text(), 'public', script);
  }
});

test('activation removes old WanyuTong caches and preserves other applications', async () => {
  const h = makeHarness();
  for (const name of ['wanyutong-pwa-old', currentCache, 'other-application']) await h.caches.open(name);
  await h.lifecycle('activate');
  assert.deepEqual(h.deleted, ['wanyutong-pwa-old']);
  assert.ok(h.stores.has('other-application'));
  assert.ok(h.stores.has(currentCache));
});

for (const path of ['/api/profile', '/admin', '/auth/callback', '/payment/return', '/private/export.csv', '/index.html?token=synthetic', '/assets/wanyutong-card.js?secret=synthetic', 'https://external.example/index.html']) {
  test('worker bypasses non-public URL ' + path.split('?')[0], async () => {
    const h = makeHarness();
    assert.equal((await h.dispatch(path, { navigate: true })).intercepted, false);
    assert.equal(h.calls.length, 0);
    assert.equal(h.stores.size, 0);
  });
}

for (const options of [{ method: 'POST' }, { headers: { authorization: 'Bearer synthetic-test-only' } }, { headers: { range: 'bytes=0-100' } }, { headers: { 'cache-control': 'no-store' } }, { cache: 'no-store' }]) {
  test('worker bypasses sensitive or partial request ' + JSON.stringify(Object.keys(options)), async () => {
    const h = makeHarness();
    assert.equal((await h.dispatch('/index.html', options)).intercepted, false);
    assert.equal(h.calls.length, 0);
  });
}

for (const headers of [{ 'cache-control': 'private, max-age=600' }, { 'cache-control': 'public, no-store' }, { vary: '*' }, { vary: 'Accept-Encoding, Cookie' }, { vary: 'Authorization' }]) {
  test('private response is returned but never persisted: ' + JSON.stringify(headers), async () => {
    const h = makeHarness();
    const cache = await h.caches.open(currentCache);
    await cache.put(origin + '/index.html', new Response('stale'));
    h.setNetwork(async () => new Response('private fixture', { headers }));
    const result = await h.dispatch('/index.html', { navigate: true });
    assert.equal(await result.response.text(), 'private fixture');
    assert.equal(h.stores.get(currentCache).has(origin + '/index.html'), false);
  });
}

test('redirected, opaque and error responses never enter the public cache', async () => {
  for (const kind of ['redirect', 'opaque', 'error']) {
    const h = makeHarness();
    h.setNetwork(async () => {
      const response = new Response('fixture', { status: kind === 'error' ? 500 : 200 });
      if (kind === 'redirect') Object.defineProperty(response, 'redirected', { value: true });
      if (kind === 'opaque') Object.defineProperty(response, 'type', { value: 'opaque' });
      return response;
    });
    await h.dispatch('/index.html', { navigate: true });
    assert.equal(h.stores.get(currentCache).size, 0);
  }
});

test('normal public navigation refreshes online and remains readable offline', async () => {
  const h = makeHarness();
  assert.equal(await (await h.dispatch('/index.html', { navigate: true })).response.text(), 'public');
  h.setNetwork(async () => { throw new Error('offline'); });
  assert.equal(await (await h.dispatch('/index.html', { navigate: true })).response.text(), 'public');
  assert.equal(await (await h.dispatch('/about.html', { navigate: true })).response.text(), 'public');
});

test('failed script fetch never falls back to an HTML document', async () => {
  const h = makeHarness();
  await h.dispatch('/index.html', { navigate: true });
  h.setNetwork(async () => { throw new Error('offline'); });
  const result = await h.dispatch('/assets/wanyutong-app.js', { destination: 'script' });
  assert.equal(result.response.type, 'error');
});

test('storage failure does not hide a successful online response', async () => {
  const h = makeHarness();
  h.failStorage();
  assert.equal(await (await h.dispatch('/index.html', { navigate: true })).response.text(), 'public');
});

test('installation rejects private responses', async () => {
  const h = makeHarness();
  h.setNetwork(async () => new Response('fixture', { headers: { 'cache-control': 'private' } }));
  await assert.rejects(h.lifecycle('install'), /not cacheable/);
  assert.equal(h.stores.get(currentCache).size, 0);
});

test('all inline and standalone JavaScript parses without executing page code', () => {
  for (const name of readdirSync(root).filter((name) => name.endsWith('.html'))) {
    const html = readFileSync(new URL(name, root), 'utf8');
    for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      if (/\bsrc\s*=|application\/ld\+json/i.test(match[1])) continue;
      new vm.Script(match[2], { filename: name });
    }
  }
  const assets = new URL('assets/', root);
  for (const name of readdirSync(assets)) {
    if (name.endsWith('.mjs')) {
      execFileSync(process.execPath, ['--check', fileURLToPath(new URL(name, assets))]);
    } else if (name.endsWith('.js')) {
      new vm.Script(readFileSync(new URL(name, assets), 'utf8'), { filename: name });
    }
  }
});

test('legacy pixels are removed and tracked pages bound request referrers to origins', () => {
  let pages = 0;
  for (const name of readdirSync(root).filter((name) => name.endsWith('.html'))) {
    const html = readFileSync(new URL(name, root), 'utf8');
    assert.ok(!html.includes('/track/pixel'), name);
    if (!html.includes('wanyutong-analytics.js')) continue;
    pages += 1;
    assert.match(html, /<meta name="referrer" content="strict-origin">/, name);
    const revision = name === 'videos.html' ? '20270102-factory' : '20261226-media-v3';
    assert.equal(html.split('src="assets/wanyutong-analytics.js?v=' + revision + '"').length, 2, name);
  }
  assert.equal(pages, 30);
});

test('six-language pages apply the document restrictions before external resources', () => {
  let count = 0;
  for (const prefix of ['', 'en/', 'id/', 'ja/', 'ko/', 'zh-cn/']) {
    const directory = new URL(prefix, root);
    for (const name of readdirSync(directory).filter((file) => file.endsWith('.html'))) {
      const page = prefix + name;
      const html = readFileSync(new URL(name, directory), 'utf8');
      const head = html.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i)?.[1];
      if (page === 'google3ba367f41a0000ba.html') continue;
      assert.ok(head, page);
      const policies = Array.from(head.matchAll(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/g));
      assert.equal(policies.length, 1, page);
      assert.match(policies[0][1], /(?:^|; )base-uri 'none'(?:;|$)/, page);
      assert.match(policies[0][1], /(?:^|; )object-src 'none'(?:;|$)/, page);
      const poll = ['feature-vote.html', 'vote-on-demand.html'].includes(page);
      assert.match(policies[0][1], poll ? /form-action 'none'/ : /form-action 'self'/, page);
      if (poll) assert.match(policies[0][1], /script-src 'self';.*frame-src 'self' https:\/\/script\.google\.com https:\/\/\*\.googleusercontent\.com/, page);
      const referrers = Array.from(head.matchAll(/<meta name="referrer" content="strict-origin">/g));
      assert.equal(referrers.length, 1, page);
      const firstResource = head.search(/<(?:link|script)\b/i);
      if (firstResource >= 0) {
        assert.ok(firstResource > policies[0].index, page);
        assert.ok(firstResource > referrers[0].index, page);
      }
      count += 1;
    }
  }
  // The original 183 documents, one video centre per locale and a shared error page.
  assert.equal(count, 183 + 6 + 1);
});

test('FAQ assistant accepts only the reviewed production destination or same-loopback preview', () => {
  assert.equal(getSupportAiEndpoint(SUPPORT_AI_URL), SUPPORT_AI_URL);
  assert.equal(getSupportAiEndpoint('https://faq.unreviewed.workers.dev/v1/chat'), '');
  assert.equal(getSupportAiEndpoint(SUPPORT_AI_URL + '?sample=1'), '');
  for (const origin of ['http://127.0.0.1:8181', 'http://localhost:8181', 'http://[::1]:8181']) {
    const local = origin + '/local-support-ai';
    assert.equal(getSupportAiEndpoint(local, origin), local);
    assert.equal(getSupportAiEndpoint(local), '');
    assert.equal(getSupportAiEndpoint(local, 'https://wanyutong.tw'), '');
    assert.equal(getSupportAiEndpoint(local, origin.replace('8181', '8182')), '');
  }
});

test('FAQ fetch revalidates its destination before sending question data', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (...args) => {
    calls.push(args);
    return Response.json({ topic: 4, focus: 'usage_status' });
  });
  const question = { locale: 'en', question: 'How do I check my group quota?', previousTopic: null };
  assert.equal(await requestSupportAi('https://faq.unreviewed.workers.dev/v1/chat', question), null);
  assert.equal(calls.length, 0);
  assert.equal((await requestSupportAi(SUPPORT_AI_URL, question)).id, 4);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], SUPPORT_AI_URL);
  assert.equal(calls[0][1].redirect, 'error');
  assert.equal(calls[0][1].credentials, 'omit');
});

test('downloaded local SRI assets match the written pins without line-ending conversion', () => {
  const seen = new Set();
  for (const prefix of ['', 'en/', 'id/', 'ja/', 'ko/', 'zh-cn/']) {
    const directory = new URL(prefix, root);
    for (const name of readdirSync(directory).filter((file) => file.endsWith('.html'))) {
      const html = readFileSync(new URL(name, directory), 'utf8');
      for (const match of html.matchAll(/<(?:link|script)\b([^>]*\bintegrity\s*=[^>]*)>/gi)) {
        const attrs = Object.fromEntries(Array.from(match[1].matchAll(/([\w-]+)\s*=\s*["']([^"']*)["']/g), (attr) => [attr[1], attr[2]]));
        const source = new URL(attrs.src || attrs.href, new URL(prefix, origin));
        if (source.origin !== origin) continue;
        if (seen.has(source.pathname + ' ' + attrs.integrity)) continue;
        const bytes = readFileSync(new URL('.' + source.pathname, root));
        assert.equal('sha384-' + createHash('sha384').update(bytes).digest('base64'), attrs.integrity, source.pathname);
        seen.add(source.pathname + ' ' + attrs.integrity);
      }
    }
  }
  assert.ok(seen.size >= 6);
});

test('external executable scripts use reviewed versions and browser integrity enforcement', () => {
  // Verified against the npm three@0.160.1 package (registry SHA-512) and CDN
  // bytes on 2026-11-19. This test is offline; updating a pin requires review.
  const reviewed = new Map([[
    'https://cdn.jsdelivr.net/npm/three@0.160.1/build/three.min.js',
    'sha384-qOkzR5Ke/XkQxuGVJ9hpFEpDlcoLtWwVYhnJf06cLIZa2vaIptSqaubivErzmD5O',
  ]]);
  let count = 0;
  for (const name of readdirSync(root).filter((name) => name.endsWith('.html'))) {
    const html = readFileSync(new URL(name, root), 'utf8');
    for (const match of html.matchAll(/<script\b([^>]*)>/gi)) {
      const attrs = Object.fromEntries(Array.from(match[1].matchAll(/([\w-]+)\s*=\s*["']([^"']*)["']/g), (attr) => [attr[1].toLowerCase(), attr[2]]));
      if (!attrs.src || !/^(?:https?:)?\/\//i.test(attrs.src)) continue;
      assert.ok(reviewed.has(attrs.src), `${name}: unreviewed external executable script`);
      assert.equal(attrs.integrity, reviewed.get(attrs.src), `${name}: missing or changed integrity pin`);
      assert.equal(attrs.crossorigin, 'anonymous', `${name}: cross-origin integrity requires CORS`);
      count += 1;
    }
  }
  assert.equal(count, 8, 'All eight Three.js pages must retain the reviewed integrity pin');
});
