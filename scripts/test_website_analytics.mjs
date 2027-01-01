// No HTTP is performed: all browser transports and documents are synthetic.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const root = new URL('../', import.meta.url);
const source = readFileSync(new URL('assets/wanyutong-analytics.js', root), 'utf8');
const endpoint = 'https://one1stars-line-bot.onrender.com/track/event';
const line = 'https://line.me/R/ti/p/@wanyutongtw';

function harness(options = {}) {
  const beacons = [], fetches = [], listeners = new Map();
  let admin = options.admin ? '1' : null;
  const document = {
    readyState: options.readyState || 'complete', referrer: options.referrer || '',
    querySelector(query) { return query === '#viewer[open] .stage video' ? options.viewer : null; },
    querySelectorAll() { return options.noindex ? [{ getAttribute() { return 'NOINDEX, follow'; } }] : []; },
    addEventListener(name, callback, settings) {
      const entries = listeners.get(name) || [];
      entries.push({ callback, once: Boolean(settings?.once), capture: settings === true }); listeners.set(name, entries);
    }
  };
  const window = {
    location: new URL(options.url || 'https://wanyutong.tw/'),
    crypto: options.noCrypto ? undefined : (options.crypto || webcrypto),
    localStorage: { getItem() { if (options.storageThrows) throw new Error('storage disabled'); return admin; } },
    navigator: {
      sendBeacon(url, body) {
        beacons.push({ url, body });
        if (options.beaconThrows) throw new Error('beacon unavailable');
        return options.beaconReturns ?? true;
      }
    },
    fetch(url, settings) {
      fetches.push({ url, settings });
      if (options.fetchThrows) throw new Error('fetch unavailable');
      return options.fetchRejects ? Promise.reject(new Error('offline')) : Promise.resolve({ ok: true });
    }
  };
  if (options.noBeacon) delete window.navigator.sendBeacon;
  const context = vm.createContext({ window, document, URL, Blob, Uint8Array });
  const run = () => vm.runInContext(source, context);
  function emit(type, event = {}) {
    const entries = listeners.get(type) || [];
    for (const entry of [...entries]) {
      if (entry.once) entries.splice(entries.indexOf(entry), 1);
      entry.callback({ type, ...event });
    }
  }
  run();
  return {
    window, beacons, fetches, listeners, run, emit,
    admin(value) { admin = value ? '1' : null; },
    ready() { document.readyState = 'complete'; emit('DOMContentLoaded'); },
    click(href = line, options = {}) {
      const anchor = { classList: { contains: cls => cls === options.className }, getAttribute(name) { return name === 'href' ? href : null; } };
      const node = { closest() { return anchor; } };
      const target = options.textNode ? { parentElement: node } : node;
      emit(options.type || 'click', { target, isTrusted: true, button: 0, ...options });
    },
    async payloads() { return Promise.all(beacons.map(async ({ body }) => JSON.parse(await body.text()))); }
  };
}

const localeFor = folder => ({'':'zh-Hant','zh-cn/':'zh-Hans','en/':'en','id/':'id','ja/':'ja','ko/':'ko'})[folder];

const scenarioGuides = [
  'blog-caregiver-line-translation', 'blog-construction-line-translation',
  'blog-factory-line-translation', 'blog-foreign-worker-safety-law',
  'blog-restaurant-foreign-worker-translation'
];

test('all 30 public pages load exactly one first-party tracker per locale', async () => {
  for (const prefix of ['', 'zh-cn/', 'en/', 'ja/', 'ko/', 'id/']) {
    let tracked = 0;
    let catalogue = 0;
    for (const name of readdirSync(new URL(prefix || './', root)).filter(name => name.endsWith('.html'))) {
      const path = prefix + name;
      const html = readFileSync(new URL(path, root), 'utf8');
      const indexable = /<head\b/i.test(html) && !/<meta\b(?=[^>]*name=["']robots["'])(?=[^>]*content=["'][^"']*noindex)/i.test(html);
      const scripts = html.match(/<script\b[^>]*src="[^"]*wanyutong-analytics\.js[^"]*"[^>]*>/g) || [];
      if (name === 'videos.html') {
        assert.equal(indexable, true, path);
        catalogue++;
      }
      assert.equal(scripts.length, indexable ? 1 : 0, path);
      assert.ok(!html.includes('/track/pixel'), path);
      if (!indexable) continue;
      const revision = name === 'videos.html' ? '20270102-factory' : '20261226-media-v3';
      assert.ok(scripts[0].includes('assets/wanyutong-analytics.js?v=' + revision + '"'), path);
      tracked++;
      const h = harness({ url: 'https://wanyutong.tw/' + path });
      assert.equal(h.beacons.length, 1, path);
      const [payload] = await h.payloads();
      assert.equal(payload.page, name.replace(/\.html$/, ''), path);
      assert.equal(payload.event_type, 'page_view');
      assert.equal(payload.locale, localeFor(prefix));
      assert.equal(payload.lesson, '');
      assert.match(payload.event_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
    }
    assert.equal(tracked, 30, prefix);
    assert.equal(catalogue, 1, prefix);
  }
});

test('scenario guides use the bounded v3 schema, host scope and privacy exclusions', async () => {
  for (const prefix of ['', 'zh-cn/', 'en/', 'ja/', 'ko/', 'id/']) {
    for (const page of scenarioGuides) {
      const url = 'https://wanyutong.tw/' + prefix + page + '.html?private=1#fragment';
      const h = harness({ url, referrer: 'https://example.org/article?private=2#ref' });
      h.run();
      h.click();
      const events = await h.payloads();
      assert.deepEqual(events.map(e => e.event_type), ['page_view', 'line_click']);
      for (const event of events) {
        assert.deepEqual(Object.keys(event).sort(), ['event_id', 'event_type', 'lesson', 'locale', 'page', 'referrer', 'version']);
        assert.equal(event.page, page);
        assert.equal(event.referrer, 'https://example.org');
        assert.equal(event.version, 3);
      }
      for (const options of [{ url, admin: true }, { url, noindex: true }, { url: url.replace('wanyutong.tw', 'example.org') }]) {
        const excluded = harness(options);
        excluded.click();
        assert.equal(excluded.beacons.length + excluded.fetches.length, 0);
      }
    }
  }
});

test('root, index.html and allowed GitHub Pages root normalize to index', async () => {
  for (const url of ['https://wanyutong.tw/', 'https://www.wanyutong.tw/index.html', 'https://fishxit777.github.io/wanyutong-web/', 'https://fishxit777.github.io/wanyutong-web/index.html']) {
    const h = harness({ url });
    assert.equal((await h.payloads())[0].page, 'index');
  }
});

test('localized routes reuse the same public page analytics keys', async () => {
  for (const locale of ['zh-cn', 'en', 'ja', 'ko', 'id']) {
    const origin = 'https://wanyutong.tw/' + locale + '/';
    for (const [file, page] of [['', 'index'], ['start.html', 'start'], ['pricing.html', 'pricing']]) {
      const h = harness({ url: origin + file + '?about=private#section' });
      const [payload] = await h.payloads();
      assert.equal(payload.page, page);
      assert.ok(!JSON.stringify(payload).includes('about=private'));
    }
    assert.equal(harness({ url: origin + 'private.html' }).beacons.length, 0);
    assert.equal(harness({ url: origin + 'nested/pricing.html' }).beacons.length, 0);
  }
});

test('unapproved hosts, non-HTTPS, unknown, nested and noindex pages never transmit', () => {
  for (const url of ['file:///C:/index.html', 'http://localhost:8000/index.html', 'https://127.0.0.1/index.html', 'https://fake.wanyutong.tw/', 'https://example.com/', 'https://fishxit777.github.io/other/', 'https://wanyutong.tw/private.html', 'https://wanyutong.tw/private/index.html', 'https://wanyutong.tw/blog-image-ocr-checklist.html']) {
    const h = harness({ url }); h.click();
    assert.equal(h.beacons.length + h.fetches.length, 0, url);
  }
  const noindex = harness({ noindex: true }); noindex.click();
  assert.equal(noindex.beacons.length + noindex.fetches.length, 0);
});

test('double initialization, DOM readiness and bfcache return count one page view', () => {
  const h = harness({ readyState: 'loading' }); h.run();
  assert.equal(h.beacons.length, 0);
  h.ready(); h.ready(); h.emit('pageshow', { persisted: true }); h.run();
  assert.equal(h.beacons.length, 1);
  h.click(); assert.equal(h.beacons.length, 2);
  assert.equal(h.listeners.get('click').length, 1);
});

test('administrator exclusion applies on initial load and later click', () => {
  const h = harness({ admin: true }); h.click();
  assert.equal(h.beacons.length, 0);
  const later = harness(); later.admin(true); later.click();
  assert.equal(later.beacons.length, 1);
  assert.doesNotThrow(() => harness({ storageThrows: true }).click());
});

test('LINE mouse, keyboard and middle-button activations count only official outbound links', async () => {
  const h = harness({ url: 'https://wanyutong.tw/join.html' });
  h.click();
  h.click('https://line.me/ti/p/@wanyutongtw', { detail: 0 }); // Enter triggers native click.
  h.click(line, { type: 'auxclick', button: 1, textNode: true });
  h.click(line, { button: 1 }); // The preceding middle-button click is ignored.
  h.click(line, { type: 'auxclick', button: 2 });
  h.click('join.html');
  h.click('https://line.me/R/ti/p/@someoneelse');
  h.click('https://line.me.example.com/R/ti/p/@wanyutongtw');
  h.click('https://user:password@line.me/R/ti/p/@wanyutongtw');
  h.click(line, { defaultPrevented: true });
  h.click(line, { isTrusted: false });
  const events = await h.payloads();
  assert.deepEqual(events.map(item => item.event_type), ['page_view', 'line_click', 'line_click', 'line_click']);
  assert.equal(new Set(events.map(item => item.event_id)).size, events.length);
  assert.ok(events.every(item => item.page === 'join'));
});

test('events include only allowed fields; private paths, queries and credentials never enter payload', async () => {
  for (const [referrer, expected] of [
    ['https://source.example/private?token=synthetic#secret', 'https://source.example'],
    ['https://name:password@source.example/private', ''], ['file:///private', ''], ['not a URL', ''], ['', '']
  ]) {
    const h = harness({ url: 'https://wanyutong.tw/index.html?private=synthetic#secret', referrer });
    h.click(line + '?private=synthetic#secret');
    for (const payload of await h.payloads()) {
      assert.deepEqual(Object.keys(payload).sort(), ['event_id', 'event_type', 'lesson', 'locale', 'page', 'referrer', 'version']);
      assert.equal(payload.referrer, expected);
      assert.equal(payload.version, 3);
      assert.ok(!JSON.stringify(payload).includes('synthetic'));
      assert.ok(!JSON.stringify(payload).includes('password'));
    }
    assert.ok(h.beacons.every(item => item.url === endpoint && item.body.type === 'text/plain;charset=utf-8'));
  }
});

test('rejected Beacon falls back once with exactly the same event ID and privacy protections', async () => {
  const h = harness({ beaconReturns: false });
  const [payload] = await h.payloads();
  assert.equal(h.beacons.length, 1);
  assert.equal(h.fetches.length, 1);
  assert.deepEqual(JSON.parse(h.fetches[0].settings.body), payload);
  assert.equal(h.fetches[0].url, endpoint);
  assert.equal(h.fetches[0].settings.keepalive, true);
  assert.equal(h.fetches[0].settings.credentials, 'omit');
  assert.equal(h.fetches[0].settings.referrerPolicy, 'no-referrer');
  assert.equal(h.fetches[0].settings.cache, 'no-store');
});

test('transport failures never prevent navigation and never retry indefinitely', async () => {
  for (const options of [
    { beaconThrows: true, fetchThrows: true }, { noBeacon: true, fetchRejects: true }, { beaconReturns: false, fetchRejects: true }
  ]) {
    const h = harness(options);
    let cancelled = false;
    assert.doesNotThrow(() => h.click(line, { preventDefault() { cancelled = true; } }));
    await Promise.resolve();
    assert.equal(cancelled, false);
    assert.equal(h.fetches.length, 2); // One page view and one click; no retry loop.
    assert.ok(h.beacons.length <= 2);
  }
});

test('UUID fallback is valid and a missing crypto implementation fails without blocking links', async () => {
  const fallback = harness({ crypto: { getRandomValues(bytes) { return webcrypto.getRandomValues(bytes); } } });
  assert.match((await fallback.payloads())[0].event_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  const absent = harness({ noCrypto: true });
  assert.doesNotThrow(() => absent.click());
  assert.equal(absent.beacons.length + absent.fetches.length, 0);
});

test('service worker versions the new script and never adds the tracking API to its cache', () => {
  const sw = readFileSync(new URL('sw.js', root), 'utf8');
  assert.match(sw, /const CACHE_NAME = CACHE_PREFIX \+ '20261226-media-v3';/);
  assert.ok(sw.includes("'./assets/wanyutong-analytics.js?v=20261226-media-v3'"));
  assert.ok(sw.includes("'./assets/wanyutong-analytics.js?v=20261226-guides'"));
  assert.ok(sw.includes("'./assets/wanyutong-analytics.js?v=20261220-official-line-id'"));
  assert.ok(!sw.includes(endpoint));
  assert.match(sw, /request.method === 'GET'/);
});

test('video hub counts only one page view, excludes private details and ignores media clicks', async () => {
  for (const folder of ['', 'zh-cn/', 'en/', 'id/', 'ja/', 'ko/']) {
    const url = 'https://wanyutong.tw/' + folder + 'videos.html?ignored=1#private';
    const h = harness({url, referrer:'https://example.org/private?ignored=2'});
    h.run(); h.emit('pageshow', {persisted:true}); h.click('/assets/field-clips/film1.mp4');
    const rows = await h.payloads();
    assert.equal(rows.length, 1);
    assert.deepEqual(rows[0], {event_id:rows[0].event_id, event_type:'page_view', version:3, page:'videos', locale:localeFor(folder), lesson:'', referrer:'https://example.org'});
    for (const opts of [{url,admin:true},{url,noindex:true},{url:url.replace('wanyutong.tw','example.org')}]) {
      const excluded = harness(opts);
      assert.equal(excluded.beacons.length + excluded.fetches.length, 0);
    }
  }
});

const folders = ['', 'zh-cn/', 'en/', 'ja/', 'ko/', 'id/'];
const lessons = {
  f01: 'factory/f01.mp4', f02: 'factory/f02.mp4', f03: 'factory/f03.mp4',
  f04: 'factory/f04.mp4', f05: 'factory/f05.mp4', f06: 'factory/f06.mp4',
  film1: 'field-clips/film1.mp4', film2: 'field-clips/film2.mp4',
  film3: 'field-clips/film3.mp4', film4: 'field-clips/film4.mp4',
  guide: 'wanyutong-complete-guide-selectable-captions-20261122.mp4',
  setup: 'wanyutong-line-bot-tutorial-20261110.mp4',
  plans: 'wanyutong-activation-flow-20261110.mp4',
  secretary: 'wanyutong-secretary-tutorial-20261110.mp4'
};
const hub = 'https://wanyutong.tw/videos.html';
const ranges = (...pairs) => ({length:pairs.length, start:i => pairs[i][0], end:i => pairs[i][1]});
const player = (lesson = 'film1') => ({
  tagName: 'VIDEO', currentSrc: '/assets/' + lessons[lesson] + '?private=synthetic#hidden',
  duration:100, currentTime:0, played:ranges()
});
const signal = (h, type, target) => h.emit(type, {target, isTrusted:true});
const names = async h => (await h.payloads()).map(e => e.event_type);

test('six localized home entry, plan, join page and direct LINE activations stay distinct', async () => {
  for (const folder of folders) {
    const base = 'https://wanyutong.tw/' + folder;
    const home = harness({url:base});
    home.click('videos.html'); // ordinary navigation is not the dedicated entry
    home.click('https://example.org/videos.html', {className:'video-entry'});
    home.click('pricing.html');
    home.click('videos.html', {className:'video-entry', defaultPrevented:true});
    home.click('/' + folder + 'videos.html', {className:'video-entry', textNode:true});
    assert.deepEqual(await names(home), ['page_view', 'video_entry']);
    const h = harness({url:base+'videos.html', referrer:'https://example.org/private'});
    h.click('https://example.org/join.html');
    h.click('/elsewhere/pricing.html');
    h.click('videos.html', {className:'video-entry'});
    h.click('join.html', {isTrusted:false});
    h.click('pricing.html?private=1#value', {detail:0});
    h.click('/' + folder + 'join.html', {type:'auxclick', button:1});
    h.click(line);
    assert.deepEqual(await names(h), ['page_view', 'pricing_click', 'join_click', 'line_click']);
    for (const row of (await h.payloads()).slice(1, 3)) {
      assert.equal(row.page, 'videos');
      assert.equal(row.locale, localeFor(folder));
      assert.equal(row.lesson, '');
      assert.equal(row.referrer, '');
    }
  }
});

test('all 84 language / movie combinations use a fixed code and one start per player load', async () => {
  for (const folder of folders) {
    const h = harness({url:'https://wanyutong.tw/' + folder + 'videos.html', referrer:'https://example.org/'});
    h.run();
    for (const event of ['playing','ended','timeupdate','error','emptied']) {
      assert.equal(h.listeners.get(event).length, 1);
      assert.equal(h.listeners.get(event)[0].capture, true);
    }
    for (const lesson of Object.keys(lessons)) {
      const v = player(lesson);
      signal(h, 'play', v);
      signal(h, 'playing', v);
      signal(h, 'pause', v);
      signal(h, 'playing', v);
    }
    const rows = (await h.payloads()).slice(1);
    assert.deepEqual(rows.map(r => r.lesson), Object.keys(lessons));
    assert.equal(new Set(rows.map(r => r.event_id)).size, 14);
    for (const row of rows) {
      assert.deepEqual(row, {version:3, event_id:row.event_id, page:'videos', locale:localeFor(folder),
        lesson:row.lesson, event_type:'video_start', referrer:''});
    }
  }
});

test('legacy embedded sources and their page codes stay covered across six languages', async () => {
  const embeddings = {
    index:['film1'], industries:['film1'], 'blog-line-group-translation':['film1'],
    'blog-language-settings':['film2'], 'blog-line-bot-first-setup':['film2'],
    'blog-free-paid-plans':['film3'], 'blog-factory-line-translation':['film4'],
    features:['setup','secretary','film4'], pricing:['plans','film3'], join:['setup','plans'],
    start:['guide','film2']
  };
  for (const folder of folders) {
    for (const [page, ids] of Object.entries(embeddings)) {
      const url = 'https://wanyutong.tw/' + folder + page + '.html';
      const h = harness({url});
      const html = readFileSync(new URL(folder + page + '.html', root), 'utf8');
      const videos = [...html.matchAll(/<video\b[\s\S]*?<\/video>/gi)];
      assert.equal(videos.length, ids.length, url);
      for (const [html] of videos) {
        const [,src] = html.match(/\bsrc="([^"]+\.mp4[^"]*)"/);
        const child = {getAttribute: key => key === 'src' ? src : null};
        const v = {tagName:'VIDEO',getAttribute:() => null,querySelector:() => child};
        signal(h,'playing',v);
      }
      assert.deepEqual((await h.payloads()).slice(1).map(e => e.lesson), ids, url);
    }
  }
});

test('seeking, replaying and resuming never credit unseen intervals or double-count milestones', async () => {
  const h = harness({url:hub});
  const v = player();
  v.currentTime = 99;
  signal(h,'timeupdate',v);
  signal(h,'ended',v);
  h.emit('playing', {target:v,isTrusted:false});
  assert.deepEqual(await names(h),['page_view']);
  signal(h,'playing',v);
  v.played = ranges([94,99]);
  signal(h,'timeupdate',v);
  signal(h,'ended',v);
  assert.deepEqual(await names(h), ['page_view','video_start','video_end']);
  signal(h,'playing',v);
  v.played = ranges([0,20],[94,99]);
  signal(h,'timeupdate',v);
  signal(h,'timeupdate',v);
  assert.deepEqual(await names(h), ['page_view','video_start','video_end','video_25']);
  v.played = ranges([0,71],[94,99]);
  signal(h,'timeupdate',v);
  signal(h,'ended',v);
  signal(h,'emptied',v);
  signal(h,'playing',v);
  assert.deepEqual(await names(h), ['page_view','video_start','video_end','video_25','video_50','video_75','video_start']);
});

test('only local allowlisted media errors are counted; no URLs, error text or user aborts', async () => {
  const h = harness({url:hub});
  const v = player('secretary');
  v.error = {code:1, message:'synthetic private details'};
  signal(h, 'error', v);
  for (const src of ['https://example.org/assets/field-clips/film1.mp4','/assets/unknown.mp4',
                     '/assets/__proto__', 'https://user:pass@wanyutong.tw/assets/field-clips/film1.mp4']) {
    signal(h, 'playing', {...v, currentSrc:src});
  }
  signal(h,'error', {tagName:'IMG'});
  signal(h,'error', {tagName:'TRACK', parentElement:null});
  v.error.code = 4;
  signal(h,'error', {tagName:'SOURCE', parentElement:v});
  signal(h,'error', v);
  signal(h,'error', {tagName:'TRACK', parentElement:v});
  signal(h,'error', {tagName:'TRACK', parentElement:v});
  assert.deepEqual(await names(h), ['page_view','video_error','caption_error']);
  assert.equal((await h.payloads())[1].lesson, 'secretary');
  assert.doesNotMatch(JSON.stringify(await h.payloads()), /synthetic|mp4|private|password/);
  h.admin(true);
  signal(h,'playing',v);
  assert.equal(h.beacons.length, 3);
});

test('completion requires a real start, an end and 99% actual coverage in that player', async () => {
  for (const [played, complete] of [[98.99,false],[99,true],[100,true]]) {
    const h = harness({url:hub});
    const v = player('guide');
    v.played = ranges([0,50], [150-played,100]);
    signal(h,'playing',v);
    signal(h,'timeupdate',v);
    const milestones = ['page_view','video_start','video_25','video_50','video_75'];
    assert.deepEqual(await names(h), milestones);
    signal(h,'ended',v);
    signal(h,'ended',v);
    assert.deepEqual(await names(h), [...milestones,'video_end', ...(complete ? ['video_complete'] : [])]);
  }
});

test('viewer join uses only a fixed campaign asset on the video page, never the URL or the footer', async () => {
  for (const id of ['f01','f02','f03','f04','f05','f06','guide','film1','unknown']) {
    const viewer = player(id);
    const h = harness({url:hub + '?private=ignore#f06', viewer});
    h.click('join.html', {className:'viewer-join'});
    h.click('join.html', {className:'video-join'});
    h.click('join.html', {className:'viewer-join', isTrusted:false});
    const rows = (await h.payloads()).slice(1);
    assert.deepEqual(rows.map(r=>[r.event_type, r.lesson, r.referrer]), [
      ['join_click', /^f0[1-6]$/.test(id) ? id : '', ''], ['join_click', '', '']
    ]);
  }
  const home = harness({url:'https://wanyutong.tw/#f04', viewer:player('f04')});
  home.click('join.html', {className:'viewer-join'});
  signal(home, 'playing', player('f04'));
  home.click('videos.html', {className:'video-more'});
  assert.deepEqual(await names(home), ['page_view', 'video_entry']);
});
