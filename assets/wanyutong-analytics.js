(function () {
  'use strict';

  // One controller per document: a second script load or a bfcache restore
  // must not count another page view or attach another click listener.
  if (window.__wytAnalyticsV2Started) return;
  window.__wytAnalyticsV2Started = true;

  var ENDPOINT = 'https://one1stars-line-bot.onrender.com/track/event';
  var PAGES = [
    'index', 'about', 'blog', 'blog-caregiver-line-translation',
    'blog-construction-line-translation', 'blog-factory-line-translation',
    'blog-foreign-worker-communication', 'blog-foreign-worker-safety-law',
    'blog-free-paid-plans', 'blog-group-translation-checklist',
    'blog-image-ocr-translation', 'blog-language-settings',
    'blog-line-bot-first-setup', 'blog-line-group-translation',
    'blog-restaurant-foreign-worker-translation',
    'blog-translation-quality-checklist', 'card', 'compare', 'contact',
    'editorial', 'engine', 'faq', 'features', 'industries', 'join',
    'pricing', 'privacy', 'start', 'terms', 'videos'
  ];

  function excluded() {
    try {
      if (window.localStorage.getItem('wyt-admin') === '1') return true;
    } catch (error) {
      // Private browsing or disabled storage must not affect navigation.
    }
    return false;
  }

  var location = window.location;
  var project = location.hostname === 'fishxit777.github.io' ? '/wanyutong-web' : '';
  if (location.protocol !== 'https:' || location.port || location.username || location.password ||
      (!project && location.hostname !== 'wanyutong.tw' && location.hostname !== 'www.wanyutong.tw') ||
      location.pathname.indexOf(project + '/') !== 0) return;

  var languages = { 'zh-cn': 'zh-Hans', en: 'en', id: 'id', ja: 'ja', ko: 'ko' };
  var localePath = location.pathname.slice(project.length).match(/^\/(zh-cn|en|ja|ko|id)(?=\/)/);
  var locale = localePath ? languages[localePath[1]] : 'zh-Hant';
  var folder = project + (localePath ? localePath[0] : '');

  function currentPage() {
    var path = location.pathname.slice(folder.length);
    if (path === '/' || path === '/index.html') return 'index';
    if (!/^\/[a-z0-9-]+\.html$/.test(path)) return null;
    var page = path.slice(1, -5);
    return PAGES.indexOf(page) === -1 ? null : page;
  }

  function originOnly(value) {
    try {
      var url = new URL(value);
      if ((url.protocol === 'https:' || url.protocol === 'http:') && !url.username && !url.password) {
        return url.origin;
      }
    } catch (error) {}
    return '';
  }

  function eventId() {
    var crypto = window.crypto;
    if (!crypto) return null;
    if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
    if (typeof crypto.getRandomValues !== 'function') return null;
    var bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    var hex = Array.prototype.map.call(bytes, function (n) { return ('0' + n.toString(16)).slice(-2); }).join('');
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
  }

  var page = currentPage();
  if (!page || excluded()) return;
  var robots = document.querySelectorAll('meta[name="robots"]');
  for (var i = 0; i < robots.length; i++) {
    if (/\bnoindex\b/i.test(robots[i].getAttribute('content') || '')) return;
  }

  function send(type, lesson) {
    if (excluded()) return;
    try {
      var id = eventId();
      if (!id) return;
      var body = JSON.stringify({
        version: 3, event_id: id, event_type: type, page: page,
        locale: locale, lesson: lesson || '',
        referrer: type === 'page_view' || type === 'line_click' ? originOnly(document.referrer) : ''
      });
      // The document's origin-only referrer policy also bounds Beacon's
      // Referer header. Neither transport sends page queries or link URLs.
      try {
        if (typeof window.navigator.sendBeacon === 'function' &&
            window.navigator.sendBeacon(ENDPOINT, new Blob([body], { type: 'text/plain;charset=UTF-8' }))) return;
      } catch (error) {}
      if (typeof window.fetch === 'function') {
        var pending = window.fetch(ENDPOINT, {
          method: 'POST', mode: 'cors', credentials: 'omit', cache: 'no-store',
          keepalive: true, referrerPolicy: 'no-referrer',
          headers: { 'Content-Type': 'text/plain;charset=UTF-8' }, body: body
        });
        if (pending && typeof pending.catch === 'function') pending.catch(function () {});
      }
    } catch (error) {
      // Analytics is best effort. Never delay, cancel or replace LINE navigation.
    }
  }

  function isLineJoin(anchor) {
    try {
      var url = new URL(anchor.getAttribute('href'), window.location.href);
      return url.protocol === 'https:' && url.hostname === 'line.me' &&
        !url.username && !url.password && !url.port &&
        /^\/(?:R\/)?ti\/p\/@wanyutongtw\/?$/.test(url.pathname);
    } catch (error) { return false; }
  }

  function handleClick(event) {
    if (event.defaultPrevented || event.isTrusted === false) return;
    if (event.type === 'auxclick' ? event.button !== 1 : (event.button !== undefined && event.button !== 0)) return;
    var target = event.target;
    if (target && typeof target.closest !== 'function') target = target.parentElement;
    var anchor = target && typeof target.closest === 'function' ? target.closest('a[href]') : null;
    if (!anchor) return;
    if (isLineJoin(anchor)) return send('line_click');
    if (page !== 'index' && page !== 'videos') return;
    var path = localPath(anchor.getAttribute('href'));
    if (page === 'index' && path === folder + '/videos.html' &&
        anchor.classList && (anchor.classList.contains('video-entry') || anchor.classList.contains('video-more'))) send('video_entry');
    if (page === 'videos' && path === folder + '/pricing.html') send('pricing_click');
    if (page === 'videos' && path === folder + '/join.html') {
      // Only the local viewer CTA can contribute a clip. Never use URL fragments,
      // search strings, DOM text or anything from a LINE destination as a code.
      var clip = '';
      if (anchor.classList && anchor.classList.contains('viewer-join')) {
        var player = document.querySelector('#viewer[open] .stage video');
        var id = player ? lessonFor(player) : '';
        if (/^f0[1-6]$/.test(id)) clip = id;
      }
      send('join_click', clip);
    }
  }

  function localPath(value) {
    if (!value) return '';
    try {
      var url = new URL(value, location.href);
      if (url.protocol === 'https:' && url.hostname === location.hostname &&
          !url.port && !url.username && !url.password) return url.pathname;
    } catch (error) {}
    return '';
  }

  // Match fixed assets only. No timestamps, media URLs, captions or errors
  // are transmitted. Reopening the viewer creates a fresh video element.
  var lessons = {
    'factory/f01.mp4': 'f01',
    'factory/f02.mp4': 'f02',
    'factory/f03.mp4': 'f03',
    'factory/f04.mp4': 'f04',
    'factory/f05.mp4': 'f05',
    'factory/f06.mp4': 'f06',

    'field-clips/film1.mp4': 'film1',
    'field-clips/film2.mp4': 'film2',
    'field-clips/film3.mp4': 'film3',
    'field-clips/film4.mp4': 'film4',
    'wanyutong-complete-guide-selectable-captions-20261122.mp4': 'guide',
    'wanyutong-line-bot-tutorial-20261110.mp4': 'setup',
    'wanyutong-activation-flow-20261110.mp4': 'plans',
    'wanyutong-secretary-tutorial-20261110.mp4': 'secretary'
  };
  var media = new WeakMap();
  function lessonFor(video) {
    var source = video.currentSrc || video.getAttribute('src');
    if (!source) {
      var child = video.querySelector('source[src]');
      source = child && child.getAttribute('src');
    }
    var path = localPath(source);
    var prefix = project + '/assets/';
    if (path.indexOf(prefix) !== 0) return '';
    var key = path.slice(prefix.length);
    if (page !== 'videos' && key.indexOf('factory/') === 0) return '';
    return Object.prototype.hasOwnProperty.call(lessons, key) ? lessons[key] : '';
  }

  function progress(video, state, ended) {
    if ((!ended && state.video_75) || !Number.isFinite(video.duration) || video.duration <= 0) return;
    // played is the union of played intervals: seeking ahead and rewatching
    // the same interval cannot add unseen material to the total.
    var ranges = video.played, seconds = 0;
    for (var n = 0; n < ranges.length; n++) seconds += ranges.end(n) - ranges.start(n);
    for (var level = 25; level <= 75 && seconds * 100 >= video.duration * level; level += 25) {
      once(state, 'video_' + level);
    }
    // Ended by itself also fires after a seek. Count completion only at
    // the end and allow a 1% tolerance for media frame boundaries.
    if (ended && seconds * 100 >= video.duration * 99) once(state, 'video_complete');
  }

  function once(state, type) {
    if (state[type]) return;
    state[type] = true;
    send(type, state.lesson);
  }

  function mediaEvent(event) {
    if (!event.isTrusted) return;
    try {
      var el = event.target;
      var track = el.tagName === 'TRACK';
      var video = track || el.tagName === 'SOURCE' ? el.parentElement : el;
      if (!video || video.tagName !== 'VIDEO') return;
      if (event.type === 'emptied') return media.delete(video);
      var state = media.get(video);
      if (!state || event.type === 'playing' || event.type === 'error') {
        var lesson = lessonFor(video);
        if (!lesson) return;
        if (!state || state.lesson !== lesson) {
          state = {lesson: lesson};
          media.set(video, state);
        }
      }
      if (event.type === 'error') {
        // Ignore explicit user aborts. Both <source> and <video> may fail.
        if (!track && video.error && video.error.code === 1) return;
        once(state, track ? 'caption_error' : 'video_error');
      } else if (event.type === 'playing') {
        once(state, 'video_start');
      } else if (state.video_start) {
        if (event.type === 'ended') once(state, 'video_end');
        progress(video, state, event.type === 'ended');
      }
    } catch (error) {
      // An unavailable TimeRanges or a closing player must not affect playback.
    }
  }

  // Media events do not bubble. Capture handles both native embeds and
  // the dynamically inserted player, including early subtitle failures.
  ['playing', 'timeupdate', 'ended', 'error', 'emptied'].forEach(function (name) {
    document.addEventListener(name, mediaEvent, true);
  });

  function start() {
    send('page_view');
    document.addEventListener('click', handleClick);
    document.addEventListener('auxclick', handleClick);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();
})();
