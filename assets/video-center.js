(() => {
  'use strict';
  const shelf = document.querySelector('.library');
  const dialog = document.querySelector('#viewer');
  const lessons = [...shelf.querySelectorAll('a[data-lesson]')];
  const filter = document.querySelector('.categories');
  const layout = document.querySelector('.layout');
  const lang = document.documentElement.lang;
  const labels = [...document.querySelectorAll('.wyt-language-options a[lang]')];
  const select = dialog.querySelector('select');
  const stage = dialog.querySelector('.stage');
  const join = dialog.querySelector('.viewer-join');
  const campaign = new Map(lessons.filter(a => a.dataset.type === 'factory')
    .map(a => [a.dataset.lesson, a]));
  let playing;

  function bindGroup(group, activate) {
    group.hidden = false;
    const controls = [...group.querySelectorAll('button')];
    controls.forEach(control => control.addEventListener('click', () => {
      controls.forEach(b => b.setAttribute('aria-pressed', String(b === control)));
      activate(control.value);
    }));
  }
  bindGroup(filter, value => {
    lessons.forEach(link => { link.hidden = !!value && value !== link.dataset.type; });
  });
  bindGroup(layout, value => { shelf.classList.toggle('as-list', value === 'list'); });
  if (!dialog.showModal) return; // Each thumbnail is also a regular link to its MP4.
  for (const item of labels) select.add(new Option(item.textContent, item.lang));
  // Seven source videos already have Traditional Chinese burned in.
  // Use a dedicated line for translations so that it never covers the demo.
  const strip = dialog.querySelector('.subtitle');
  const fallback = dialog.querySelector('.track-error');
  const off = select.options[0];
  const traditional = select.querySelector('[value="zh-Hant"]');
  function displayTrack() {
    if (!playing) return;
    const el = playing.querySelector('track');
    if (!el) return;
    const original = el.srclang === 'zh-Hant' && playing.dataset.lesson !== 'guide' && !campaign.has(playing.dataset.lesson);
    const full = document.fullscreenElement === playing || playing.webkitDisplayingFullscreen;
    const mode = !original && full ? 'showing' : 'hidden';
    if (el.track.mode !== mode) el.track.mode = mode;
    strip.hidden = original || !!full || el.readyState === 3;
    strip.textContent = strip.hidden ? '' :
      Array.from(el.track.activeCues || [], cue => cue.text).join('\n');
  }
  function setCaptions() {
    if (!playing) return;
    const id = playing.dataset.lesson;
    const file = playing.src.slice(0, -4);
    const code = select.value;
    playing.replaceChildren();
    strip.textContent = '';
    strip.hidden = fallback.hidden = true;
    if (!code) return;
    const el = document.createElement('track');
    el.kind = 'subtitles';
    el.label = select.selectedOptions[0].textContent;
    el.srclang = strip.lang = code;
    if (campaign.has(id) || dialog.classList.contains('portrait')) el.src = file + '.' + code + '.vtt';
    else if (id === 'guide') el.src = '/assets/guide-captions/' + code + '.vtt';
    else if (code === 'zh-Hant') el.src = file + '.vtt';
    else el.src = '/assets/lesson-captions/' + id + '.' + code + '.vtt';
    el.addEventListener('load', displayTrack);
    el.addEventListener('cuechange', displayTrack);
    el.addEventListener('error', () => {
      if (el.parentElement === playing) {
        strip.hidden = true;
        fallback.hidden = false;
      }
    });
    playing.append(el);
    displayTrack();
  }
  document.addEventListener('fullscreenchange', displayTrack);
  select.addEventListener('change', setCaptions);
  dialog.querySelector('.dismiss').addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', e => {
    if (e.target === dialog) dialog.close();
  });
  dialog.addEventListener('close', () => {
    if (!playing) return;
    if (campaign.has(playing.dataset.lesson) && location.hash === '#' + playing.dataset.lesson) {
      try { history.replaceState(history.state, '', location.pathname + location.search); } catch (_) {}
    }
    playing.pause();
    playing.removeAttribute('src');
    playing.replaceChildren();
    playing.load();
    playing.remove();
    playing = null;
    document.documentElement.classList.remove('viewing');
  });

  function start(lesson, autoplay = true) {
    const id = lesson.dataset.lesson;
    const factory = campaign.has(id);
    const portrait = lesson.dataset.type === 'short' || lesson.classList.contains('upright');
    join.hidden = !factory;
    dialog.classList.toggle('factory', factory);
    const video = document.createElement('video');
    const title = lesson.querySelector('h2').textContent;
    video.controls = true;
    if (factory) {
      video.poster = lesson.querySelector('img').src;
      video.preload = 'metadata';
    }
    video.playsInline = true;
    video.setAttribute('aria-label', title);
    dialog.classList.toggle('portrait', portrait);
    dialog.querySelector('h2').textContent = title;
    dialog.querySelector('.original').href = lesson.href;
    video.dataset.lesson = id;
    video.addEventListener('webkitbeginfullscreen', displayTrack);
    video.addEventListener('webkitendfullscreen', displayTrack);
    video.textTracks.addEventListener('change', displayTrack);
    video.src = lesson.href;
    playing = video;
    stage.replaceChildren(video);
    off.hidden = off.disabled = id !== 'guide' && !factory;
    traditional.textContent = id === 'guide' || factory ? '繁體中文' : '繁體中文（原片）';
    select.value = lang;
    setCaptions();
    document.documentElement.classList.add('viewing');
    dialog.showModal();
    // Playback is initiated only by the user's click. Native controls stay available.
    if (autoplay) video.play().catch(() => {});
  }

  // Shared links are limited to the six fixed cards. Never let a URL supply
  // video sources, user identifiers or automatic plays.
  function followFragment() {
    const lesson = campaign.get(location.hash.slice(1));
    if (!lesson || dialog.open) return;
    start(lesson, false);
  }
  window.addEventListener('hashchange', followFragment);
  followFragment();

  document.querySelectorAll('a[data-lesson]').forEach(link => {
    link.setAttribute('aria-haspopup', 'dialog');
    link.addEventListener('click', event => {
      if (event.metaKey || event.ctrlKey || event.altKey || event.shiftKey || event.button) return;
      const lesson = lessons.find(l => l.dataset.lesson === link.dataset.lesson);
      if (!lesson || dialog.open) return;
      event.preventDefault();
      start(lesson);
    });
  });
})();
