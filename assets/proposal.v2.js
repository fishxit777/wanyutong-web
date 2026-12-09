(function () {
  'use strict';

  if (!['https://wanyutong.tw', 'https://www.wanyutong.tw', 'http://127.0.0.1:8181'].includes(location.origin)) return;

  const dateFormat = new Intl.DateTimeFormat('zh-TW', {
    timeZone: 'Asia/Taipei', dateStyle: 'long', timeStyle: 'short', hourCycle: 'h23',
  });

  async function start() {
    const vote = document.querySelector('[data-proposal-vote]');
    if (vote && location.origin === 'https://www.wanyutong.tw') {
      location.replace('https://wanyutong.tw' + location.pathname + location.search + location.hash);
      return;
    }
    const response = await fetch('/assets/proposal-config.json', { cache: 'no-store' });
    if (!response.ok) throw new Error('proposal config unavailable');
    const config = await response.json();
    const proposals = [config.proposal, ...(config.additionalProposals || [])];
    for (const proposal of proposals) {
      const endpoint = pollEndpoint(proposal?.endpoint);
      if (!endpoint || !validCutoff(proposal.closesAt) || typeof proposal.id !== 'string' || !/^[a-z0-9-]{1,64}$/.test(proposal.id)
        || !proposal.title || !proposal.question || proposal.options?.length !== 3) continue;
      const matches = host => (host.dataset.proposalKey || config.proposal.id) === proposal.id;
      for (const entry of document.querySelectorAll('[data-proposal-entry]')) {
        if (matches(entry)) mountEntry(entry, proposal);
      }
      if (vote && matches(vote)) mountVote(vote, proposal, createPollClient(endpoint, proposal.id));
    }
    renderStories(document.querySelector('[data-usage-stories]'), config);
  }

  start().catch(() => {
    const status = document.querySelector('[data-vote-status]');
    if (status && !status.closest('[hidden]')) {
      status.textContent = '投票暫時無法開啟，請稍後重新整理。';
      return;
    }
    const heading = document.querySelector('[data-vote-title]');
    if (heading) heading.textContent = '投票暫時無法開啟';
  });

  function validCutoff(value) {
    return value === null || (typeof value === 'string' && Number.isFinite(Date.parse(value)));
  }

  function mountEntry(entry, proposal) {
    entry.querySelector('[data-proposal-title]').textContent = proposal.title;
    if (proposal.closesAt === null) {
      entry.hidden = false;
      return;
    }
    const deadline = Date.parse(proposal.closesAt);
    let timer;
    function update() {
      const remaining = deadline - Date.now();
      entry.hidden = !(remaining > 0);
      clearTimeout(timer);
      if (remaining > 0) timer = setTimeout(update, Math.min(remaining, 2_147_000_000));
    }
    update();
    window.addEventListener('pageshow', update);
    document.addEventListener('visibilitychange', update);
  }

  function mountVote(host, proposal, requestState) {
    const title = document.querySelector('[data-vote-title]');
    const time = document.querySelector('[data-vote-close]');
    const form = host.querySelector('form');
    const options = form.querySelector('[data-vote-options]');
    const submit = form.querySelector('button[type="submit"]');
    const retry = host.querySelector('[data-vote-retry]');
    const result = host.querySelector('[data-vote-result]');
    const note = host.querySelector('[data-vote-status]');
    const picture = host.querySelector('img[data-vote-image]');
    let busy = false;
    let selected = '';
    let timer;
    let ballotState;

    if (title && title.textContent !== proposal.title) title.textContent = proposal.title;
    document.title = proposal.title + '｜功能投票｜萬語通';
    if (picture) {
      picture.src = proposal.previewImage;
      picture.alt = proposal.previewAlt;
    }
    if (time && proposal.closesAt) {
      time.dateTime = proposal.closesAt;
      time.textContent = dateFormat.format(Date.parse(proposal.closesAt));
    }
    document.querySelectorAll('[data-vote-meta]').forEach(item => { item.hidden = false; });
    form.querySelector('legend').textContent = proposal.question;
    host.hidden = false;

    proposal.options.forEach((label, index) => {
      const radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = 'choice';
      radio.value = String(index);
      radio.required = true;
      const wrap = element('label', '', 'proposal-option');
      wrap.append(radio, element('span', label));
      options.append(wrap);
    });

    form.addEventListener('change', () => {
      selected = form.elements.choice.value;
      submit.disabled = busy || ballotState !== 'open' || selected === '';
    });
    form.addEventListener('submit', event => {
      event.preventDefault();
      if (busy || ballotState !== 'open' || selected === '') return;
      void apply(Number(selected));
    });
    retry.addEventListener('click', () => { void apply(); });
    window.addEventListener('pageshow', event => { if (event.persisted) void apply(); });
    void apply();

    async function apply(choice) {
      if (busy) return;
      const submitted = choice !== undefined;
      busy = true;
      submit.disabled = true;
      retry.hidden = true;
      note.textContent = submitted ? '正在送出投票。' : '正在讀取投票。';
      try {
        const state = await requestState(submitted ? 'submit' : 'visit', choice);
        if (time && Number.isFinite(Date.parse(state.closesAt))) {
          time.dateTime = state.closesAt;
          time.textContent = dateFormat.format(Date.parse(state.closesAt));
        }
        ballotState = state.status;
        if (state.ballot === 'voted') {
          showResults(result, proposal, state.counts);
          form.hidden = true;
          result.hidden = false;
          note.textContent = '';
          if (submitted) result.querySelector('h2').focus();
        } else {
          result.hidden = true;
          form.hidden = state.status === 'closed';
          note.textContent = state.status === 'closed' ? '這場投票已截止。' : '';
        }
        clearTimeout(timer);
        const untilClose = Date.parse(state.closesAt) - Date.now();
        if (state.status === 'open' && untilClose > 0) {
          timer = setTimeout(() => { void apply(); }, Math.min(untilClose, 2_147_000_000));
        }
      } catch {
        ballotState = null;
        note.textContent = '暫時無法確認投票狀態，請重新讀取。';
        retry.hidden = false;
      } finally {
        busy = false;
        submit.disabled = ballotState !== 'open' || selected === '' || form.hidden;
      }
    }
  }

  function showResults(container, proposal, counts) {
    if (!Array.isArray(counts) || counts.length !== proposal.options.length
      || !counts.every(n => Number.isSafeInteger(n) && n >= 0)) throw new Error('invalid counts');
    const total = counts.reduce((sum, count) => sum + count, 0);
    if (!Number.isSafeInteger(total) || total <= 0) throw new Error('empty voted result');
    const rows = proposal.options.map((label, index) => {
      const percent = Math.round(1000 * counts[index] / total) / 10;
      const bar = document.createElement('progress');
      bar.max = 100;
      bar.value = percent;
      bar.setAttribute('aria-label', label);
      const row = document.createElement('li');
      row.append(element('span', label), element('strong', `${counts[index]} 票 · ${percent}%`), bar);
      return row;
    });
    container.querySelector('ul').replaceChildren(...rows);
    container.querySelector('[data-vote-total]').textContent = `總票數 ${total} 票`;
  }

  function renderStories(host, config) {
    if (!host || !Array.isArray(config.publishedStories)) return;
    const approved = config.publishedStories.filter(item => item?.consentToPublish === true
      && item.deidentified === true && item.before && item.change && item.remaining);
    const cards = host.querySelector('[data-story-cards]');
    approved.forEach(item => cards.append(storyCard(item)));
    if (!cards.childElementCount) return;
    host.hidden = false;
  }

  function storyCard(item) {
    const card = element('article', '', 'usage-story-card');
    const details = document.createElement('dl');
    for (const [label, key] of [
      ['原本怎麼做', 'before'],
      ['用了哪個功能、有什麼差別', 'change'],
      ['還有哪裡不順', 'remaining'],
    ]) {
      const part = document.createElement('div');
      part.append(element('dt', label), element('dd', item[key]));
      details.append(part);
    }
    card.append(details);
    return card;
  }

  function element(tag, text, className) {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  const CAPABILITY = /^[0-9a-f]{32}$/;
  const LOCAL_ORIGIN = 'http://127.0.0.1:8181';
  const GOOGLE_BRIDGE_HOST = /^(?:script|[a-z0-9-]+-script)\.googleusercontent\.com$/;
  const BRIDGE_TIMEOUT = 20_000;

  function pollEndpoint(value) {
    if (typeof value !== 'string') return null;
    try {
      const endpoint = new URL(value, location.origin);
      if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) return null;
      if (location.origin === LOCAL_ORIGIN && endpoint.origin === LOCAL_ORIGIN) {
        return endpoint.origin === LOCAL_ORIGIN && endpoint.pathname === '/__preview/bridge' ? endpoint : null;
      }
      if (endpoint.origin === 'https://script.google.com' && /^\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(endpoint.pathname)) return endpoint;
    } catch {
      return null;
    }
    return null;
  }

  function createPollClient(endpoint, campaign) {
    let frame;
    let channel;
    let peer;
    let pending;
    let token;

    window.addEventListener('message', receive);

    return async function requestState(action, choice) {
      if (pending) throw new Error('poll request already pending');
      token ||= await storedCapability(campaign);
      if (pending) throw new Error('poll request already pending');
      return new Promise((resolve, reject) => {
        const requestId = randomCapability();
        const message = { type: 'wyt-poll-request', requestId, action, campaign, token };
        if (action === 'submit') message.choice = choice;
        const timer = setTimeout(() => fail(new Error('poll request timed out')), BRIDGE_TIMEOUT);
        pending = { requestId, message, resolve, reject, timer };
        try {
          if (!frame) openFrame();
          if (peer) send();
        } catch (error) {
          fail(error);
        }
      });
    };

    function openFrame() {
      channel = randomCapability();
      const url = new URL(endpoint);
      url.search = new URLSearchParams({ bridge: '1', parentOrigin: location.origin, channel });
      frame = document.createElement('iframe');
      frame.hidden = true;
      frame.title = '萬語通投票';
      frame.referrerPolicy = 'no-referrer';
      frame.src = url.href;
      document.body.append(frame);
    }

    function receive(event) {
      const data = event.data;
      if (!pending || !data || data.channel !== channel) return;
      if (data.type === 'wyt-poll-ready' && !peer) {
        if (!isBridgeOrigin(event.origin, endpoint) || !belongsToFrame(event.source, frame?.contentWindow)) return;
        peer = { source: event.source, origin: event.origin };
        try {
          send();
        } catch (error) {
          fail(error);
        }
        return;
      }
      if (!peer || event.source !== peer.source || event.origin !== peer.origin
          || data.type !== 'wyt-poll-response' || data.requestId !== pending.requestId) return;
      if (!isPollState(data.result)) {
        fail(new Error('invalid poll response'));
        return;
      }
      const request = pending;
      pending = undefined;
      clearTimeout(request.timer);
      request.resolve(data.result);
    }

    function send() {
      peer.source.postMessage({ ...pending.message, channel }, peer.origin);
    }

    function fail(error) {
      const request = pending;
      pending = undefined;
      clearTimeout(request.timer);
      frame?.remove();
      frame = undefined;
      peer = undefined;
      channel = undefined;
      request.reject(error);
    }
  }

  function isBridgeOrigin(origin, endpoint) {
    if (location.origin === LOCAL_ORIGIN && endpoint.origin === LOCAL_ORIGIN) return origin === LOCAL_ORIGIN;
    try {
      const url = new URL(origin);
      return url.origin === 'https://script.google.com'
        || (url.protocol === 'https:' && url.port === '' && GOOGLE_BRIDGE_HOST.test(url.hostname));
    } catch {
      return false;
    }
  }

  function belongsToFrame(source, frameWindow) {
    if (!frameWindow) return false;
    // Google HtmlService runs inside a nested frame. WindowProxy.parent can
    // be read across origins without reading the frame's document or URL.
    try {
      for (let current = source, depth = 0; current && current !== window && depth < 8; depth += 1) {
        if (current === frameWindow) return true;
        const parent = current.parent;
        if (parent === current) return false;
        current = parent;
      }
    } catch {
      return false;
    }
    return false;
  }

  function isPollState(state) {
    if (!state || typeof state !== 'object' || !['open', 'closed'].includes(state.status) || !validCutoff(state.closesAt)) return false;
    if (state.ballot === 'new') return !('counts' in state);
    return state.ballot === 'voted' && Array.isArray(state.counts) && state.counts.length === 3
      && state.counts.every(count => Number.isSafeInteger(count) && count >= 0);
  }

  function randomCapability() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
  }

  function storedCapability(campaign) {
    return new Promise((resolve, reject) => {
      const open = indexedDB.open('wanyutong-polls', 1);
      open.onupgradeneeded = () => { open.result.createObjectStore('ballots'); };
      open.onerror = () => { reject(open.error); };
      open.onblocked = () => { reject(new Error('poll storage blocked')); };
      open.onsuccess = () => {
        const db = open.result;
        let capability;
        // A single read/write transaction prevents two first-open tabs from
        // issuing different capabilities for the same browser and campaign.
        let transaction;
        try {
          transaction = db.transaction('ballots', 'readwrite');
        } catch (error) {
          db.close();
          reject(error);
          return;
        }
        const store = transaction.objectStore('ballots');
        const read = store.get(campaign);
        read.onsuccess = () => {
          capability = read.result;
          if (capability === undefined) {
            capability = randomCapability();
            store.add(capability, campaign);
          }
        };
        transaction.oncomplete = () => {
          db.close();
          if (typeof capability === 'string' && CAPABILITY.test(capability)) resolve(capability);
          else reject(new Error('invalid stored poll capability'));
        };
        transaction.onabort = () => {
          db.close();
          reject(transaction.error);
        };
      };
    });
  }
}());
