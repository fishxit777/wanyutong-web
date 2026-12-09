// Isolated in-memory preview. Only the fixed example sentences below can be translated.
const samples = [
  { zh: '明早八點出門', id: 'Besok kita berangkat pukul delapan pagi.', en: "We leave at eight tomorrow morning." },
  { zh: '我會帶雨傘', id: 'Saya akan membawa payung.', en: "I'll bring an umbrella." },
  { zh: '我晚點回家', id: 'Saya akan pulang lebih lambat.', en: "I'll be home later." },
  { zh: '收到', id: 'Baik, saya mengerti.', en: 'Got it.' },
  { zh: '早安', id: 'Selamat pagi.', en: 'Good morning.', ja: 'おはようございます。', ko: '좋은 아침이에요.' },
];

const freeLanguages = new Set(['zh', 'zh-TW', 'zh-CN', 'zh-Hant', 'zh-Hans', 'en', 'ja', 'ko']);

function sampleText(text, source, target) {
  const lookup = (code) => code.startsWith('zh-') ? 'zh' : code;
  const row = samples.find((entry) => entry[lookup(source)] === text.trim());
  return row?.[lookup(target)];
}

function requireId(value, label) {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError('Missing ' + label);
}

function outcome(kind) {
  return { kind, quotaDelta: 0 };
}

export class TranslationDemo {
  #groups = new Map();

  #group(groupId) {
    requireId(groupId, 'groupId');
    if (!this.#groups.has(groupId)) {
      this.#groups.set(groupId, {
        mode: 'auto', armed: new Map(), seen: new Set(),
        translations: 0, quota: 0, replies: 0,
      });
    }
    return this.#groups.get(groupId);
  }

  #accept(group, userId, eventId) {
    requireId(userId, 'userId');
    requireId(eventId, 'eventId');
    if (group.seen.has(eventId)) return false;
    group.seen.add(eventId);
    return true;
  }

  mode(groupId) {
    return this.#group(groupId).mode;
  }

  setMode(groupId, mode) {
    if (mode !== 'auto' && mode !== 'manual') throw new TypeError('Unknown mode');
    const group = this.#group(groupId);
    if (group.mode !== mode) group.armed.clear();
    group.mode = mode;
  }

  arm(groupId, userId, eventId) {
    const group = this.#group(groupId);
    if (!this.#accept(group, userId, eventId)) return outcome('duplicate');
    if (group.mode !== 'manual') return outcome('silent');
    group.armed.set(userId, eventId);
    return { ...outcome('armed'), requestId: eventId };
  }

  cancel(groupId, userId, requestId) {
    const group = this.#group(groupId);
    requireId(userId, 'userId');
    if (requestId !== undefined && group.armed.get(userId) !== requestId) return false;
    return group.armed.delete(userId);
  }

  submit({ groupId, userId, eventId, text, source = 'zh', target = 'id', manualRequestId }) {
    const group = this.#group(groupId);
    if (typeof text !== 'string' || typeof source !== 'string' || typeof target !== 'string') {
      throw new TypeError('Invalid example text or language');
    }
    if (!this.#accept(group, userId, eventId)) return outcome('duplicate');
    if (!text.trim() || text.trimStart().startsWith('@')) return outcome('silent');
    // Only the single-sentence form carries its request ID. Chat never consumes an open form.
    if (manualRequestId === undefined) {
      if (group.mode === 'manual') return outcome('silent');
    } else {
      if (group.mode !== 'manual' || group.armed.get(userId) !== manualRequestId) return outcome('silent');
      group.armed.delete(userId);
    }
    const translated = sampleText(text, source, target);
    if (!translated) return outcome('unavailable');
    const quotaDelta = freeLanguages.has(source) && freeLanguages.has(target) ? 0 : 1;
    group.translations += 1;
    group.replies += 1;
    group.quota += quotaDelta;
    return { kind: 'translated', userId, sourceText: text, text: translated, quotaDelta };
  }

  stats(groupId) {
    const { translations, quota, replies } = this.#group(groupId);
    return { translations, quota, replies };
  }
}
