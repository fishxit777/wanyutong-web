import { LOCALES, SUGGESTED_IDS, TOPIC_IDS } from "./wyt-support-content.mjs";
import { SUPPORT_AI_URL } from "./wyt-support-ai-config.mjs";
import { AI_COPY, getSupportAiEndpoint, isUsageFollowup, requestSupportAi } from "./wyt-support-ai.mjs";

const SUPPORT_FORM_URL = "https://forms.gle/rKatiHrCmh5wpCov8";
const CONTEXT_TTL = 5 * 60 * 1000;

function normalize(value) {
  return value.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}@]+/gu, " ").trim();
}

function matchPhrase(question, phrase) {
  const term = normalize(phrase);
  if (!term) return 0;
  if (question === term) return 100 + term.length;
  const hasAsianText = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u.test(term);
  const found = hasAsianText ? question.includes(term) : ` ${question} `.includes(` ${term} `);
  return found ? term.length + 4 : 0;
}

export function classifyQuestion(question, content, titles = {}) {
  const search = normalize(question);
  if (!search) return { kind: "unknown" };
  if (content.billingCase.test(search)) return { kind: "contact", reason: "billingReason" };
  if (content.privateCase.test(search)) return { kind: "contact", reason: "privateReason" };
  if (content.wantsHuman.test(search)) return { kind: "contact", reason: "unknownReason" };
  const ranked = TOPIC_IDS.map((id) => ({
    id,
    score: Math.max(0, ...[titles[id], ...(content.aliases[id] ?? [])].filter(Boolean)
      .map((phrase) => matchPhrase(search, phrase))),
  })).sort((left, right) => right.score - left.score);
  const [first, second] = ranked;
  if (!first.score || first.score === second.score) return { kind: "unknown" };
  return { kind: "faq", id: first.id };
}

function readAnswer(node) {
  if (node.nodeType === Node.TEXT_NODE) return node.textContent;
  if (node.nodeName === "BR") return "\n";
  const content = Array.from(node.childNodes, readAnswer).join("");
  return /^(P|LI|DIV|UL|OL)$/.test(node.nodeName) ? `\n${content}\n` : content;
}

async function loadFaq(url) {
  const response = await fetch(url, { credentials: "same-origin" });
  if (!response.ok) throw new Error("FAQ unavailable");
  const document = new DOMParser().parseFromString(await response.text(), "text/html");
  const answers = Object.fromEntries(TOPIC_IDS.map((id) => {
    const title = document.getElementById(`fq${id}`)?.textContent.trim();
    const body = document.getElementById(`fa${id}`);
    if (!title || !body) throw new Error("FAQ entry unavailable");
    const text = readAnswer(body).split("\n").map((line) => line.replace(/\s+/g, " ").trim())
      .filter(Boolean).join("\n\n");
    return [id, { title, text }];
  }));
  return answers;
}

function make(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text) element.textContent = text;
  return element;
}

function mount(getLocalPreview) {
  if (document.querySelector("[data-wyt-help]")) return;
  const locale = Object.hasOwn(LOCALES, document.documentElement.lang) ? document.documentElement.lang : "zh-Hant";
  const content = LOCALES[locale];
  const copy = content.copy;
  const preview = getLocalPreview?.(locale, make);
  const endpoint = preview?.localAi === true
    ? new URL("/local-support-ai", location.origin).href
    : getSupportAiEndpoint(SUPPORT_AI_URL);
  const aiCopy = AI_COPY[locale];
  const faqUrl = new URL("faq.html", location.href);
  let faqPending;
  let showAll = false;
  let searchBusy = false;
  let previousTopic = null;
  let contextExpiresAt = 0;
  let pendingTurn = null;

  const widget = make("aside", "wyt-help");
  widget.dataset.wytHelp = "";
  widget.innerHTML = `
    <button class="wyt-help-trigger" type="button" aria-expanded="false" aria-controls="wyt-help-panel">
      <span class="wyt-help-trigger-mark" aria-hidden="true">?</span><span></span>
    </button>
    <section class="wyt-help-panel" id="wyt-help-panel" aria-labelledby="wyt-help-title" hidden>
      <header class="wyt-help-head">
        <img class="wyt-help-avatar" alt="" width="38" height="38">
        <div class="wyt-help-heading"><h2 id="wyt-help-title"></h2><p></p></div>
        <button class="wyt-help-close" type="button">×</button>
      </header>
      <div class="wyt-help-body">
        <div class="wyt-help-intro">
          <p></p>
          <div class="wyt-help-topics"></div>
          <button class="wyt-help-more" type="button" aria-expanded="false"></button>
        </div>
        <div class="wyt-help-history" role="log" aria-live="polite"></div>
      </div>
      <form class="wyt-help-form" novalidate>
        <input type="search" maxlength="240" autocomplete="off">
        <button type="submit"></button>
      </form>
    </section>`;

  const trigger = widget.querySelector(".wyt-help-trigger");
  const panel = widget.querySelector(".wyt-help-panel");
  const close = widget.querySelector(".wyt-help-close");
  const intro = widget.querySelector(".wyt-help-intro");
  const topics = widget.querySelector(".wyt-help-topics");
  const more = widget.querySelector(".wyt-help-more");
  const body = widget.querySelector(".wyt-help-body");
  const history = widget.querySelector(".wyt-help-history");
  const form = widget.querySelector("form");
  const input = form.querySelector("input");
  const submit = form.querySelector("button");
  trigger.lastElementChild.textContent = copy.launcher;
  panel.querySelector("h2").textContent = copy.title;
  panel.querySelector(".wyt-help-heading p").textContent = endpoint ? aiCopy.lead : copy.lead;
  panel.querySelector(".wyt-help-avatar").src = new URL("wanyutong-logo.jpg", import.meta.url);
  close.setAttribute("aria-label", copy.close);
  intro.querySelector("p").textContent = copy.topics;
  more.textContent = copy.more;
  input.placeholder = copy.input;
  input.setAttribute("aria-label", copy.input);
  submit.textContent = copy.send;
  if (preview) {
    panel.classList.add("is-preview");
    panel.append(make("footer", "wyt-help-foot", preview.label));
  }
  document.body.append(widget);

  function getFaq() {
    faqPending ??= loadFaq(faqUrl).catch((error) => {
      faqPending = undefined;
      throw error;
    });
    return faqPending;
  }

  function addBubble(text, { user = false, title = "", reveal = true } = {}) {
    const entry = make("div", user ? "wyt-help-entry is-user" : "wyt-help-entry");
    const bubble = make("div", "wyt-help-bubble");
    if (title) bubble.append(make("h3", "", title));
    if (text) bubble.append(make("p", "", text));
    entry.append(bubble);
    history.append(entry);
    if (reveal) requestAnimationFrame(() => { body.scrollTop += entry.getBoundingClientRect().top - body.getBoundingClientRect().top - 8; });
    return bubble;
  }

  function showFaq(id, faq, { lead, focus } = {}) {
    const answer = faq[id];
    const bubble = addBubble("", { title: answer.title });
    if (lead) bubble.append(make("p", "", lead));
    const paragraphs = id === 4 && focus === "usage_status" ? [aiCopy.usage] : answer.text.split("\n\n");
    for (const paragraph of paragraphs) bubble.append(make("p", "", paragraph));
    const source = make("a", "wyt-help-link", copy.source);
    source.href = `${faqUrl}#fq${id}`;
    source.target = "_blank";
    source.rel = "noopener";
    bubble.append(source);
    previousTopic = id;
    contextExpiresAt = Date.now() + CONTEXT_TTL;
  }

  function showContact(reason) {
    previousTopic = null;
    contextExpiresAt = 0;
    const bubble = addBubble(copy.handoffBody, { title: copy.handoffTitle });
    bubble.classList.add("wyt-help-handoff");
    const label = copy[reason];
    bubble.prepend(make("p", "wyt-help-case", `${copy.caseType} · ${label}`));
    const actions = make("div", "wyt-help-actions");
    const official = make("a", preview ? "wyt-help-action is-secondary" : "wyt-help-action", copy.officialForm);
    official.href = SUPPORT_FORM_URL;
    official.target = "_blank";
    official.rel = "noopener";
    actions.append(official);
    preview?.appendSimulation?.(actions, bubble, body, label);
    bubble.append(actions);
  }

  function showUnknown() {
    const bubble = addBubble(copy.noAnswer);
    const contact = make("button", "wyt-help-action is-secondary", copy.contact);
    contact.type = "button";
    contact.addEventListener("click", () => {
      contact.disabled = true;
      showContact("unknownReason");
    }, { once: true });
    bubble.append(make("p", "", copy.examples), contact);
  }

  async function ask(question, selectedId) {
    const text = question.trim();
    if (!text || searchBusy) return;
    searchBusy = true;
    const turn = new AbortController();
    pendingTurn = turn;
    submit.disabled = true;
    addBubble(text, { user: true, reveal: false });
    try {
      const immediate = selectedId ? { kind: "faq", id: selectedId } : classifyQuestion(text, content);
      if (immediate.kind === "contact") {
        showContact(immediate.reason);
        return;
      }
      const faq = await getFaq();
      if (turn.signal.aborted) return;
      const titles = Object.fromEntries(TOPIC_IDS.map((id) => [id, faq[id].title]));
      const result = selectedId ? immediate : classifyQuestion(text, content, titles);
      const prior = contextExpiresAt > Date.now() ? previousTopic : null;
      const ai = selectedId ? null : await requestSupportAi(
        endpoint, { locale, question: text, previousTopic: prior }, turn.signal
      );
      if (turn.signal.aborted) return;
      if (!selectedId && endpoint && isUsageFollowup(text, locale, prior)) {
        showFaq(4, faq, { focus: "usage_status", lead: ai?.id === 4 ? ai.lead : "" });
      } else if (ai) showFaq(ai.id, faq, ai);
      else if (result.kind === "faq") showFaq(result.id, faq);
      else showUnknown();
    } catch {
      if (turn.signal.aborted) return;
      const bubble = addBubble(copy.offline);
      const source = make("a", "wyt-help-link", copy.source);
      source.href = faqUrl;
      source.target = "_blank";
      source.rel = "noopener";
      bubble.append(source);
    } finally {
      pendingTurn = null;
      searchBusy = false;
      submit.disabled = false;
    }
  }

  async function showTopics() {
    let faq = {};
    try {
      faq = await getFaq();
    } catch {
      // Short local labels keep every topic visible when the FAQ file cannot load.
    }
    const ids = showAll ? TOPIC_IDS : SUGGESTED_IDS;
    topics.replaceChildren(...ids.map((id) => {
      const label = content.quick?.[id] ?? faq[id]?.title ?? content.aliases[id][0];
      const button = make("button", "wyt-help-topic", label);
      button.type = "button";
      button.dataset.faqId = String(id);
      button.addEventListener("click", () => ask(faq[id]?.title ?? label, id));
      return button;
    }));
    more.setAttribute("aria-expanded", String(showAll));
    more.textContent = showAll ? copy.less : copy.more;
  }

  function setOpen(open) {
    panel.hidden = !open;
    trigger.setAttribute("aria-expanded", String(open));
    if (open) {
      close.focus({ preventScroll: true });
      showTopics();
    } else {
      if (endpoint) {
        pendingTurn?.abort();
        previousTopic = null;
        contextExpiresAt = 0;
        history.replaceChildren();
        input.value = "";
      }
      trigger.focus({ preventScroll: true });
    }
  }

  trigger.addEventListener("click", () => setOpen(panel.hidden));
  close.addEventListener("click", () => setOpen(false));
  panel.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
    }
  });
  more.addEventListener("click", () => {
    showAll = !showAll;
    showTopics();
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!input.value.trim() || searchBusy) return;
    const question = input.value;
    input.value = "";
    ask(question);
  });
  if (endpoint && location.hash === "#support-assistant") setOpen(true);
}

if (typeof document !== "undefined") {
  if (["127.0.0.1", "localhost", "[::1]"].includes(location.hostname)) {
    import("./wyt-support-preview.mjs").then(({ getLocalPreview }) => mount(getLocalPreview), () => mount());
  } else {
    mount();
  }
}
