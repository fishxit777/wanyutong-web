import { TranslationDemo } from './translation-demo.mjs';

const demo = new TranslationDemo();
const people = [
  { id: 'qing', name: '小晴', sample: '明早八點出門', casual: '我晚點回家' },
  { id: 'an', name: '小安', sample: '我會帶雨傘', casual: '早安' },
];
const groupPicker = document.querySelector('#group');
const actorBox = document.querySelector('#actors');
const counters = document.querySelector('#counters');
const history = document.querySelector('#events');
const requestIds = new Map();
const groupHistory = new Map();
const group = () => groupPicker.value;
const key = person => group() + '/' + person.id;
let sequence = 0;
const eventId = () => 'local-' + (++sequence);

function putEvent(text) {
  const log = groupHistory.get(group()) || [];
  groupHistory.set(group(), [text, ...log].slice(0, 6));
  showResults();
}
function showResults() {
  const { replies, quota } = demo.stats(group());
  counters.textContent = '萬語通回覆 ' + replies + ' 則 · 模擬額度 ' + quota + ' 次';
  history.replaceChildren(...(groupHistory.get(group()) || []).map(text => {
    const li = document.createElement('li');
    li.textContent = text;
    return li;
  }));
}
function submit(person, text, requestId) {
  const result = demo.submit({groupId: group(), userId: person.id, eventId: eventId(),
    text, source: 'zh', target: 'id', manualRequestId: requestId});
  const outcome = result.kind === 'translated' ? '萬語通回覆「' + result.text + '」' : '萬語通保持安靜';
  putEvent(person.name + '「' + text + '」 → ' + outcome + '（本次計 ' + result.quotaDelta + ' 次）');
}
function actor(person) {
  const section = document.createElement('section');
  section.className = 'actor';
  section.dataset.person = person.id;
  section.setAttribute('aria-label',person.name + '的操作');
  section.innerHTML = '<h3></h3><p class="phrase"></p><div class="controls"><button type="button" class="talk">傳一般聊天</button><button type="button" class="arm">翻譯一句</button></div><div class="composer" hidden><label>要翻成印尼文的例句<select></select></label><div class="controls"><button type="button" class="send">送出這一句</button><button type="button" class="cancel">取消</button></div></div>';
  const one = selector => section.querySelector(selector);
  const composer = one('.composer');
  const armBtn = one('.arm');
  const select = one('select');
  one('h3').textContent = person.name;
  one('.phrase').textContent = '一般聊天「' + person.casual + '」';
  for (const phrase of [person.sample, person.casual]) select.add(new Option(phrase,phrase));
  armBtn.disabled = demo.mode(group()) !== 'manual';
  composer.hidden = !requestIds.has(key(person));
  one('.talk').onclick = () => submit(person, person.casual);
  armBtn.onclick = () => {
    if (composer.hidden) {
      const result = demo.arm(group(),person.id,eventId());
      if (result.kind !== 'armed') return;
      requestIds.set(key(person), result.requestId);
      composer.hidden = false;
    }
    select.focus();
  };
  one('.send').onclick = () => {
    const id = requestIds.get(key(person));
    if (!id) return;
    submit(person, select.value, id);
    requestIds.delete(key(person));
    composer.hidden = true;
    armBtn.focus();
  };
  one('.cancel').onclick = () => {
    demo.cancel(group(),person.id,requestIds.get(key(person)));
    requestIds.delete(key(person));
    composer.hidden = true;
    armBtn.focus();
    putEvent(person.name + '取消了這次翻譯，計 0 次。');
  };
  return section;
}
function redraw() {
  for (const radio of document.querySelectorAll('input[name="mode"]')) radio.checked = radio.value === demo.mode(group());
  actorBox.replaceChildren(...people.map(actor));
  showResults();
}
groupPicker.onchange = redraw;
for (const radio of document.querySelectorAll('input[name="mode"]')) {
  radio.onchange = () => {
    demo.setMode(group(), radio.value);
    for (const person of people) requestIds.delete(key(person));
    redraw();
  };
}
redraw();
