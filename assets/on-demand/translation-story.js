(() => {
  if (customElements.get("translation-story")) return;

  const steps = [
    {
      tab: "選模式",
      title: "讓這個群組自己選",
      body: `<div class="path"><b>@選單</b><span aria-hidden="true">›</span><b>語言設定</b></div>
        <div class="settings">
          <div class="setting-title">群組文字翻譯</div>
          <div class="mode"><i aria-hidden="true"></i><div><strong>自動翻譯</strong><small>預設模式</small></div></div>
          <div class="mode chosen"><i aria-hidden="true"></i><div><strong>需要時才翻</strong><small>這個群組的選擇</small></div></div>
        </div>`,
      note: "每個群組分開設定，可切回自動翻譯。"
    },
    {
      tab: "平常聊天",
      title: "聊天照常，畫面清爽",
      body: `<div class="thread">
        <div class="msg"><div class="avatar sand" aria-hidden="true">晴</div><div class="content"><small>小晴</small><p>我晚點回家。</p></div></div>
        <div class="msg right"><div class="avatar pink" aria-hidden="true">安</div><div class="content"><small>小安</small><p>好，晚餐見！</p></div></div>
        <div class="quiet"><span class="silent-icon" aria-hidden="true">···</span>這兩句只有群組成員的原話。</div>
        </div>`,
      note: "日常聊天 2 句 · 萬語通回覆 0 則 · 計次 0 次"
    },
    {
      tab: "翻譯一句",
      title: "需要翻譯，就指定這一句",
      body: `<div class="thread">
        <div class="action"><span class="action-mark" aria-hidden="true">↗</span> 小晴點了「翻譯一句」</div>
        <div class="msg right"><div class="avatar sand" aria-hidden="true">晴</div><div class="content"><small>小晴 · 原文</small><p>明早八點出門。</p></div></div>
        <div class="msg"><div class="avatar bot" aria-hidden="true">通</div><div class="content"><small>萬語通 · 印尼文</small><p lang="id">Besok kita berangkat pukul delapan pagi.</p></div></div>
        </div>`,
      note: "免費群組中翻印示例 · 譯文 1 則 · 計次 1 次"
    }
  ];

  const css = `
    :host{display:block;width:100%;min-width:0;font-family:"Microsoft JhengHei UI","PingFang TC","Noto Sans TC",sans-serif;color:#153f3d;text-align:left;line-height:1.45;letter-spacing:normal}
    *,*::before,*::after{box-sizing:border-box}
    figure{margin:0;border:1px solid #b3c9c1;border-radius:17px;background:#f7f8f0;overflow:hidden;isolation:isolate}
    figcaption{display:flex;justify-content:space-between;align-items:center;gap:12px;background:#173f42;color:#fffdf1;padding:13px clamp(12px,4%,24px)}
    .channel{display:flex;align-items:center;gap:10px;font-size:clamp(15px,2.7vw,18px);font-weight:750}
    figcaption small{font-size:12px;color:#dcf2e7;white-space:nowrap}
    .symbol{display:block;position:relative;width:22px;height:21px;flex:none}
    .symbol::before,.symbol::after{content:"";position:absolute;border:1.7px solid #cdecc7;border-radius:5px}
    .symbol::before{width:15px;height:12px;top:2px;left:0;transform:rotate(-6deg)}
    .symbol::after{width:14px;height:11px;top:8px;left:8px;background:#173f42;transform:rotate(5deg)}
    .tabs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));background:#fefdf8;border-bottom:1px solid #c2cec2}
    button{font:inherit;touch-action:manipulation;color:#425d57;background:transparent;border:0;cursor:pointer;min-height:45px;padding:7px 2px;position:relative;display:flex;gap:5px;align-items:center;justify-content:center;font-size:clamp(13px,2.5vw,15px);font-weight:650;white-space:nowrap}
    button[aria-selected="true"]{background:#e2f0dc;color:#0b453c}
    button[aria-selected="true"]::after{content:"";position:absolute;left:0;right:0;bottom:0;height:3px;background:#247565}
    .n{font:700 10px/1.5 Consolas,monospace;letter-spacing:.04em}
    button:focus-visible,[role="tabpanel"]:focus-visible{outline:3px solid #aa511e;outline-offset:-4px}
    @media(hover:hover){button:hover{background:#eaf2e5}}
    article{background-color:#edf2eb;background-image:radial-gradient(#bbcdbf88 .8px,transparent .8px);background-size:13px 13px;padding:17px clamp(12px,4%,24px) 16px}
    h3{margin:0 0 11px;font-size:clamp(17px,3.3vw,21px);font-weight:750;color:#183d38;line-height:1.4}
    .thread{display:grid;gap:10px}
    .msg{display:flex;align-items:flex-start;gap:8px}
    .msg.right{flex-direction:row-reverse}
    .avatar{display:grid;place-items:center;flex:0 0 30px;width:30px;height:30px;border-radius:11px;font-size:13px;font-weight:750;margin-top:1px}
    .sand{background:#f2d79c;color:#553f1b}.pink{background:#e6cec6;color:#654636}.bot{background:#1b6056;color:#fff}
    .content{min-width:0;max-width:min(82%,365px)}
    .content small{display:block;font-size:12px;color:#415c50;margin:0 1px 4px}
    .right .content{text-align:right}
    p{display:inline-block;margin:0;border:1px solid #bccdc2;background:#fffcf4;color:#1c3933;padding:9px 12px;border-radius:3px 14px 14px 14px;font-size:clamp(15px,2.6vw,17px);line-height:1.48;text-align:left;overflow-wrap:anywhere}
    .right p{background:#cfe6cd;border-color:#aac5ad;border-radius:14px 3px 14px 14px}
    .action{justify-self:end;font-size:12px;font-weight:650;color:#295546;background:#e2eddc;border:1px solid #b7ccb9;border-radius:20px;padding:4px 9px}
    .action-mark{font-size:14px}
    .quiet{display:flex;align-items:center;gap:8px;margin:3px 0;font-size:13px;color:#405d51}
    .silent-icon{font:700 19px/16px monospace;background:#dbe9dd;border-radius:8px;letter-spacing:1px;text-align:center;width:28px}
    .path{display:flex;align-items:center;gap:7px;font-size:12px;color:#3f584d;margin-bottom:7px}
    .settings{padding:9px 12px;border:1px solid #b8c8bc;border-radius:10px;background:#fffdf6;max-width:360px}
    .setting-title{font-weight:700;font-size:14px;margin-bottom:3px}
    .mode{display:flex;align-items:center;gap:8px;padding:5px 7px;font-size:14px}
    .mode>div{display:flex;align-items:baseline;gap:9px;flex-wrap:wrap}
    .mode i{width:13px;height:13px;border:1.5px solid #6e8479;border-radius:100%;flex:none}
    .mode small{color:#455b51;font-size:12px}
    .mode.chosen{background:#e1efdc;border-radius:6px}
    .mode.chosen i{border-color:#196350;background:#286957;box-shadow:inset 0 0 0 2px #e1efdc}
    footer{padding:9px clamp(12px,4%,24px);border-top:1px solid #bfcdbf;background:#f8faf2;color:#38594b;font-size:clamp(12px,2.3vw,13px);font-weight:650;line-height:1.5}
    [hidden]{display:none}
    @media(forced-colors:active){button[aria-selected="true"]{outline:2px solid SelectedItem}.mode.chosen i{background:Highlight}}
  `;

  class TranslationStory extends HTMLElement {
    constructor() {
      super();
      this.attachShadow({ mode: "open" });
    }

    connectedCallback() {
      if (this.shadowRoot.firstElementChild) return;
      this.shadowRoot.innerHTML = `<style>${css}</style>
        <figure>
          <figcaption><span class="channel"><i aria-hidden="true" class="symbol"></i>家人日常群組</span><small>虛構對話示意</small></figcaption>
          <div class="tabs" role="tablist" aria-label="翻譯模式的三個操作情境">
            ${steps.map((item,i)=>`<button type="button" role="tab" id="tab-${i}" aria-controls="panel-${i}"><span class="n" aria-hidden="true">0${i+1}</span>${item.tab}</button>`).join("")}
          </div>
          ${steps.map((item,i)=>`<section role="tabpanel" id="panel-${i}" aria-labelledby="tab-${i}" tabindex="0" hidden><article><h3>${item.title}</h3>${item.body}</article><footer>${item.note}</footer></section>`).join("")}
        </figure>`;
      const tabs = Array.from(this.shadowRoot.querySelectorAll('[role="tab"]'));
      const panels = Array.from(this.shadowRoot.querySelectorAll('[role="tabpanel"]'));
      const select = (index, focus = false) => {
        tabs.forEach((tab, i) => {
          const active = i === index;
          tab.setAttribute("aria-selected", String(active));
          tab.tabIndex = active ? 0 : -1;
          panels[i].hidden = !active;
        });
        if (focus) tabs[index].focus();
      };
      tabs.forEach((tab, i) => {
        tab.addEventListener("click", () => select(i));
        tab.addEventListener("keydown", (event) => {
          const targets = {ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1};
          if (!Object.hasOwn(targets, event.key)) return;
          event.preventDefault();
          select(targets[event.key], true);
        });
      });
      const initial = Number(this.getAttribute("step") || steps.length) - 1;
      select(Number.isInteger(initial) && initial >= 0 && initial < steps.length ? initial : 2);
    }
  }

  customElements.define("translation-story", TranslationStory);
})();
