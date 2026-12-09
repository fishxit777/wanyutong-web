(() => {
  if (customElements.get('handoff-story')) return;

  const stages = [
    {
      tab: '家屬交辦',
      amount: 10,
      speaker: '家屬',
      primary: '請買 10 顆雞蛋。',
      secondary: 'Tolong beli 10 butir telur.',
      firstLang: 'zh-Hant',
      quantityLabel: '家屬交辦的數量',
      context: '建立交辦',
      detail: '家屬用中文寫下採買事項，看護可以用印尼文看同一張交辦貼。'
    },
    {
      tab: '看護修改',
      amount: 6,
      speaker: '看護',
      primary: 'Saya ubah jadi 6 butir telur.',
      secondary: '我改成 6 顆雞蛋。',
      firstLang: 'id',
      quantityLabel: '看護更新的數量',
      context: '修改數量',
      detail: '看護用印尼文把同一筆採買從 10 顆改成 6 顆。'
    },
    {
      tab: '家屬核對',
      amount: 6,
      quantityLabel: '目前要買的數量',
      context: '查看變更',
      detail: '家屬看到最新的 6 顆，也查得到原本是 10 顆，以及這次由誰修改。'
    }
  ];

  const styles = `
    :host{display:block;min-width:0;text-align:left;color:#193c36;font:16px/1.55 "Microsoft JhengHei","PingFang TC",sans-serif}
    *,*::before,*::after{box-sizing:border-box}
    figure{margin:0;border-radius:16px;border:1px solid #adbdac;background:#f4f1e5;overflow:hidden}
    figcaption{background:#1c4340;color:#fffdf1;display:flex;align-items:center;justify-content:space-between;padding:12px clamp(12px,4%,24px);gap:8px}
    figcaption strong{font-size:clamp(15px,2.1vw,18px);line-height:1.4}
    figcaption small{font-size:12px;color:#e7eddb}
    .tabs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));background:#fffcf2;border-bottom:1px solid #c2c8b6}
    button{appearance:none;border:0;background:transparent;color:#3e554b;font:inherit;font-size:clamp(13px,2vw,15px);min-height:46px;padding:6px 2px;cursor:pointer;font-weight:650}
    .num{font:600 11px/1.2 Consolas,monospace;margin-inline-end:4px;color:#586044}
    button[aria-selected=true]{color:#203e32;background:#f4e7b0;box-shadow:inset 0 -3px #a97c2a}
    :focus-visible{outline:3px solid #a75020;outline-offset:-4px}
    .stage{padding:16px clamp(12px,4%,24px);background-color:#eff2e7;background-image:radial-gradient(#aabda285 .8px,transparent .8px);background-size:14px 14px}
    .receipt{margin:0;position:relative;background:#fffdf5;border:1px solid #c5c7ac;border-radius:4px;box-shadow:2px 3px 0 #d3d9c6;overflow:hidden}
    .receipt::before{display:block;content:"";height:5px;background:repeating-linear-gradient(90deg,#b19a65 0 11px,#fcf0cd 11px 22px)}
    .receipt-line,.total,.message,.history{padding-inline:clamp(13px,4%,22px)}
    .receipt-line{display:flex;align-items:baseline;justify-content:space-between;gap:8px;padding-top:9px}
    .receipt-line h3{margin:0;color:#344c39;font-size:15px;line-height:1.5}
    .receipt-line span{color:#66552c;font-size:12px}
    .total{display:flex;gap:15px;justify-content:space-between;align-items:center;padding-top:6px;padding-bottom:11px}
    .quantity small{font-size:12px;color:#485846}
    .quantity strong{display:block;line-height:1.03;color:#254c3c;font-size:clamp(22px,3vw,27px)}
    .quantity b{font:700 clamp(54px,7vw,76px)/1 Georgia,serif;letter-spacing:-.04em;margin-right:6px;vertical-align:-.04em}
    .carton{--egg:clamp(11px,2.3vw,18px);display:grid;grid-template-columns:repeat(5,var(--egg));gap:3px;align-items:end;padding:5px 7px 6px;border:1px solid #b0ac88;border-radius:8px;background:#e3dcc3;box-shadow:inset 0 -3px #d1c7a4;transform:rotate(-3deg)}
    .carton i{width:var(--egg);height:calc(var(--egg) * 1.32);display:block;border-radius:55% 55% 45% 45% / 63% 62% 38% 37%;background:#f8e5af;border:1px solid #a78955;box-shadow:inset -2px -2px #ebcc87}
    .carton i.empty{height:calc(var(--egg) * .45);border-radius:50%;background:#c9c0a3;box-shadow:none;border-color:#b1a783;margin-bottom:3px}
    .message,.history{border-top:1px dashed #babda6;padding-top:10px;padding-bottom:12px}
    .person,.history h4{font-size:12px;line-height:1.5;color:#506453;margin:0 0 4px;font-weight:700}
    .message p{margin:0;font-size:clamp(16px,2.5vw,19px);font-weight:700;color:#203d36;overflow-wrap:anywhere}
    .message p.translation{font-size:14px;font-weight:400;color:#3c5b50;margin-top:2px}
    .timeline{position:relative;margin:0;padding:0;list-style:none}
    .timeline::before{position:absolute;content:"";left:4px;top:10px;bottom:11px;width:1px;background:#b4c2ad}
    .timeline li{position:relative;padding-left:21px;font-size:14px;color:#435548;margin:3px 0}
    .timeline li::before{position:absolute;content:"";width:9px;height:9px;border-radius:50%;left:0;top:6px;border:1px solid #8b9c82;background:#fffcf4}
    .timeline li:last-child::before{background:#2a6b4e;border-color:#2a6b4e}
    .timeline strong{color:#294d3e}
    footer{color:#334e40;background:#fcfaee;border-top:1px solid #cad1bb;padding:8px clamp(12px,4%,24px);font-size:13px}
    [hidden]{display:none!important}
    @media(max-width:350px){.carton{--egg:11px;gap:2px}.num{margin-inline-end:2px}}
    @media(forced-colors:active){button[aria-selected=true]{outline:2px solid SelectedItem}}
  `;

  function stageMarkup(stage, index) {
    let lines;
    if (stage.speaker) {
      const nextLang = stage.firstLang === 'id' ? 'zh-Hant' : 'id';
      lines = `<div class="message"><div class="person">${stage.speaker}寫下</div>
        <p lang="${stage.firstLang}">${stage.primary}</p><p class="translation" lang="${nextLang}">${stage.secondary}</p></div>`;
    } else {
      lines = '<div class="history"><h4>這張交辦貼的變更紀錄</h4><ol class="timeline"><li>家屬建立 · 10 顆</li><li><strong>看護將 10 顆改為 6 顆</strong></li></ol></div>';
    }
    const eggs = Array.from({length: 10}, (_, i) => i < stage.amount ? '<i></i>' : '<i class="empty"></i>').join('');
    return `<section role="tabpanel" id="stage-${index}" aria-labelledby="tab-${index}" tabindex="0" hidden>
      <div class="stage"><article class="receipt">
        <div class="receipt-line"><h3>採買交辦單</h3><span>${stage.context}</span></div>
        <div class="total"><div class="quantity"><small>${stage.quantityLabel}</small><strong><b>${stage.amount}</b>顆雞蛋</strong></div>
          <div class="carton" aria-hidden="true">${eggs}</div></div>${lines}
      </article></div><footer>${stage.detail}</footer></section>`;
  }

  class HandoffStory extends HTMLElement {
    connectedCallback() {
      if (this.shadowRoot) return;
      const root = this.attachShadow({mode:'open'});
      root.innerHTML = `<style>${styles}</style><figure>
        <figcaption><strong>家庭採買 · 雙語交辦貼</strong><small>操作示意</small></figcaption>
        <div class="tabs" role="tablist" aria-label="交辦流程">${stages.map((stage,i) =>
          `<button type="button" role="tab" id="tab-${i}" aria-controls="stage-${i}"><span aria-hidden="true" class="num">0${i+1}</span>${stage.tab}</button>`
        ).join('')}</div>${stages.map(stageMarkup).join('')}</figure>`;
      const tabs = [...root.querySelectorAll('[role=tab]')];
      const panels = [...root.querySelectorAll('[role=tabpanel]')];
      function select(index, moveFocus = false) {
        tabs.forEach((tab, i) => {
          const active = i === index;
          tab.setAttribute('aria-selected',String(active));
          tab.tabIndex = active ? 0 : -1;
          panels[i].hidden = !active;
        });
        if (moveFocus) tabs[index].focus();
      }
      tabs.forEach((tab, i) => {
        tab.addEventListener('click', () => select(i));
        tab.addEventListener('keydown', event => {
          const count = tabs.length;
          const keys = {ArrowRight:(i+1)%count, ArrowLeft:(i+count-1)%count, Home:0, End:count-1};
          if (!Object.hasOwn(keys,event.key)) return;
          event.preventDefault();
          select(keys[event.key],true);
        });
      });
      const step = Number(this.getAttribute('step')) - 1;
      select(Number.isInteger(step) && step >= 0 && step < stages.length ? step : stages.length - 1);
    }
  }
  customElements.define('handoff-story',HandoffStory);
})();
