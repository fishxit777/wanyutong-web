(() => {
  'use strict';

  const assign = document.querySelector('#assign');
  const update = document.querySelector('#update-order');
  const showHistory = document.querySelector('#show-history');
  const restart = document.querySelector('#restart-demo');
  const quantity = document.querySelector('#current-quantity');
  const message = document.querySelector('#slip-message');
  const history = document.querySelector('#change-history');
  const versions = [];

  function render() {
    const latest = versions.at(-1);
    quantity.textContent = latest ? latest.count + ' 顆' : '尚未交辦';
    message.textContent = latest ? '最新數量 · ' + latest.actor + (versions.length === 1 ? '建立' : '修改') : '由家屬先建立這筆採買。';
    assign.disabled = Boolean(latest);
    update.disabled = versions.length !== 1;
    showHistory.disabled = !latest;
    restart.disabled = !latest;

    history.replaceChildren(...versions.map((version, i) => {
      const li = document.createElement('li');
      li.textContent = i === 0
        ? version.actor + '交辦：請買 ' + version.count + ' 顆雞蛋。'
        : version.actor + '將 ' + versions[i - 1].count + ' 顆改為 ' + version.count + ' 顆。';
      return li;
    }));
  }

  assign.addEventListener('click', () => {
    if (versions.length) return;
    versions.push({actor: '家屬', count: 10});
    render();
  });
  update.addEventListener('click', () => {
    if (versions.length !== 1) return;
    versions.push({actor: '看護', count: 6});
    render();
  });
  showHistory.addEventListener('click', () => {
    if (!versions.length) return;
    history.hidden = !history.hidden;
    showHistory.setAttribute('aria-expanded', String(!history.hidden));
    showHistory.textContent = history.hidden ? '查看變更' : '收合變更';
  });
  restart.addEventListener('click', () => {
    versions.length = 0;
    history.hidden = true;
    showHistory.textContent = '查看變更';
    showHistory.setAttribute('aria-expanded', 'false');
    render();
    assign.focus();
  });
  render();
})();
