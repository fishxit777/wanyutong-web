(() => {
  'use strict';
  document.querySelectorAll('.wyt-aid .wyt-copy').forEach(button => {
    const sample = button.closest('.wyt-sample').querySelector('.wyt-text');
    const labels = button.querySelectorAll('span');
    const status = index => labels.forEach((label, i) => { label.hidden = i !== index; });
    let timer;
    button.hidden = false;
    button.addEventListener('click', async () => {
      clearTimeout(timer);
      try {
        await navigator.clipboard.writeText(sample.textContent);
        status(1);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(sample);
        const selected = window.getSelection();
        selected.removeAllRanges();
        selected.addRange(range);
        status(2);
      }
      timer = setTimeout(() => status(0), 2400);
    });
  });
  document.querySelectorAll('details.wyt-film').forEach(panel => {
    const clip = panel.querySelector('video');
    panel.addEventListener('toggle', () => {
      if (!panel.open) clip.pause();
    });
  });
})();
