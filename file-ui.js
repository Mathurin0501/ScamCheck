'use strict';

{
  const picker = document.querySelector('#file-input');
  const zone = document.querySelector('#drop');
  const queue = document.querySelector('#queue');
  const start = document.querySelector('#scan-files');
  const reset = document.querySelector('#reset-files');
  const progress = document.querySelector('#scan-progress');
  const stage = document.querySelector('#scan-stage');
  const tabs = document.querySelectorAll('[data-tool]');
  let files = [];
  let running = false;

  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      if (running) return;
      for (const item of tabs) item.setAttribute('aria-pressed', String(item === tab));
      document.querySelector('#form').hidden = tab.dataset.tool === 'files';
      document.querySelector('#file-panel').hidden = tab.dataset.tool !== 'files';
      result.replaceChildren(empty.content.cloneNode(true));
    });
  }

  function select(selection) {
    if (running || !selection.length) return;
    files = [...selection].slice(0, 5);
    queue.textContent = files.map(file => file.name).join(' · ');
    if (selection.length > files.length) queue.append(' — seuls les cinq premiers seront analysés.');
    start.disabled = false;
    reset.disabled = false;
    result.replaceChildren(empty.content.cloneNode(true));
  }
  picker.addEventListener('change', () => select(picker.files));
  zone.addEventListener('dragover', event => { event.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', event => {
    event.preventDefault();
    zone.classList.remove('over');
    select(event.dataTransfer.files);
  });
  reset.addEventListener('click', () => {
    files = [];
    picker.value = '';
    queue.textContent = '';
    start.disabled = true;
    reset.disabled = true;
    result.replaceChildren(empty.content.cloneNode(true));
  });

  start.addEventListener('click', async () => {
    if (!files.length || running) return;
    running = true;
    start.disabled = reset.disabled = picker.disabled = true;
    for (const tab of tabs) tab.disabled = true;
    progress.hidden = false;
    result.replaceChildren();
    const reports = document.createDocumentFragment();
    const update = async message => {
      stage.textContent = message;
      await new Promise(resolve => setTimeout(resolve, 210));
    };
    try {
      for (const [index, file] of files.entries()) {
        const heading = element('h3', file.name);
        reports.append(heading);
        if (file.size > FileCheck.maxBytes) {
          reports.append(element('p', 'Analyse ignorée : le fichier dépasse 32 Mio.'));
          continue;
        }
        try {
          await update('Lecture locale · ' + (index + 1) + '/' + files.length);
          const data = await file.arrayBuffer();
          await update('Contrôle statique du format et des indices');
          const report = FileCheck.inspect(new Uint8Array(data), file.name);
          const status = element('p', labels[report.level]);
          status.classList.add('level', report.level);
          reports.append(status, element('p', report.coverage));
          if (report.findings.length) {
            const list = document.createElement('ul');
            for (const finding of report.findings) {
              list.append(element('li', finding.title + ' — ' + finding.detail));
            }
            reports.append(list);
          }
          if (globalThis.crypto?.subtle) {
            const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
            const fingerprint = [...hash].map(byte => byte.toString(16).padStart(2, '0')).join('');
            reports.append(element('p', 'SHA-256 : ' + fingerprint));
          }
        } catch {
          reports.append(element('p', 'Le navigateur n’a pas pu terminer le contrôle de ce fichier.'));
        }
      }
      result.replaceChildren(reports, element('p', 'Un fichier peut être malveillant sans déclencher ces règles. En cas de doute, contrôlez-le avec un antivirus à jour.'));
    } finally {
      running = false;
      start.disabled = reset.disabled = picker.disabled = false;
      for (const tab of tabs) tab.disabled = false;
      progress.hidden = true;
    }
  });
}
