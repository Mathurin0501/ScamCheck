'use strict';

{
  const picker = document.querySelector('#file-input');
  const zone = document.querySelector('#drop');
  const queue = document.querySelector('#queue');
  const start = document.querySelector('#scan-files');
  const reset = document.querySelector('#reset-files');
  const progress = document.querySelector('#scan-progress');
  const stage = document.querySelector('#scan-stage');
  const meter = document.querySelector('#scan-meter');
  const steps = [...document.querySelectorAll('#scan-steps li')];
  const tabs = document.querySelectorAll('[data-tool]');
  let files = [];
  let running = false;
  let worker;
  let finishInspection;

  // A static HTTPS deployment can move the byte inspection off the UI thread.
  // Local file copies use the same engine directly.
  if (/^https?:$/.test(location.protocol) && typeof Worker === 'function') {
    try {
      worker = new Worker('./file-worker.js');
      worker.addEventListener('message', event => finishInspection?.(event.data));
      worker.addEventListener('error', () => {
        worker?.terminate();
        worker = undefined;
        finishInspection?.(null);
      });
    } catch {
      worker = undefined;
    }
  }

  async function inspect(data, name) {
    if (worker) {
      const report = await new Promise(resolve => {
        finishInspection = resolve;
        try {
          worker.postMessage({ bytes: data, name });
        } catch {
          resolve(null);
        }
      });
      finishInspection = undefined;
      if (report) return report;
    }
    return FileScan.inspect(new Uint8Array(data), name);
  }

  function clearReport() {
    progress.hidden = true;
    result.replaceChildren(empty.content.cloneNode(true));
  }

  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      if (running || tab.getAttribute('aria-pressed') === 'true') return;
      for (const item of tabs) item.setAttribute('aria-pressed', String(item === tab));
      document.querySelector('#form').hidden = tab.dataset.tool === 'files';
      document.querySelector('#file-panel').hidden = tab.dataset.tool !== 'files';
      clearReport();
    });
  }

  function select(selection) {
    if (running || !selection.length) return;
    files = [...selection].slice(0, 5);
    const list = document.createElement('ul');
    for (const file of files) list.append(element('li', file.name));
    queue.replaceChildren(list);
    if (selection.length > files.length) queue.append(element('p', 'Seuls les cinq premiers seront analysés.'));
    start.disabled = false;
    reset.disabled = false;
    clearReport();
  }

  picker.addEventListener('change', () => select(picker.files));
  zone.addEventListener('dragover', event => {
    event.preventDefault();
    if (!running) zone.classList.add('over');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', event => {
    event.preventDefault();
    zone.classList.remove('over');
    if (running || !event.dataTransfer.files.length) return;
    picker.value = '';
    select(event.dataTransfer.files);
  });
  reset.addEventListener('click', () => {
    files = [];
    picker.value = '';
    queue.replaceChildren();
    start.disabled = true;
    reset.disabled = true;
    clearReport();
    picker.focus();
  });

  function renderArchive(archive) {
    const section = document.createElement('section');
    section.className = 'archive-report';
    section.append(element('h4', 'Fichiers dans cette archive'));
    if (!archive.items.length) {
      section.append(element('p', archive.limited ? 'Le détail des entrées est indisponible.' : 'Cette archive ne contient aucun fichier.'));
      return section;
    }

    const list = document.createElement('ul');
    list.className = 'archive-entries';
    for (const entry of archive.items) {
      const row = document.createElement('li');
      const details = document.createElement('details');
      const summary = element('summary', entry.name);
      const findings = [...new Map([...(entry.findings || []), ...(entry.report?.findings || [])]
        .map(finding => [finding.title, finding])).values()];
      const limited = entry.state !== 'scanned' || !entry.report || entry.report.partial;
      const status = findings.length ? 'Signal repéré' : limited ? 'Couverture limitée' : 'Aucun indice repéré';
      const badge = element('span', status);
      badge.className = findings.length ? 'entry-flagged' : limited ? 'entry-limited' : 'entry-passed';
      summary.append(badge);
      details.append(summary);
      if (entry.reason) details.append(element('p', entry.reason));
      if (entry.state === 'scanned' && !entry.report && !entry.reason) {
        details.append(element('p', 'Contrôle d’intégrité et aperçu du contenu effectués. Limite d’inspection approfondie atteinte.'));
      }
      if (entry.report?.scopeNote) details.append(element('p', entry.report.scopeNote));
      if (entry.report) details.append(element('p', entry.report.coverage));
      if (findings.length) {
        const signals = document.createElement('ul');
        for (const finding of findings) {
          const line = document.createElement('li');
          line.append(element('strong', finding.title + ' — '), finding.detail);
          signals.append(line);
        }
        details.append(signals);
      }
      if (entry.report?.archive) details.append(renderArchive(entry.report.archive));
      row.append(details);
      list.append(row);
    }
    section.append(list);
    return section;
  }

  const stepText = {
    pending: 'En attente',
    active: 'En cours',
    done: 'Terminé',
    skipped: 'Non effectué',
    failed: 'Interrompu'
  };

  function setStep(step, state) {
    step.dataset.state = state;
    step.querySelector('.step-state').textContent = stepText[state];
    if (state !== 'active' && state !== 'pending') meter.value++;
  }

  const stageMilestones = [900, 2850, 3900, 5000];

  function waitUntil(deadline) {
    const remaining = Math.ceil(deadline - performance.now());
    if (remaining > 0) return new Promise(resolve => setTimeout(resolve, remaining));
  }

  async function runStep(index, operation, startedAt) {
    const step = steps[index];
    setStep(step, 'active');
    const display = waitUntil(startedAt + stageMilestones[index]);
    await new Promise(resolve => setTimeout(resolve, 16));
    try {
      const value = await operation();
      await display;
      setStep(step, 'done');
      return value;
    } catch (error) {
      setStep(step, 'failed');
      throw error;
    }
  }

  function skipRemaining() {
    for (const step of steps) {
      if (step.dataset.state === 'pending') setStep(step, 'skipped');
    }
  }

  start.addEventListener('click', async () => {
    if (!files.length || running) return;
    running = true;
    start.disabled = reset.disabled = picker.disabled = true;
    for (const tab of tabs) tab.disabled = true;
    progress.hidden = false;
    progress.dataset.running = 'true';
    meter.max = files.length * steps.length;
    meter.value = 0;
    result.replaceChildren();
    const reports = document.createDocumentFragment();
    let completed = 0;
    try {
      for (const [index, file] of files.entries()) {
        for (const step of steps) setStep(step, 'pending');
        stage.textContent = 'Fichier ' + (index + 1) + '/' + files.length + ' · ' + file.name;
        reports.append(element('h3', file.name));
        if (file.size > FileCheck.maxBytes) {
          reports.append(element('p', 'Analyse ignorée : le fichier dépasse 32 Mio.'));
          skipRemaining();
          continue;
        }
        const startedAt = performance.now();
        try {
          const data = await runStep(0, () => file.arrayBuffer(), startedAt);
          const report = await runStep(1, () => inspect(data, file.name), startedAt);
          let fingerprint;
          if (globalThis.crypto?.subtle) {
            try {
              fingerprint = await runStep(2, async () => {
                const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
                return [...hash].map(byte => byte.toString(16).padStart(2, '0')).join('');
              }, startedAt);
            } catch {
              // The completed static inspection still produces a report.
            }
          } else {
            setStep(steps[2], 'skipped');
          }
          await runStep(3, () => {
            const status = element('p', labels[report.level]);
            status.classList.add('level', report.level);
            reports.append(status, element('p', report.coverage), renderChecks(report));
            if (report.archive) reports.append(renderArchive(report.archive));
            reports.append(element('p', fingerprint ? 'SHA-256 : ' + fingerprint : 'Empreinte SHA-256 indisponible.'));
          }, startedAt);
          completed++;
        } catch {
          skipRemaining();
          await waitUntil(startedAt + stageMilestones.at(-1));
          reports.append(element('p', 'Le navigateur n’a pas pu terminer le contrôle de ce fichier.'));
        }
      }
      result.replaceChildren(reports, element('p', 'Un fichier peut être malveillant sans déclencher ces règles. En cas de doute, contrôlez-le avec un antivirus à jour.'));
    } finally {
      running = false;
      start.disabled = reset.disabled = picker.disabled = false;
      for (const tab of tabs) tab.disabled = false;
      progress.dataset.running = 'false';
      stage.textContent = completed + '/' + files.length + ' fichiers analysés · étapes du dernier fichier';
    }
  });
}
