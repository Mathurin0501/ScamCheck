'use strict';

const form = document.querySelector('#form');
const input = document.querySelector('#entry');
const label = document.querySelector('#entry-label');
const result = document.querySelector('#result');
const empty = document.querySelector('#empty');
const clear = document.querySelector('#clear');
const modes = {
  sms: ['Texte du SMS', 'Collez votre SMS ici…', 'Urgent ! Payez vos frais de livraison sous 2 heures : http://livraison.example'],
  email: ['Texte de l’e-mail', 'Collez l’objet et le texte de l’e-mail…', 'Objet : Compte suspendu\nPour rétablir votre accès, communiquez votre mot de passe.'],
  url: ['Adresse web', 'https://exemple.fr', 'http://banque.example@verification.example']
};
const labels = {
  aucun: 'Aucun signal détecté',
  attention: 'Vérification conseillée',
  prudence: 'Forte prudence'
};
let previousMode = 'sms';

function mode() {
  return form.elements.mode.value;
}

function resetResult() {
  result.replaceChildren(empty.content.cloneNode(true));
  clear.hidden = input.value.length === 0;
}

function element(tag, value) {
  const node = document.createElement(tag);
  node.textContent = value;
  return node;
}

function renderChecks(report) {
  const panel = document.createElement('div');
  panel.append(element('p', 'Vert : contrôle effectué, sans indice repéré pour cette règle.'));
  const list = document.createElement('ul');
  list.className = 'checklist';
  const excluded = [];
  for (const check of report.checks) {
    const item = document.createElement('li');
    const findings = report.findings.filter(finding => check.signals.includes(finding.title));
    if (check.applicable === false && !findings.length) {
      excluded.push(element('li', check.label));
      continue;
    }
    const status = findings.length ? 'Signal repéré' : check.partial ? 'Analyse partielle' :
      check.checked ? 'Aucun indice repéré' : 'Couverture limitée';
    item.className = findings.length || check.partial ? 'flagged' : check.checked ? 'passed' : 'unchecked';
    item.append(element('strong', check.label), element('span', status));
    for (const finding of findings) item.append(element('p', finding.detail));
    if (check.note) item.append(element('p', check.note));
    list.append(item);
  }
  panel.append(list);
  if (excluded.length) {
    const details = document.createElement('details');
    const inapplicable = document.createElement('ul');
    inapplicable.append(...excluded);
    details.append(element('summary', 'Contrôles sans objet pour ce fichier (' + excluded.length + ')'), inapplicable);
    panel.append(details);
  }
  return panel;
}

form.addEventListener('change', event => {
  if (event.target.name !== 'mode') return;
  const next = mode();
  if (input.value === modes[previousMode][2]) input.value = '';
  label.textContent = modes[next][0];
  input.placeholder = modes[next][1];
  previousMode = next;
  resetResult();
});
input.addEventListener('input', resetResult);

document.querySelector('#example').addEventListener('click', () => {
  if (input.value.trim() && input.value !== modes[mode()][2] &&
      !window.confirm('Remplacer le contenu actuel par un exemple fictif ?')) return;
  input.value = modes[mode()][2];
  resetResult();
  input.focus();
});
clear.addEventListener('click', () => {
  input.value = '';
  resetResult();
  input.focus();
});
form.addEventListener('submit', event => {
  event.preventDefault();
  const report = ScamCheck.analyze(input.value, mode());
  if (report.error) {
    result.replaceChildren(element('p', report.error));
    input.focus();
    return;
  }
  const status = element('p', labels[report.level]);
  status.classList.add('level', report.level);
  result.replaceChildren(status);
  result.append(renderChecks(report));
  result.append(element('p', report.level === 'aucun'
    ? 'Une arnaque peut passer inaperçue. Vérifiez toute demande inattendue.'
    : 'Ces indices peuvent aussi apparaître dans un contenu légitime. Vérifiez la demande par un canal officiel.'));
});

input.value = '';
resetResult();
document.querySelector('#analyse').disabled = false;
