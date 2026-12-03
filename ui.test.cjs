'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { deflateSync } = require('node:zlib');

const source = __dirname;
const html = fs.readFileSync(path.join(source, 'index.html'), 'utf8');

class MockElement {
  constructor(tagName, attributes = {}) {
    this.tagName = tagName.toUpperCase();
    this.attrs = new Map(Object.entries(attributes));
    this.children = [];
    this.handlers = new Map();
    this.stateHistory = [];
    this.dataset = new Proxy({}, { set: (record, name, value) => {
      if (name === 'state') this.stateHistory.push(value);
      record[name] = value;
      return true;
    } });
    for (const [name, value] of this.attrs) {
      if (name.startsWith('data-')) this.dataset[name.slice(5)] = value;
    }
    this.hidden = this.attrs.has('hidden');
    this.disabled = this.attrs.has('disabled');
    this.value = this.attrs.get('value') || '';
    this.type = this.attrs.get('type') || '';
    this.classes = new Set((this.attrs.get('class') || '').split(' ').filter(Boolean));
    this.classList = {
      add: (...names) => names.forEach(name => this.classes.add(name)),
      remove: (...names) => names.forEach(name => this.classes.delete(name)),
      toggle: (name, enabled = !this.classes.has(name)) => enabled ? this.classes.add(name) : this.classes.delete(name)
    };
    this._text = '';
    this.history = [];
    this.style = { setProperty() {}, removeProperty() {} };
  }

  get textContent() {
    return this._text + this.children.map(child => child instanceof MockElement ? child.textContent : String(child)).join('');
  }

  set textContent(value) {
    this._text = value;
    this.children = [];
    this.history.push(value);
  }

  append(...items) {
    this.children.push(...items);
  }

  replaceChildren(...items) {
    this.children = items;
    this._text = '';
  }

  setAttribute(name, value) {
    this.attrs.set(name, String(value));
  }

  getAttribute(name) {
    return this.attrs.get(name) ?? null;
  }

  removeAttribute(name) {
    this.attrs.delete(name);
  }

  querySelector(selector) {
    return this.children.find(node => node instanceof MockElement && node.classes.has(selector.slice(1))) || null;
  }

  querySelectorAll(selector) {
    const attr = selector.match(/\[([\w-]+)\]$/)?.[1];
    return this.children.filter(node => node instanceof MockElement && node.attrs.has(attr));
  }

  addEventListener(name, callback) {
    const callbacks = this.handlers.get(name) || [];
    callbacks.push(callback);
    this.handlers.set(name, callbacks);
  }

  async dispatch(name, details = {}) {
    const event = { type: name, target: this, currentTarget: this, preventDefault() {}, ...details };
    for (const callback of this.handlers.get(name) || []) await callback(event);
  }

  cloneNode() {
    const node = new MockElement(this.tagName, Object.fromEntries(this.attrs));
    node.textContent = this.textContent;
    return node;
  }

  focus() {}
}

function attributes(text) {
  return Object.fromEntries([...text.matchAll(/([a-z][\w-]*)(?:="([^"]*)"|='([^']*)')?/gi)]
    .map(([, key, quoted, single]) => [key, quoted ?? single ?? '']));
}

function setup({ hosted = false, workerFails = false, cryptoImpl = crypto, realTime = false } = {}) {
  const page = [...html.matchAll(/<([a-z][a-z0-9-]*)(\s[^<>]*)?>/gi)]
    .map(([, tag, attrs]) => new MockElement(tag, attributes(attrs || '')));
  const locate = expression => {
    if (expression.startsWith('#')) return page.find(node => node.attrs.get('id') === expression.slice(1));
    const dataName = /^\[([\w-]+)(?:="([^"]+)")?\]$/.exec(expression);
    if (!dataName) throw new Error('Unsupported DOM selector in test: ' + expression);
    const [, attr, value] = dataName;
    return page.find(node => value ? node.attrs.get(attr) === value : node.attrs.has(attr));
  };
  const lookup = expression => {
    const node = locate(expression);
    if (!node) throw new Error('HTML element missing: ' + expression);
    return node;
  };
  lookup('#empty').content = new MockElement('template-content');
  lookup('#empty').content.textContent = 'Explication des signaux';
  lookup('#form').elements = { mode: { value: 'sms' } };
  const stages = page.filter(node => node.attrs.has('data-stage'));
  for (const stage of stages) stage.append(new MockElement('span', { class: 'step-state' }));
  locate('#scan-steps')?.append(...stages);
  const document = {
    querySelector: lookup,
    getElementById: id => lookup('#' + id),
    querySelectorAll: expression => {
      if (expression === '#scan-steps li') return lookup('#scan-steps').children;
      const match = /\[([\w-]+)\]$/.exec(expression);
      if (!match) throw new Error('Unsupported DOM selector in test: ' + expression);
      return page.filter(node => node.attrs.has(match[1]));
    },
    createElement: tag => new MockElement(tag),
    createDocumentFragment: () => new MockElement('fragment'),
    body: new MockElement('body')
  };
  const bindings = {
    document, URL, TextDecoder, TextEncoder, crypto: cryptoImpl, console,
    performance, Blob, DecompressionStream, clearTimeout,
    setTimeout: realTime ? setTimeout : callback => setImmediate(callback),
    requestAnimationFrame: callback => setImmediate(callback),
    cancelAnimationFrame: clearImmediate,
    matchMedia: () => ({ matches: true }),
    performance,
    location: hosted
      ? { protocol: 'https:', href: 'https://example.org/scamcheck/index.html' }
      : { protocol: 'file:', href: 'file:///scamcheck/index.html' }
  };
  const workerRequests = [];
  if (hosted) {
    bindings.Worker = class {
      constructor(url) {
        this.events = new MockElement('worker');
        const workerSelf = new MockElement('worker-self');
        workerSelf.postMessage = data => this.events.dispatch('message', { data });
        const workerContext = vm.createContext({
          TextDecoder, URL, Blob, DecompressionStream, setTimeout, clearTimeout, self: workerSelf,
          importScripts: (...scripts) => scripts.forEach(script => vm.runInContext(
            fs.readFileSync(path.join(source, script), 'utf8'), workerContext, { filename: script }
          ))
        });
        vm.runInContext(fs.readFileSync(path.join(source, url), 'utf8'), workerContext, { filename: url });
        this.postMessage = data => {
          workerRequests.push(data.name);
          if (workerFails) return this.events.dispatch('error', { message: 'Test failure' });
          return workerSelf.dispatch('message', { data });
        };
      }

      addEventListener(...args) {
        this.events.addEventListener(...args);
      }

      terminate() {}
    };
  }
  const context = vm.createContext({ ...bindings, window: { ...bindings, confirm: () => true } });
  for (const [, file] of html.matchAll(/<script\b[^>]*\bsrc="\.\/([^"]+)"[^>]*>/gi)) {
    if (file === 'install.js') continue;
    vm.runInContext(fs.readFileSync(path.join(source, file.split('?')[0]), 'utf8'), context, { filename: file });
  }
  return Object.assign(lookup, { workerRequests });
}

test('la page initialise Documents et fichiers et le contrôle de sélection natif', () => {
  const get = setup();
  assert.equal(get('[data-tool="files"]').getAttribute('aria-pressed'), 'true');
  assert.equal(get('[data-tool="message"]').getAttribute('aria-pressed'), 'false');
  assert.equal(get('#file-panel').hidden, false);
  assert.equal(get('#form').hidden, true);
  assert.equal(get('#file-input').type, 'file');
  assert.equal(get('#file-input').hidden, false);
  assert.equal(get('#file-input').disabled, false);
  assert.ok(get('#file-input').attrs.has('multiple'));
  assert.match(html, /<label for="file-input">Sélectionner vos fichiers<\/label>/u);
  assert.doesNotMatch(html, /id="drop-hint"/u);
  assert.match(fs.readFileSync(path.join(source, 'styles.css'), 'utf8'), /#file-input:focus-visible \+ label/u);
});

test('la sélection peut lancer l’analyse et produit des signaux', async () => {
  const get = setup();
  const picker = get('#file-input');
  const reports = get('#result');
  const start = get('#scan-files');
  const status = get('#scan-stage');
  picker.files = [new File(['Bonjour'], 'exemple.txt')];
  await picker.dispatch('change');
  assert.match(get('#queue').textContent, /exemple\.txt/u);
  if (!start.disabled) await start.dispatch('click');
  assert.match(reports.textContent, /exemple\.txt/u);
  assert.match(reports.textContent, /Aucun signal détecté|Aucun indice repéré/u);
  assert.ok(status.history.length >= 2, 'Deux états de progression au minimum');
  const stages = get('#scan-steps').children;
  assert.deepEqual(stages.map(stage => stage.dataset.stage), ['read', 'inspect', 'hash', 'report']);
  for (const stage of stages) {
    assert.ok(stage.stateHistory.includes('active'), stage.dataset.stage + ' devient active');
    assert.ok(stage.stateHistory.includes('done'), stage.dataset.stage + ' se termine');
  }
  assert.equal(picker.disabled, false);
});

test('le dépôt et la remise à zéro mettent à jour la sélection', async () => {
  const get = setup();
  await get('#drop').dispatch('drop', { dataTransfer: { files: [new File(['Bonjour'], 'depot.txt')] } });
  assert.match(get('#queue').textContent, /depot\.txt/u);
  await get('#reset-files').dispatch('click');
  assert.equal(get('#queue').textContent, '');
  assert.equal(get('#scan-files').disabled, true);
});

test('l’onglet URL reste accessible depuis la page fichiers', async () => {
  const get = setup();
  const tab = get('[data-tool="message"]');
  await tab.dispatch('click');
  assert.equal(tab.getAttribute('aria-pressed'), 'true');
  assert.equal(get('#file-panel').hidden, true);
  assert.equal(get('#form').hidden, false);
  get('#form').elements.mode.value = 'url';
  get('#entry').value = 'https://example.org';
  await get('#form').dispatch('submit');
  assert.match(get('#result').textContent, /Adresse IP/u);
});


test('l’option HTTPS utilise le worker local pour analyser un document', async () => {
  const get = setup({ hosted: true });
  const picker = get('#file-input');
  picker.files = [new File(['%PDF-1.6\n/JavaScript'], 'exemple.pdf')];
  await picker.dispatch('change');
  await get('#scan-files').dispatch('click');
  assert.deepEqual(get.workerRequests, ['exemple.pdf']);
  assert.match(get('#result').textContent, /Forte prudence/u);
  assert.match(get('#result').textContent, /SHA-256 : [a-f0-9]{64}/u);
});

test('la lecture d’un fichier ignoré ne s’exécute pas et ses étapes restent non effectuées', async () => {
  const get = setup();
  const picker = get('#file-input');
  let reads = 0;
  picker.files = [{
    name: 'grand.txt',
    size: 33 * 1024 * 1024,
    async arrayBuffer() { reads++; return new ArrayBuffer(0); }
  }];
  await picker.dispatch('change');
  await get('#scan-files').dispatch('click');
  assert.equal(reads, 0);
  assert.match(get('#result').textContent, /Analyse ignorée/u);
  assert.ok(get('#scan-steps').children.every(step => step.dataset.state === 'skipped'));
});

test('l’échec du worker conserve le rapport en repassant à l’analyse directe', async () => {
  const get = setup({ hosted: true, workerFails: true });
  const picker = get('#file-input');
  picker.files = [new File(['bonjour'], 'repli.txt')];
  await picker.dispatch('change');
  await get('#scan-files').dispatch('click');
  assert.deepEqual(get.workerRequests, ['repli.txt']);
  assert.match(get('#result').textContent, /Aucun indice repéré/u);
  assert.equal(picker.disabled, false);
});

test('la panne du calcul d’empreinte préserve les signaux et l’indique à l’étape concernée', async () => {
  const get = setup({ cryptoImpl: { subtle: { async digest() { throw new Error('test'); } } } });
  const picker = get('#file-input');
  picker.files = [new File(['bonjour'], 'empreinte.txt')];
  await picker.dispatch('change');
  await get('#scan-files').dispatch('click');
  assert.match(get('#result').textContent, /Aucun indice repéré/u);
  assert.match(get('#result').textContent, /Empreinte SHA-256 indisponible/u);
  assert.equal(get('[data-stage="hash"]').dataset.state, 'failed');
  assert.equal(get('[data-stage="report"]').dataset.state, 'done');
});

test('le rapport reste indisponible pendant les cinq secondes minimales', async () => {
  const get = setup({ realTime: true });
  const picker = get('#file-input');
  picker.files = [new File(['Analyse locale'], 'exemple.txt')];
  await picker.dispatch('change');
  const started = performance.now();
  const scan = get('#scan-files').dispatch('click');
  assert.equal(get('#scan-progress').dataset.running, 'true');
  await scan;
  assert.ok(performance.now() - started >= 5000);
  assert.match(get('#result').textContent, /exemple\.txt/u);
});

test('un signal dans un flux compressé atteint le rapport de l’utilisateur', async () => {
  const get = setup({ hosted: true });
  const picker = get('#file-input');
  const stream = deflateSync('<< /JS (exemple fictif) >>');
  picker.files = [new File([
    '%PDF-1.6\n1 0 obj\n<< /Length ' + stream.length + ' /Filter /FlateDecode >>\nstream\n',
    stream,
    '\nendstream\nendobj\n%%EOF'
  ], 'compresse.pdf')];
  await picker.dispatch('change');
  await get('#scan-files').dispatch('click');
  const message = get('#result').textContent;
  assert.match(message, /Flux PDF décompressés et examinés : 1/u);
  assert.match(message, /Forte prudence/u);
  assert.match(message, /Contrôles sans objet pour ce fichier/u);
});

test('un ZIP contient un rapport pour chaque fichier et pour le ZIP imbriqué', async () => {
  const get = setup({ hosted: true });
  const picker = get('#file-input');
  // Archive Deflate contenant notes.txt et interne.zip, lui-même contenant page.html.
  const archive = Buffer.from('UEsDBBQAAAAIAH2Gg11OrAI6ZwAAAJQAAAALAAAAaW50ZXJuZS56aXAL8GZmEWFgYOBgqG1rjjV2uxqiwMDAoMzAwMDJwMBQkJieqpdRkpuzWdNP75SOxsbL14M8Tq/R0NT1CtXw1NULvHBp+8V2L0aGAG9GJhEG3AahArixAd6sbCABRgZGBnMGBgZ3sDwAUEsDBBQAAAAIAH2Gg13FaYMkEQAAAA8AAAAJAAAAbm90ZXMudHh0c8kvLs5MLVJIrUjNLchJBQBQSwECFAAUAAAACAB9hoNdTqwCOmcAAACUAAAACwAAAAAAAAAAAAAAAAAAAAAAaW50ZXJuZS56aXBQSwECFAAUAAAACAB9hoNdxWmDJBEAAAAPAAAACQAAAAAAAAAAAAAAAACQAAAAbm90ZXMudHh0UEsFBgAAAAACAAIAcAAAAMgAAAAAAA==', 'base64');
  picker.files = [new File([archive], 'dossier.zip')];
  await picker.dispatch('change');
  await get('#scan-files').dispatch('click');
  const message = get('#result').textContent;
  assert.match(message, /Entrées ouvertes : 2\/2/u);
  assert.match(message, /notes\.txt/u);
  assert.match(message, /interne\.zip/u);
  assert.match(message, /page\.html/u);
  assert.match(message, /Contenu web actif/u);
  assert.doesNotMatch(message, /Non vérifié/u);
});
