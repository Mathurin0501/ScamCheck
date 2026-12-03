'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = file => fs.readFileSync(path.join(__dirname, file), 'utf8');
const readBytes = file => fs.readFileSync(path.join(__dirname, file));
const site = new URL('https://example.github.io/scamcheck/');
const html = read('index.html');

class MockTarget {
  constructor() {
    this.listeners = new Map();
    this.hidden = false;
    this.open = false;
    this.disabled = false;
    this.textContent = '';
  }

  addEventListener(name, callback) {
    this.listeners.set(name, callback);
  }

  async send(name, event = {}) {
    return this.listeners.get(name)?.(event);
  }

  setAttribute(name) {
    this[name] = true;
  }

  removeAttribute(name) {
    this[name] = false;
  }

  querySelector() { return null; }

  focus() {}
}

function mockInstall({ standalone = false, https = true } = {}) {
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, new MockTarget());
    return elements.get(id);
  };
  const button = element('install-app');
  const help = element('install-help');
  const location = new URL(https ? site.href : 'file:///site/index.html');
  const window = new MockTarget();
  const registered = [];
  const navigator = { serviceWorker: {
    async register(file) { registered.push(new URL(file, site).href); }
  } };
  const document = { getElementById: element, querySelector: selector => element(selector.slice(1)) };
  const matchMedia = query => ({ matches: standalone && query.includes('standalone') });
  const globals = { document, navigator, location, matchMedia, isSecureContext: https, URL };
  Object.assign(window, globals);
  vm.runInNewContext(read('install.js'), { ...globals, window, self: window }, { filename: 'install.js' });
  return { button, help, window, registered };
}

test('la page relie le manifeste et place les commandes d’installation en bas', () => {
  assert.match(html, /<link\b(?=[^>]*\brel="manifest")(?=[^>]*\bhref="\.\/manifest\.webmanifest")[^>]*>/u);
  assert.match(html, /<script\b[^>]*\bsrc="\.\/install\.js(?:\?[^"]*)?"/u);
  const end = html.slice(html.lastIndexOf('id="report-title"'));
  assert.match(end, /<button\b[^>]*\bid="install-app"[^>]*>[\s\S]*?Installer ScamCheck/u);
  assert.match(end, /<details\b[^>]*\bid="install-help"/u);
});

test('le manifeste reste dans le sous-dossier GitHub Pages et livre deux icônes PNG', () => {
  const manifestUrl = new URL('manifest.webmanifest', site);
  const manifest = JSON.parse(read('manifest.webmanifest'));
  assert.equal(new URL(manifest.scope, manifestUrl).href, site.href);
  assert.ok([site.href, new URL('index.html', site).href].includes(new URL(manifest.start_url, manifestUrl).href));
  assert.equal(manifest.display, 'standalone');
  assert.match(manifest.name, /ScamCheck/u);
  for (const size of [192, 512]) {
    const icon = manifest.icons.find(item => item.sizes.split(' ').includes(size + 'x' + size));
    assert.ok(icon, 'Icône manquante ' + size);
    const iconUrl = new URL(icon.src, manifestUrl);
    assert.ok(iconUrl.href.startsWith(site.href), 'L’icône doit rester dans le sous-dossier du site');
    const data = readBytes(iconUrl.pathname.slice(site.pathname.length));
    assert.equal(data.subarray(1, 4).toString(), 'PNG');
    assert.equal(data.subarray(12, 16).toString(), 'IHDR');
    assert.equal(data.readUInt32BE(16), size);
    assert.equal(data.readUInt32BE(20), size);
  }
});

test('le bouton de bas de page ouvre les instructions si la boîte native est indisponible', async () => {
  const { button, help, registered } = mockInstall({ https: false });
  await button.send('click');
  assert.equal(help.open, true);
  assert.deepEqual(registered, []);
});

test('le bouton de bas de page déclenche une proposition native une seule fois', async () => {
  const { button, window } = mockInstall();
  let prevented = false;
  let prompts = 0;
  const selection = { outcome: 'dismissed', platform: 'web' };
  await window.send('beforeinstallprompt', {
    preventDefault() { prevented = true; },
    async prompt() { prompts++; return selection; },
    userChoice: Promise.resolve(selection)
  });
  assert.equal(prevented, true);
  await button.send('click');
  await button.send('click');
  assert.equal(prompts, 1);
});

test('la confirmation d’installation masque le bouton et le lancement autonome affiche son état', async () => {
  const active = mockInstall();
  assert.deepEqual(active.registered, [new URL('sw.js', site).href]);
  assert.equal(active.button.hidden, false);
  await active.window.send('appinstalled');
  assert.equal(active.button.hidden, true);
  assert.equal(active.help.hidden, true);
  assert.equal(mockInstall({ standalone: true }).button.hidden, true);
});

function mockWorker() {
  const handlers = new Map();
  const assets = new Map();
  const requests = [];
  const keyFor = request => new URL(typeof request === 'string' ? request : request.url, site).href;
  const cache = {
    async addAll(items) {
      for (const item of items) {
        const key = keyFor(item);
        assets.set(key, new Response('asset ' + key));
      }
    },
    async match(request) { return assets.get(keyFor(request)); },
    async put(request, response) { assets.set(keyFor(request), response); }
  };
  const self = {
    location: new URL('sw.js', site),
    registration: { scope: site.href },
    clients: { async claim() {} },
    async skipWaiting() {},
    addEventListener: (name, callback) => handlers.set(name, callback)
  };
  const caches = {
    async open() { return cache; },
    async keys() { return []; },
    async delete() { return false; },
    match: cache.match
  };
  const fetch = async request => { requests.push(keyFor(request)); throw new Error('Offline'); };
  vm.runInNewContext(read('sw.js'), {
    self, location: self.location, caches, fetch, Request, Response, URL
  }, { filename: 'sw.js' });
  const fire = (name, request) => {
    let promised;
    const event = {
      request,
      waitUntil(result) { promised = result; },
      respondWith(result) { promised = result; }
    };
    handlers.get(name)?.(event);
    return promised;
  };
  return { fire, requests, assets };
}

test('le cache hors ligne se limite à l’application et ne capture pas une analyse', async () => {
  const { fire, assets } = mockWorker();
  await fire('install');
  assert.ok(assets.has(new URL('index.html', site).href));
  assert.ok(assets.has(new URL('file-worker.js', site).href));
  for (const url of assets.keys()) {
    assert.ok(url.startsWith(site.href));
    assert.ok(readBytes(new URL(url).pathname.slice(site.pathname.length)).length);
  }
  const result = await fire('fetch', { method: 'GET', mode: 'navigate', url: site.href });
  assert.ok(result?.ok);
  assert.equal(fire('fetch', { method: 'POST', url: new URL('index.html', site).href }), undefined);
  assert.equal(fire('fetch', { method: 'GET', url: 'https://other.invalid/example.txt' }), undefined);
});
