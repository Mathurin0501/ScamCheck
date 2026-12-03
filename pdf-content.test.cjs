'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { deflateSync } = require('node:zlib');
const { inspect } = require('./pdf-content.js');

function pdfStream(content, options = {}) {
  const { filter = '/FlateDecode', length = content.length, suffix = '', extra = '' } = options;
  return Buffer.concat([
    Buffer.from('%PDF-1.6\n1 0 obj\n<< /Type /ObjStm /Length ' + length + ' /Filter ' + filter + ' ' + extra + ' >>\nstream\n'),
    content,
    Buffer.from('\nendstream\nendobj\n' + suffix + '\n%%EOF\n')
  ]);
}

test('la décompression PDF est sans objet pour un autre format', async () => {
  assert.equal(await inspect(Buffer.from('Bonjour')), null);
});

test('la lecture d’un PDF sans flux distingue les contrôles effectués', async () => {
  assert.deepEqual(await inspect(Buffer.from('%PDF-1.6\n%%EOF\n')), {
    expanded: 0, limited: false, findings: [], limitations: []
  });
});

test('un marqueur d’action est retrouvé dans un flux PDF Flate', async () => {
  const data = pdfStream(deflateSync('Document de test << /S /Java#53cript >>'));
  const report = await inspect(data);
  assert.equal(report.expanded, 1);
  assert.equal(report.limited, false);
  assert.equal(report.findings[0].title, 'Action dans un flux PDF décodé');
  assert.equal(report.findings[0].strong, true);
});

test('un marqueur de contenu intégré est retrouvé avec un filtre en tableau', async () => {
  const data = pdfStream(deflateSync('<< /Type /EmbeddedFile >>'), {
    filter: '[/FlateDecode]', extra: '/DecodeParms << /Predictor 1 >>'
  });
  const report = await inspect(data);
  assert.equal(report.expanded, 1);
  assert.equal(report.limited, false);
  assert.equal(report.findings[0].title, 'Contenu intégré dans un flux PDF décodé');
});

test('la limite de flux PDF décompressé est appliquée et visible', async () => {
  const data = pdfStream(deflateSync(Buffer.alloc(2 * 1024 * 1024 + 128, 'a')));
  const report = await inspect(data);
  assert.equal(report.expanded, 0);
  assert.equal(report.limited, true);
  assert.match(report.limitations.join(' '), /trop volumineux/);
});

test('un filtre inconnu ou multiple laisse une couverture partielle', async () => {
  for (const filter of ['/AutreFiltre', '[/ASCII85Decode /FlateDecode]']) {
    const report = await inspect(pdfStream(Buffer.from('test'), { filter }));
    assert.equal(report.expanded, 0);
    assert.equal(report.limited, true);
    assert.match(report.limitations.join(' '), /filtre/);
  }
});

test('un document signalé chiffré ne décompresse pas ses flux', async () => {
  const data = pdfStream(deflateSync('<< /S /JavaScript >>'), { suffix: 'trailer\n<< /Encrypt 9 0 R >>' });
  const report = await inspect(data);
  assert.equal(report.expanded, 0);
  assert.equal(report.limited, true);
  assert.deepEqual(report.findings, []);
});

test('une longueur indirecte récupérée reste signalée comme non confirmée', async () => {
  const data = pdfStream(deflateSync('test'), { length: '9 0 R' });
  const report = await inspect(data);
  assert.equal(report.expanded, 1);
  assert.equal(report.limited, true);
  assert.match(report.limitations.join(' '), /longueur/);
});

test('un flux externe est signalé sans être consulté', async () => {
  const data = pdfStream(Buffer.alloc(0), { extra: '/F (exemple.pdf)' });
  const report = await inspect(data);
  assert.equal(report.expanded, 0);
  assert.equal(report.limited, true);
  assert.equal(report.findings[0].title, 'Flux PDF externe');
});
