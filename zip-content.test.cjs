'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { crc32, deflateRawSync } = require('node:zlib');
const { inspect } = require('./zip-content.js');

function archive(parts) {
  const localRecords = [];
  const directoryRecords = [];
  let offset = 0;
  for (const { name, contents, method = 8, flag = 0, wrongChecksum = false } of parts) {
    const encodedName = Buffer.from(name);
    const data = Buffer.from(contents);
    const payload = method === 8 ? deflateRawSync(data) : data;
    const crc = (crc32(data) ^ Number(wrongChecksum)) >>> 0;
    const local = Buffer.alloc(30 + encodedName.length);
    local.writeUInt32LE(0x04034b50);
    local.writeUInt16LE(flag, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(encodedName.length, 26);
    encodedName.copy(local, 30);
    localRecords.push(local, payload);

    const central = Buffer.alloc(46 + encodedName.length);
    central.writeUInt32LE(0x02014b50);
    central.writeUInt16LE(flag, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(encodedName.length, 28);
    central.writeUInt32LE(offset, 42);
    encodedName.copy(central, 46);
    directoryRecords.push(central);
    offset += local.length + payload.length;
  }
  const directory = Buffer.concat(directoryRecords);
  const footer = Buffer.alloc(22);
  footer.writeUInt32LE(0x06054b50);
  footer.writeUInt16LE(parts.length, 8);
  footer.writeUInt16LE(parts.length, 10);
  footer.writeUInt32LE(directory.length, 12);
  footer.writeUInt32LE(offset, 16);
  return Buffer.concat([...localRecords, directory, footer]);
}

test('reconnaît les contenus hors ZIP et les ZIP vides', async () => {
  assert.equal(await inspect(Buffer.from('bonjour')), null);
  assert.deepEqual(await inspect(archive([])), {
    expanded: 0, inspected: 0, entries: 0, limited: false, findings: []
  });
});

test('examine une entrée Deflate et une entrée stockée', async () => {
  const result = await inspect(archive([
    { name: 'texte.txt', contents: 'bonjour' },
    { name: 'notes.txt', contents: 'bonjour', method: 0 }
  ]));
  assert.deepEqual(result, { expanded: 1, inspected: 2, entries: 2, limited: false, findings: [] });
});

test('signale un en-tête de programme présent dans une entrée compressée', async () => {
  const result = await inspect(archive([{ name: 'image.png', contents: [77, 90] }]));
  assert.equal(result.expanded, 1);
  assert.ok(result.findings.some(finding => finding.title === 'Programme dans une entrée ZIP' && finding.strong));
});

test('examine les relations Office sans suivre leur adresse', async () => {
  const result = await inspect(archive([{
    name: 'word/_rels/document.xml.rels',
    contents: "<Relationships><Relationship Type='urn:office/attachedTemplate' Target='https://example.invalid/template.dotm' TargetMode='External'/></Relationships>"
  }]));
  assert.ok(result.findings.some(finding => finding.title === 'Ressource Office externe'));
});

test('un contrôle d’intégrité en échec ne valide pas l’entrée', async () => {
  const result = await inspect(archive([{ name: 'notes.txt', contents: 'bonjour', wrongChecksum: true }]));
  assert.equal(result.inspected, 0);
  assert.equal(result.limited, true);
  assert.ok(result.findings.some(finding => finding.title.includes('incohérente')));
});

test('ignore les entrées chiffrées, surdimensionnées ou de méthode non prise en charge', async () => {
  const result = await inspect(archive([
    { name: 'chiffre.txt', contents: 'bonjour', flag: 1 },
    { name: 'grand.txt', contents: Buffer.alloc(4 * 1024 * 1024 + 1, 0x61) },
    { name: 'autre.txt', contents: 'bonjour', method: 93 },
    { name: 'normal.txt', contents: 'bonjour' }
  ]));
  assert.equal(result.entries, 4);
  assert.equal(result.inspected, 1);
  assert.equal(result.limited, true);
});

test('les archives imbriquées sont lues en tant qu’entrées, avec couverture partielle', async () => {
  const result = await inspect(archive([{ name: 'archive.zip', contents: archive([]) }]));
  assert.equal(result.expanded, 1);
  assert.equal(result.limited, true);
});
