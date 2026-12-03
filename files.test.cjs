const { test } = require('node:test');
const assert = require('node:assert/strict');
const { inspect } = require('./files.js');
const bytes = value => new TextEncoder().encode(value);

function zipDirectory(name, { flags = 0, size = 10, packed = 10 } = {}) {
  const filename = Buffer.from(name);
  const localSize = 30 + filename.length + packed;
  const centralSize = 46 + filename.length;
  const zip = Buffer.alloc(localSize + centralSize + 22);
  zip.writeUInt32LE(0x04034b50);
  zip.writeUInt16LE(filename.length, 26);
  filename.copy(zip, 30);
  zip.writeUInt32LE(0x02014b50, localSize);
  zip.writeUInt16LE(flags, localSize + 8);
  zip.writeUInt32LE(packed, localSize + 20);
  zip.writeUInt32LE(size, localSize + 24);
  zip.writeUInt16LE(filename.length, localSize + 28);
  filename.copy(zip, localSize + 46);
  const end = localSize + centralSize;
  zip.writeUInt32LE(0x06054b50, end);
  zip.writeUInt16LE(1, end + 8);
  zip.writeUInt16LE(1, end + 10);
  zip.writeUInt32LE(centralSize, end + 12);
  zip.writeUInt32LE(localSize, end + 16);
  return zip;
}

test('document texte ordinaire', () => assert.equal(inspect(bytes('Bonjour'), 'note.txt').level, 'aucun'));
test('double extension de programme', () => {
  const result = inspect(bytes('MZ'), 'facture.pdf.exe');
  assert.equal(result.level, 'prudence');
  assert.ok(result.findings.some(signal => signal.title === 'Double extension'));
});
test('action PDF avec nom encodé', () => {
  const result = inspect(bytes('%PDF-1.6\n/Java#53cript'), 'note.pdf');
  assert.equal(result.level, 'prudence');
  assert.ok(result.findings.some(signal => signal.title.includes('Action PDF')));
});
test('PDF incohérent', () => assert.equal(inspect(bytes('MZ'), 'note.pdf').level, 'prudence'));
test('ZIP lisible contenant un texte', () => assert.equal(inspect(zipDirectory('notes.txt'), 'notes.zip').level, 'aucun'));
test('ZIP tronqué', () => assert.equal(inspect(zipDirectory('notes.txt').subarray(0, 40), 'notes.zip').level, 'attention'));
test('ZIP avec chemin risqué, script et chiffrement', () => {
  const result = inspect(zipDirectory('../outil.js', { flags: 1 }), 'p.zip');
  assert.equal(result.level, 'prudence');
  assert.equal(result.findings.length, 3);
});
test('projet de macros Office', () => {
  const result = inspect(zipDirectory('word/vbaProject.bin'), 'document.docm');
  assert.equal(result.level, 'prudence');
  assert.equal(result.findings.length, 2);
});
test('détection de forte expansion annoncée', () => {
  const result = inspect(zipDirectory('grande.txt', { size: 2 * 1024 * 1024, packed: 10 }), 'p.zip');
  assert.equal(result.level, 'prudence');
});

test('le contrôle du ZIP est indiqué seulement si son répertoire est lisible', () => {
  const zipCheck = report => report.checks.find(check => check.label === 'Répertoire et entrées ZIP');
  assert.equal(zipCheck(inspect(bytes('Bonjour'), 'note.txt')).checked, false);
  assert.equal(zipCheck(inspect(zipDirectory('notes.txt').subarray(0, 40), 'notes.zip')).checked, false);
  assert.equal(zipCheck(inspect(zipDirectory('notes.txt'), 'notes.zip')).checked, true);
});