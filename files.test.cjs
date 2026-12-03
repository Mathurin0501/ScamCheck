const { test } = require('node:test');
const assert = require('node:assert/strict');
const { inspect } = require('./files.js');
const bytes = value => new TextEncoder().encode(value);

function zipDirectory(name, { flags = 0, size = 10, packed = 10, method = 0, data } = {}) {
  if (data) size = packed = data.length;
  const filename = Buffer.from(name);
  const localSize = 30 + filename.length + packed;
  const centralSize = 46 + filename.length;
  const zip = Buffer.alloc(localSize + centralSize + 22);
  zip.writeUInt32LE(0x04034b50);
  zip.writeUInt16LE(flags, 6);
  zip.writeUInt16LE(method, 8);
  zip.writeUInt32LE(packed, 18);
  zip.writeUInt32LE(size, 22);
  zip.writeUInt16LE(filename.length, 26);
  filename.copy(zip, 30);
  if (data) zip.set(data, 30 + filename.length);
  zip.writeUInt32LE(0x02014b50, localSize);
  zip.writeUInt16LE(flags, localSize + 8);
  zip.writeUInt16LE(method, localSize + 10);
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
  const result = inspect(zipDirectory('grande.txt', { size: 2 * 1024 * 1024, packed: 10, method: 8 }), 'p.zip');
  assert.equal(result.level, 'prudence');
});

test('programme Windows déguisé en image', () => {
  const result = inspect(bytes('MZ'), 'photo.gif');
  assert.equal(result.level, 'prudence');
  assert.ok(result.findings.some(signal => signal.title === 'Format du fichier incohérent'));
});

test('fichier texte UTF-16 avec contenu HTML', () => {
  const text = Buffer.from('\uFEFF<iframe></iframe>', 'utf16le');
  const result = inspect(text, 'lettre.txt');
  assert.ok(result.findings.some(signal => signal.title === 'Contenu web actif'));
});

test('PDF avec contenu dont les marqueurs peuvent être compressés', () => {
  const result = inspect(bytes('%PDF-1.6\n/Type /ObjStm'), 'note.pdf');
  assert.ok(result.findings.some(signal => signal.title === 'Objets PDF compressés'));
  assert.equal(result.checks.find(check => check.label === 'Actions PDF visibles').checked, false);
});

test('ZIP dont les noms interne et central divergent', () => {
  const zip = zipDirectory('notes.txt');
  zip[30] = 'a'.charCodeAt(0);
  const result = inspect(zip, 'notes.zip');
  assert.equal(result.level, 'prudence');
  assert.ok(result.findings.some(signal => signal.title === 'En-têtes ZIP incohérents'));
  assert.equal(result.checks.find(check => check.label === 'Répertoire et entrées ZIP').checked, false);
});

test('fichier stocké dans un ZIP et dont l’en-tête contredit l’extension', () => {
  const result = inspect(zipDirectory('notes.txt', { data: bytes('MZ') }), 'notes.zip');
  assert.equal(result.level, 'prudence');
  assert.ok(result.findings.some(signal => signal.title === 'En-tête de programme dans le ZIP'));
});

test('le contrôle du ZIP est indiqué seulement si son répertoire est lisible', () => {
  const zipCheck = report => report.checks.find(check => check.label === 'Répertoire et entrées ZIP');
  assert.equal(zipCheck(inspect(bytes('Bonjour'), 'note.txt')).checked, false);
  assert.equal(zipCheck(inspect(zipDirectory('notes.txt').subarray(0, 40), 'notes.zip')).checked, false);
  assert.equal(zipCheck(inspect(zipDirectory('notes.txt'), 'notes.zip')).checked, true);
});
