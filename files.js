'use strict';

const FileCheck = (() => {
  const maxBytes = 32 * 1024 * 1024;
  const executable = /\.(?:exe|dll|scr|com|msi|msp|cpl|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|lnk|url|webloc|desktop|jar|apk|sh|app|dmg|reg|wsf|macho)$/i;
  const document = /\.(?:pdf|rtf|docx?|xlsx?|pptx?|jpe?g|png|gif|webp|txt|csv|zip)$/i;
  const macro = /\.(?:docm|xlsm|pptm|dotm|xlam|ppam|xlsb)$/i;
  const archive = /\.(?:zip|rar|7z|tar|gz|iso)$/i;
  const openXml = /\.(?:docx|xlsx|pptx|docm|xlsm|pptm|dotm|xlam|ppam|xlsb)$/i;
  const textFormat = /\.(?:html?|xhtml|svg|xml|eml|txt|csv|tsv|rtf|md)$/i;
  const directionControl = /[\u202a-\u202e\u2066-\u2069]/u;
  const byteText = new TextDecoder('latin1');
  const utf8 = new TextDecoder();
  const signatures = [
    ['ZIP', [0x50, 0x4b, 0x03, 0x04]], ['ZIP', [0x50, 0x4b, 0x05, 0x06]],
    ['OLE', [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]],
    ['Windows', [0x4d, 0x5a]], ['Linux', [0x7f, 0x45, 0x4c, 0x46]],
    ['Mach-O', [0xfe, 0xed, 0xfa, 0xcf]], ['Mach-O', [0xcf, 0xfa, 0xed, 0xfe]],
    ['Mach-O', [0xfe, 0xed, 0xfa, 0xce]], ['Mach-O', [0xce, 0xfa, 0xed, 0xfe]],
    ['Raccourci Windows', [0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0]],
    ['PNG', [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]], ['JPEG', [0xff, 0xd8, 0xff]],
    ['GIF', [0x47, 0x49, 0x46, 0x38]], ['RAR', [0x52, 0x61, 0x72, 0x21, 0x1a, 7]],
    ['7z', [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]], ['GZIP', [0x1f, 0x8b, 8]]
  ];
  const expectedFormats = new Map([
    ['pdf', 'PDF'], ['zip', 'ZIP'], ['png', 'PNG'], ['jpg', 'JPEG'], ['jpeg', 'JPEG'],
    ['gif', 'GIF'], ['webp', 'WebP'], ['rar', 'RAR'], ['7z', '7z'], ['gz', 'GZIP'],
    ['doc', 'OLE'], ['xls', 'OLE'], ['ppt', 'OLE'], ['rtf', 'RTF']
  ]);
  const programFormats = new Set(['Windows', 'Linux', 'Mach-O', 'Raccourci Windows']);

  function identify(bytes, sample) {
    for (const [format, signature] of signatures) {
      if (signature.every((byte, index) => bytes[index] === byte)) return format;
    }
    if (/^RIFF[\s\S]{4}WEBP/.test(sample)) return 'WebP';
    if (/%PDF-\d\.\d/.test(sample)) return 'PDF';
    if (/^\{\\rtf\d/.test(sample)) return 'RTF';
    return '';
  }

  function inspect(bytes, name) {
    const findings = new Map();
    const add = (title, detail, strong = false) => {
      if (!findings.has(title) || strong) findings.set(title, { title, detail, strong });
    };
    const sample = byteText.decode(bytes.subarray(0, 1024));
    const format = identify(bytes, sample);
    const zip = format === 'ZIP';
    const pdf = format === 'PDF';
    const textFile = textFormat.test(name) || format === 'RTF';
    const extension = name.split('.').pop().toLowerCase();
    const expected = openXml.test(name) ? 'ZIP' : expectedFormats.get(extension);
    const program = programFormats.has(format);
    let zipRead = false;
    let pdfReadable = pdf;
    let coverage = 'Signature de format et nom du fichier.';
    if (!bytes.length) add('Fichier vide', 'Aucun contenu à contrôler.');
    if (executable.test(name)) add('Fichier exécutable ou script', 'Ce type de fichier peut lancer des commandes. Vérifiez sa provenance avant de l’ouvrir.');
    if (document.test(name.slice(0, name.lastIndexOf('.'))) && executable.test(name)) {
      add('Double extension', 'Une extension de document précède celle d’un programme ou d’un script.', true);
    }
    if (directionControl.test(name)) add('Nom visuellement trompeur', 'Des caractères directionnels peuvent masquer l’extension réelle.', true);
    if (macro.test(name)) add('Format Office prenant en charge les macros', 'Les macros peuvent exécuter des actions si elles sont autorisées.');
    if (program) {
      add('En-tête de programme', 'La signature initiale correspond à un programme ou un raccourci de type ' + format + '.', document.test(name));
    }
    if ((expected && expected !== format) || (textFile && program)) {
      const actual = format ? ' Le contenu présente une signature ' + format + '.' : ' La signature attendue est absente.';
      add('Format du fichier incohérent', 'L’extension ne correspond pas au format reconnu.' + actual, program || expected === 'PDF' || expected === 'ZIP');
    }
    if (format === 'OLE') {
      add('Contenu Office binaire non inspecté', 'Ce conteneur peut renfermer des macros ou des contenus intégrés. Seule sa signature a été reconnue.');
    }
    if (pdf) {
      coverage = 'En-tête PDF et recherche de marqueurs visibles dans les octets.';
      pdfReadable = inspectPdf(byteText.decode(bytes), add);
    }
    if (textFile && !program) {
      coverage = 'Signature, nom et inspection textuelle simple.';
      const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' :
        bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : 'utf-8';
      const decoder = encoding === 'utf-8' ? utf8 : new TextDecoder(encoding);
      const text = decoder.decode(bytes);
      if (/<(?:script|iframe|object|embed)\b|\bon(?:load|error)\s*=|\bjavascript:/i.test(text)) {
        add('Contenu web actif', 'Des balises ou instructions peuvent s’exécuter dans un logiciel qui les interprète.');
      }
      if (/\.(?:csv|tsv)$/i.test(name) && /(?:^|[\n\r,;\t])[ ]*"?[=+@-](?:[A-Z_]+[ ]*\(|[^\r\n,;\t]*[!|])/im.test(text)) {
        add('Formule dans le CSV', 'Un tableur peut interpréter une cellule comme une formule.');
      }
      if (format === 'RTF' && /\\(?:objdata|object|objautlink)\b/i.test(text)) {
        add('Objet intégré au document RTF', 'Le document contient un marqueur d’objet ou de lien intégré.');
      }
    }
    if (zip) {
      coverage = 'Répertoire ZIP, correspondance des en-têtes et signatures des entrées non compressées.';
      try {
        inspectZip(bytes, add);
        zipRead = true;
      } catch (error) {
        if (error.message === 'ZIP_HEADERS') {
          add('En-têtes ZIP incohérents', 'Le répertoire et les en-têtes des entrées se contredisent ou pointent hors de leur zone.', true);
        } else {
          add('Archive partiellement vérifiable', 'Répertoire invalide, format ZIP avancé ou trop d’entrées pour ce contrôle.');
        }
      }
    } else if (archive.test(name) && !/\.zip$/i.test(name)) {
      coverage = 'Nom et en-tête uniquement. Format d’archive non parcouru.';
    }
    const list = [...findings.values()];
    const checks = [
      ['Nom et extension', ['Fichier vide', 'Fichier exécutable ou script', 'Double extension', 'Nom visuellement trompeur'], bytes.length > 0],
      ['Signature du format', ['En-tête de programme', 'Format du fichier incohérent'], Boolean(format)],
      ['Macros Office', ['Format Office prenant en charge les macros', 'Projet de macros dans le document', 'Contenu Office binaire non inspecté'], zipRead && openXml.test(name)],
      ['Actions PDF visibles', ['Action PDF potentiellement active', 'Déclencheur ou fichier intégré au PDF', 'Objets PDF compressés', 'PDF chiffré'], pdfReadable],
      ['Contenu actif détectable dans le texte', ['Contenu web actif', 'Formule dans le CSV', 'Objet intégré au document RTF'], textFile && !program && bytes.length > 0],
      ['Répertoire et entrées ZIP', ['Archive partiellement vérifiable', 'En-têtes ZIP incohérents', 'Entrée chiffrée', 'Chemin d’extraction inhabituel', 'Nom d’entrée ambigu', 'Lien symbolique dans le ZIP', 'Programme ou script dans le ZIP', 'En-tête de programme dans le ZIP', 'Archive imbriquée', 'Expansion importante annoncée'], zipRead]
    ].map(([label, signals, checked], index) => {
      const applicable = [true, true, openXml.test(name) || format === 'OLE', pdf || expected === 'PDF', textFile, zip || expected === 'ZIP'][index];
      return { label, signals, checked, applicable };
    });
    return { coverage, findings: list, checks, level: list.some(item => item.strong) || list.length >= 3 ? 'prudence' : list.length ? 'attention' : 'aucun' };
  }

  function inspectPdf(text, add) {
    const active = new Set(['/JavaScript', '/JS', '/Launch', '/RichMedia']);
    const embedded = new Set(['/EmbeddedFile', '/OpenAction', '/AA', '/SubmitForm', '/ImportData']);
    let encrypted = false;
    let compressed = false;
    for (const [token] of text.matchAll(/\/[#A-Za-z0-9]{2,36}(?=[\s<>\[\](){}/%]|$)/g)) {
      const decoded = token.includes('#') ? token.replace(/#([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))) : token;
      if (active.has(decoded)) add('Action PDF potentiellement active', 'Un marqueur visible peut désigner du JavaScript, un média actif ou le lancement d’une action.', true);
      if (embedded.has(decoded)) add('Déclencheur ou fichier intégré au PDF', 'Le document contient un marqueur d’action automatique ou de contenu embarqué.');
      if (decoded === '/Encrypt') encrypted = true;
      if (decoded === '/ObjStm') compressed = true;
    }
    if (encrypted) add('PDF chiffré', 'Les éléments protégés ne sont pas inspectés.');
    if (compressed) add('Objets PDF compressés', 'Certains objets compressés peuvent contenir des actions non visibles dans ce contrôle.');
    return !encrypted && !compressed;
  }

  function inspectZip(bytes, add) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const u16 = offset => view.getUint16(offset, true);
    const u32 = offset => view.getUint32(offset, true);
    let end = bytes.length - 22;
    const floor = Math.max(0, end - 65535);
    for (; end >= floor; end--) {
      if (u32(end) === 0x06054b50 && end + 22 + u16(end + 20) === bytes.length) break;
    }
    if (end < floor || u16(end + 4) || u16(end + 6) || u16(end + 8) !== u16(end + 10)) throw new Error('ZIP');
    const count = u16(end + 10);
    let position = u32(end + 16);
    const directoryEnd = position + u32(end + 12);
    if (count > 3000 || directoryEnd > end) throw new Error('ZIP');
    const directoryStart = position;
    const seenNames = new Set();
    const ranges = [];
    let expanded = 0;
    for (let index = 0; index < count; index++) {
      if (position + 46 > directoryEnd || u32(position) !== 0x02014b50) throw new Error('ZIP');
      const length = u16(position + 28);
      const next = position + 46 + length + u16(position + 30) + u16(position + 32);
      if (next > directoryEnd) throw new Error('ZIP');
      const rawName = bytes.subarray(position + 46, position + 46 + length);
      const name = utf8.decode(rawName).replaceAll('\\', '/');
      const size = u32(position + 24);
      const compressed = u32(position + 20);
      const local = u32(position + 42);
      if (u16(position + 34) || [size, compressed, local].includes(0xffffffff)) throw new Error('ZIP');
      const flags = u16(position + 8);
      const method = u16(position + 10);
      if (local + 30 > directoryStart || u32(local) !== 0x04034b50) throw new Error('ZIP_HEADERS');
      const dataStart = local + 30 + u16(local + 26) + u16(local + 28);
      if (dataStart + compressed > directoryStart || flags !== u16(local + 6) || method !== u16(local + 8) ||
          length !== u16(local + 26) || rawName.some((byte, offset) => byte !== bytes[local + 30 + offset])) {
        throw new Error('ZIP_HEADERS');
      }
      if (!(flags & 8) && (u32(position + 16) !== u32(local + 14) || compressed !== u32(local + 18) || size !== u32(local + 22))) {
        throw new Error('ZIP_HEADERS');
      }
      ranges.push([local, dataStart + compressed]);
      expanded += size;
      if (flags & 1) add('Entrée chiffrée', 'Le contenu protégé ne peut pas être examiné.');
      const segments = name.split('/');
      if (name.startsWith('/') || /^[a-z]:/i.test(name) || segments.some(segment => segment.trimEnd() === '..')) {
        add('Chemin d’extraction inhabituel', 'Une entrée pourrait viser un dossier en dehors de la destination prévue.', true);
      }
      const normalized = segments.filter(segment => segment && segment !== '.').map(segment => segment.replace(/[. ]+$/, '').toLowerCase()).join('/');
      if (seenNames.has(normalized) || directionControl.test(name) || /[:\u0000-\u001f]/u.test(name)) {
        add('Nom d’entrée ambigu', 'L’archive contient des noms visuellement trompeurs, spéciaux ou pouvant désigner la même destination.');
      }
      seenNames.add(normalized);
      const isUnix = (u16(position + 4) >> 8) === 3;
      if (isUnix && (u32(position + 38) >>> 28) === 0xa) {
        add('Lien symbolique dans le ZIP', 'Une entrée redirige l’accès vers un autre chemin.');
      }
      if (executable.test(name)) add('Programme ou script dans le ZIP', 'Au moins une entrée porte une extension exécutable.');
      if (/vbaProject\.bin$/i.test(name)) add('Projet de macros dans le document', 'Un projet VBA apparaît dans le répertoire interne.', true);
      if (archive.test(name)) add('Archive imbriquée', 'Une archive interne figure dans la liste. Ses entrées ne sont pas parcourues.');
      if (expanded > 256 * 1024 * 1024 || (size > 1024 * 1024 && size / Math.max(1, compressed) > 150)) {
        add('Expansion importante annoncée', 'La taille décompressée déclarée est élevée. Évitez une extraction sans limites.', true);
      }
      if (method === 0 && !(flags & 1) && compressed) {
        if (size !== compressed) throw new Error('ZIP_HEADERS');
        const sample = bytes.subarray(dataStart, dataStart + Math.min(compressed, 12));
        if (programFormats.has(identify(sample, ''))) {
          add('En-tête de programme dans le ZIP', 'Une entrée non compressée commence par une signature de programme ou de raccourci.', document.test(name));
        }
      }
      position = next;
    }
    if (position !== directoryEnd) throw new Error('ZIP');
    ranges.sort(([first], [second]) => first - second);
    if (ranges.some(([start], index) => index > 0 && start < ranges[index - 1][1])) {
      throw new Error('ZIP_HEADERS');
    }
  }

  return { inspect, maxBytes };
})();
if (typeof module !== 'undefined') module.exports = FileCheck;
