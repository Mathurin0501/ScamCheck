'use strict';

const FileCheck = (() => {
  const maxBytes = 32 * 1024 * 1024;
  const executable = /\.(?:exe|dll|scr|com|msi|ps1|bat|cmd|vbs|js|jse|hta|lnk|jar|apk|sh|app|dmg|reg|wsf|macho)$/i;
  const document = /\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv)$/i;
  const macro = /\.(?:docm|xlsm|pptm|dotm|xlam|ppam|xlsb)$/i;
  const archive = /\.(?:zip|rar|7z|tar|gz|iso)$/i;
  const openXml = /\.(?:docx|xlsx|pptx|docm|xlsm|pptm|dotm|xlam|ppam|xlsb)$/i;

  function inspect(bytes, name) {
    const findings = new Map();
    const add = (title, detail, strong = false) => findings.set(title, { title, detail, strong });
    const text = new TextDecoder('latin1').decode(bytes);
    const starts = (...magic) => magic.every((byte, index) => bytes[index] === byte);
    const zip = starts(80, 75, 3, 4) || starts(80, 75, 5, 6);
    let zipRead = false;
    const textFormat = /\.(?:html?|svg|xml|eml|txt|csv)$/i.test(name);
    let coverage = 'Signature de format et nom du fichier.';
    if (!bytes.length) add('Fichier vide', 'Aucun contenu à contrôler.');
    if (executable.test(name)) add('Fichier exécutable ou script', 'Ce type de fichier peut lancer des commandes. Vérifiez sa provenance avant de l’ouvrir.');
    if (/\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\.[^.]+$/i.test(name) && executable.test(name)) {
      add('Double extension', 'Une extension de document précède celle d’un programme ou d’un script.', true);
    }
    if (/[\u202a-\u202e\u2066-\u2069]/u.test(name)) add('Nom visuellement trompeur', 'Des caractères directionnels peuvent masquer l’extension réelle.', true);
    if (macro.test(name)) add('Format Office prenant en charge les macros', 'Les macros peuvent exécuter des actions si elles sont autorisées.');
    if (starts(77, 90) || starts(127, 69, 76, 70)) {
      add('En-tête de programme', 'Le contenu commence comme un programme Windows ou Linux.', document.test(name));
    }
    const pdf = text.slice(0, 1024).includes('%PDF-');
    if (/\.pdf$/i.test(name) && !pdf) add('Format PDF incohérent', 'L’en-tête PDF attendu est absent.', true);
    if ((/\.zip$/i.test(name) || openXml.test(name)) && !zip) {
      add('Format ZIP incohérent', 'Ce type de fichier devrait commencer par une signature ZIP reconnue.', true);
    }
    if (pdf) {
      coverage = 'En-tête PDF et recherche de marqueurs visibles dans les octets.';
      const names = text.replace(/#([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      if (/\/(?:JavaScript|JS|Launch)\b/.test(names)) add('Action PDF potentiellement active', 'Un marqueur visible peut désigner du JavaScript ou le lancement d’une action.', true);
      if (/\/(?:EmbeddedFile|OpenAction|AA)\b/.test(names)) add('Déclencheur ou fichier intégré au PDF', 'Le document contient un marqueur d’action automatique ou de contenu embarqué.');
    }
    if (textFormat) {
      coverage = 'Signature, nom et inspection textuelle simple.';
      if (/<(?:script|iframe|object)\b|\bon(?:load|error)\s*=|\bjavascript:/i.test(text)) {
        add('Contenu web actif', 'Des balises ou instructions peuvent s’exécuter dans un logiciel qui les interprète.');
      }
      if (/\.csv$/i.test(name) && /(?:^|[\n\r,;])\s*"?[=+@-](?:[A-Z_]+\s*\(|[^\r\n,;]*[!|])/im.test(text)) {
        add('Formule dans le CSV', 'Un tableur peut interpréter une cellule comme une formule.');
      }
    }
    if (zip) {
      coverage = 'Répertoire ZIP uniquement. Contenu des entrées non décompressé.';
      try {
        inspectZip(bytes, add);
        zipRead = true;
      } catch {
        add('Archive partiellement vérifiable', 'Répertoire invalide, format ZIP avancé ou trop d’entrées pour ce contrôle.');
      }
    } else if (archive.test(name) && !/\.zip$/i.test(name)) {
      coverage = 'Nom et en-tête uniquement. Format d’archive non parcouru.';
    }
    const list = [...findings.values()];
    const checks = [
      ['Nom, extension et en-tête', ['Fichier vide', 'Fichier exécutable ou script', 'Double extension', 'Nom visuellement trompeur', 'En-tête de programme', 'Format PDF incohérent', 'Format ZIP incohérent'], bytes.length > 0],
      ['Macros Office', ['Format Office prenant en charge les macros', 'Projet de macros dans le document'], zipRead && openXml.test(name)],
      ['Actions PDF visibles', ['Action PDF potentiellement active', 'Déclencheur ou fichier intégré au PDF'], pdf],
      ['Contenu actif détectable dans le texte', ['Contenu web actif', 'Formule dans le CSV'], textFormat && bytes.length > 0],
      ['Répertoire et entrées ZIP', ['Archive partiellement vérifiable', 'Entrée chiffrée', 'Chemin d’extraction inhabituel', 'Programme ou script dans le ZIP', 'Archive imbriquée', 'Expansion importante annoncée'], zipRead]
    ].map(([label, signals, checked]) => ({ label, signals, checked }));
    return { coverage, findings: list, checks, level: list.some(item => item.strong) || list.length >= 3 ? 'prudence' : list.length ? 'attention' : 'aucun' };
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
    const decoder = new TextDecoder();
    let expanded = 0;
    for (let index = 0; index < count; index++) {
      if (position + 46 > directoryEnd || u32(position) !== 0x02014b50) throw new Error('ZIP');
      const length = u16(position + 28);
      const next = position + 46 + length + u16(position + 30) + u16(position + 32);
      if (next > directoryEnd) throw new Error('ZIP');
      const name = decoder.decode(bytes.subarray(position + 46, position + 46 + length)).replaceAll('\\', '/');
      const size = u32(position + 24);
      const compressed = u32(position + 20);
      expanded += size;
      if (u16(position + 8) & 1) add('Entrée chiffrée', 'Le contenu protégé ne peut pas être examiné.');
      if (name.startsWith('/') || /^[a-z]:/i.test(name) || name.split('/').includes('..')) {
        add('Chemin d’extraction inhabituel', 'Une entrée pourrait viser un dossier en dehors de la destination prévue.', true);
      }
      if (executable.test(name)) add('Programme ou script dans le ZIP', 'Au moins une entrée porte une extension exécutable.');
      if (/vbaProject\.bin$/i.test(name)) add('Projet de macros dans le document', 'Un projet VBA apparaît dans le répertoire interne.', true);
      if (archive.test(name)) add('Archive imbriquée', 'Une archive interne figure dans la liste. Ses entrées ne sont pas parcourues.');
      if (expanded > 256 * 1024 * 1024 || (size > 1024 * 1024 && size / Math.max(1, compressed) > 150)) {
        add('Expansion importante annoncée', 'La taille décompressée déclarée est élevée. Évitez une extraction sans limites.', true);
      }
      position = next;
    }
    if (position !== directoryEnd) throw new Error('ZIP');
  }

  return { inspect, maxBytes };
})();
if (typeof module !== 'undefined') module.exports = FileCheck;
