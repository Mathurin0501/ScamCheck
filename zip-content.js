'use strict';

const ZipContent = (() => {
  const maxEntries = 1000;
  const maxCompressedEntries = 128;
  const maxEntryBytes = 4 * 1024 * 1024;
  const maxInputBytes = 12 * 1024 * 1024;
  const maxOutputBytes = 16 * 1024 * 1024;
  const maxScanMs = 5000;
  const utf8 = new TextDecoder();
  const executableName = /\.(?:exe|dll|sys|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|sh|macho)$/i;
  const archiveName = /\.(?:zip|rar|7z|gz|tar|iso|docx|xlsx|pptx|docm|xlsm|pptm)$/i;
  const inspectableText = /\.(?:rels|xml|html?|xhtml|svg|rtf|txt|md|csv|tsv|pdf)$/i;
  const programs = [
    [0x4d, 0x5a], [0x7f, 0x45, 0x4c, 0x46], [0xfe, 0xed, 0xfa, 0xcf],
    [0xcf, 0xfa, 0xed, 0xfe], [0xfe, 0xed, 0xfa, 0xce], [0xce, 0xfa, 0xed, 0xfe],
    [0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0]
  ];
  const crcTable = Uint32Array.from({ length: 256 }, (_, value) => {
    for (let bit = 0; bit < 8; bit++) {
      value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0);
    }
    return value;
  });

  function checksum(bytes) {
    let crc = 0xffffffff;
    for (const byte of bytes) {
      crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 0xff];
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  function directory(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const word = offset => view.getUint16(offset, true);
    const integer = offset => view.getUint32(offset, true);
    let footer = bytes.length - 22;
    const floor = Math.max(0, footer - 65535);
    while (footer >= floor) {
      if (integer(footer) === 0x06054b50 && footer + 22 + word(footer + 20) === bytes.length) break;
      footer--;
    }
    if (footer < floor || word(footer + 4) || word(footer + 6)) return null;
    const count = word(footer + 10);
    const start = integer(footer + 16);
    const end = start + integer(footer + 12);
    if (count > maxEntries || word(footer + 8) !== count || end !== footer) return null;
    const entries = [];
    let cursor = start;
    for (let index = 0; index < count; index++) {
      if (cursor + 46 > end || integer(cursor) !== 0x02014b50) return null;
      const nameSize = word(cursor + 28);
      const next = cursor + 46 + nameSize + word(cursor + 30) + word(cursor + 32);
      const header = integer(cursor + 42);
      const flags = word(cursor + 8);
      const method = word(cursor + 10);
      const size = integer(cursor + 24);
      const packedSize = integer(cursor + 20);
      const crc = integer(cursor + 16);
      if (next > end || header + 30 > start || word(cursor + 34) ||
          [size, packedSize, header].includes(0xffffffff) ||
          integer(header) !== 0x04034b50 || flags !== word(header + 6) ||
          method !== word(header + 8) || nameSize !== word(header + 26) ||
          (!(flags & 8) && (crc !== integer(header + 14) ||
            packedSize !== integer(header + 18) || size !== integer(header + 22)))) return null;
      const data = header + 30 + nameSize + word(header + 28);
      const name = bytes.subarray(cursor + 46, cursor + 46 + nameSize);
      if (data + packedSize > start || name.some((byte, offset) => byte !== bytes[header + 30 + offset])) return null;
      entries.push({
        header, data, size, packedSize, method, flags, crc,
        name: utf8.decode(name).replaceAll('\\', '/')
      });
      cursor = next;
    }
    if (cursor !== end) return null;
    entries.sort((first, second) => first.header - second.header);
    if (entries.some((entry, index) => index > 0 && entry.header < entries[index - 1].data + entries[index - 1].packedSize)) return null;
    return entries;
  }

  function deflateAvailable() {
    try {
      return Boolean(new DecompressionStream('deflate-raw'));
    } catch {
      return false;
    }
  }

  async function inflate(packed, size, remainingMs) {
    const output = new Uint8Array(size);
    const reader = new Blob([packed]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    let offset = 0;
    let ended = false;
    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      void reader.cancel().catch(() => {});
    }, remainingMs);
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          ended = true;
          break;
        }
        if (offset + value.length > size) throw new RangeError('Volume annoncé dépassé');
        output.set(value, offset);
        offset += value.length;
      }
      if (timedOut) return null;
      if (offset !== size) throw new RangeError('Taille incohérente');
      return output;
    } finally {
      clearTimeout(timeout);
      if (!ended) await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  }

  function readText(bytes) {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes);
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes);
    return utf8.decode(bytes);
  }

  function inspectContent(bytes, name, add) {
    if (programs.some(signature => signature.every((byte, index) => bytes[index] === byte))) {
      add('Programme dans une entrée ZIP', 'La lecture du contenu a repéré un en-tête de programme ou de raccourci.', !executableName.test(name));
    }
    if (/(?:^|\/)embeddings\//i.test(name) && bytes.length) {
      add('Objet incorporé au document Office', 'Le document contient un objet incorporé dont le format peut nécessiter un contrôle indépendant.');
    }
    if (!inspectableText.test(name)) return;
    const text = readText(bytes);
    if (/\.rels$/i.test(name)) {
      for (const [relationship] of text.matchAll(/<(?:[\w.-]+:)?Relationship\b[^<>]{0,4096}>/gi)) {
        if (!/\bTargetMode\s*=\s*(?:"External"|'External')/i.test(relationship)) continue;
        if (/\bType\s*=\s*(?:"[^"]*\/(?:attachedTemplate|oleObject|package|externalLink(?:Path)?)"|'[^']*\/(?:attachedTemplate|oleObject|package|externalLink(?:Path)?)')/i.test(relationship)) {
          add('Ressource Office externe', 'Une relation Office peut demander le chargement d’un modèle, d’un objet ou de données à l’extérieur du fichier.');
          break;
        }
      }
    }
    if (/(?:^|\/)(?:word|xl|ppt)\//i.test(name) && /\bDDEAUTO\b/i.test(text)) {
      add('Instruction DDE dans le document Office', 'Une instruction DDE automatique est visible dans une entrée du document Office.', true);
    }
    if (/\.(?:x?html?|svg|xml|txt|md)$/i.test(name) &&
        /<(?:script|iframe|object|embed)\b|\bon(?:load|error)\s*=|\bjavascript:/i.test(text)) {
      add('Contenu web actif dans le ZIP', 'Le contenu d’une entrée présente un script, un événement ou une balise active.');
    }
    if (/\.pdf$/i.test(name) && /\/(?:JavaScript|JS|Launch)\b/.test(text)) {
      add('Action PDF visible dans le ZIP', 'Un PDF dans l’archive contient un marqueur visible d’action potentiellement active.', true);
    }
  }

  async function inspect(bytes) {
    if (bytes[0] !== 0x50 || bytes[1] !== 0x4b ||
        !((bytes[2] === 3 && bytes[3] === 4) || (bytes[2] === 5 && bytes[3] === 6))) return null;
    const result = { expanded: 0, inspected: 0, entries: 0, limited: false, findings: [] };
    function add(title, detail, strong = false) {
      const known = result.findings.find(finding => finding.title === title);
      if (known) {
        known.strong ||= strong;
        return;
      }
      result.findings.push({ title, detail, strong });
    }
    const directoryItems = directory(bytes);
    if (!directoryItems) {
      result.limited = true;
      return result;
    }
    const items = directoryItems.filter(item => !item.name.endsWith('/') || item.size);
    result.entries = items.length;
    const deadline = Date.now() + maxScanMs;
    const canInflate = deflateAvailable();
    let input = 0;
    let output = 0;
    let compressedEntries = 0;
    for (const item of items) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        result.limited = true;
        break;
      }
      const stored = item.method === 0;
      if (item.flags & 0x2041 || item.size > maxEntryBytes || item.packedSize > maxEntryBytes ||
          input + item.packedSize > maxInputBytes || output + item.size > maxOutputBytes ||
          (stored ? item.size !== item.packedSize :
            item.method !== 8 || !canInflate || compressedEntries >= maxCompressedEntries)) {
        result.limited = true;
        continue;
      }
      input += item.packedSize;
      output += item.size;
      const payload = bytes.subarray(item.data, item.data + item.packedSize);
      let decoded;
      try {
        if (!stored) compressedEntries++;
        decoded = stored ? payload : await inflate(payload, item.size, remainingMs);
        if (!decoded) {
          result.limited = true;
          break;
        }
        if (checksum(decoded) !== item.crc) throw new Error('Contrôle d’intégrité');
      } catch {
        result.limited = true;
        add('Entrée ZIP illisible ou incohérente', 'La lecture ou le contrôle d’intégrité d’au moins une entrée a échoué.');
        continue;
      }
      if (!stored) result.expanded++;
      result.inspected++;
      if (archiveName.test(item.name) ||
          (decoded[0] === 0x50 && decoded[1] === 0x4b &&
            ((decoded[2] === 3 && decoded[3] === 4) || (decoded[2] === 5 && decoded[3] === 6)))) result.limited = true;
      inspectContent(decoded, item.name, add);
    }
    return result;
  }

  return { inspect };
})();
if (typeof module !== 'undefined') module.exports = ZipContent;
