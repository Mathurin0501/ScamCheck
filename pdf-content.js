'use strict';

const PdfContent = (() => {
  const byteText = new TextDecoder('latin1');
  const maxInput = 32 * 1024 * 1024;
  const maxStreams = 48;
  const maxCompressedStream = 1024 * 1024;
  const maxExpandedStream = 2 * 1024 * 1024;
  const totalBytes = 8 * 1024 * 1024;
  const separator = /[\x00\t\n\f\r ()<>\[\]{}/%]/;
  const spaces = /[\x00\t\n\f\r ]/;
  const active = new Set(['/JavaScript', '/JS', '/Launch', '/RichMedia']);
  const embedded = new Set(['/EmbeddedFile', '/Filespec', '/OpenAction', '/AA', '/SubmitForm', '/ImportData']);

  function decodeName(value) {
    return value.replace(/#([a-f0-9]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  }

  function dictionaryBefore(text, index) {
    const floor = Math.max(0, index - 8192);
    while (index > floor && spaces.test(text[index - 1])) index--;
    if (text.slice(index - 2, index) !== '>>') return null;
    const end = index;
    let depth = 1;
    for (index -= 4; index >= floor; index--) {
      const pair = text.slice(index, index + 2);
      if (pair === '>>') depth++;
      if (pair === '<<' && --depth === 0) return text.slice(index + 2, end - 2);
      if (pair === '<<' || pair === '>>') index--;
    }
    return null;
  }

  function boundaryAt(text, index) {
    if (text[index] === '\r') index++;
    if (text[index] === '\n') index++;
    const next = index + 9;
    if (text.startsWith('endstream', index) && (next === text.length || separator.test(text[next]))) {
      return next;
    }
    return 0;
  }

  function streamExtent(text, start, dictionary) {
    const length = dictionary && /\/Length[\x00\t\n\f\r ]+(\d{1,10})(?=[\x00\t\n\f\r /<>\[\](){}%]|$)/.exec(dictionary);
    if (length && !/^[\x00\t\n\f\r ]+\d+[\x00\t\n\f\r ]+R\b/.test(dictionary.slice(length.index + length[0].length))) {
      const end = start + Number(length[1]);
      const next = boundaryAt(text, end);
      if (next) return { end, next, exact: true };
    }

    // Some writers use an indirect length. Recover the likely boundary
    // without treating the candidate as equivalent to a resolved length.
    const marker = /(?:\r\n|\r|\n)endstream(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)/g;
    marker.lastIndex = start;
    const match = marker.exec(text);
    return match && { end: match.index, next: marker.lastIndex, exact: false };
  }

  async function inflate(input, budget) {
    const output = new Blob([input]).stream().pipeThrough(new DecompressionStream('deflate'));
    const reader = output.getReader();
    const decoder = new TextDecoder('latin1');
    const parts = [];
    let left = Math.min(maxExpandedStream, budget.expanded);
    let complete = false;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) {
          complete = true;
          break;
        }
        const take = Math.min(left, value.length);
        if (take) parts.push(decoder.decode(value.subarray(0, take), { stream: true }));
        left -= take;
        budget.expanded -= take;
        if (take < value.length) break;
      }
    } catch {
      complete = false;
    } finally {
      if (!complete) {
        try {
          await reader.cancel();
        } catch {
          // A failed decompressor can reject cancellation as well.
        }
      }
      reader.releaseLock();
    }
    parts.push(decoder.decode());
    return { text: parts.join(''), complete };
  }

  async function inspect(bytes) {
    if (!/%PDF-\d\.\d/.test(byteText.decode(bytes.subarray(0, 1024)))) return null;
    const findings = new Map();
    const limitations = new Set();
    const budget = { compressed: totalBytes, expanded: totalBytes };
    const seen = (title, detail, strong = false) => findings.set(title, { title, detail, strong });
    const text = byteText.decode(bytes.subarray(0, maxInput));
    const marker = /(^|[\x00\t\n\f\r >])stream[\t ]*(?:\r\n|\n|\r)/g;
    const encrypted = /\/Encrypt(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)/.test(text);
    let expanded = 0;
    let streams = 0;
    if (bytes.length > maxInput) limitations.add('taille totale du document');
    if (encrypted) limitations.add('document potentiellement chiffré');

    for (let match; (match = marker.exec(text));) {
      if (streams === maxStreams) {
        limitations.add('nombre de flux');
        break;
      }
      const start = marker.lastIndex;
      const rawDictionary = dictionaryBefore(text, match.index + match[1].length);
      const dictionary = rawDictionary && decodeName(rawDictionary);
      if (!dictionary) {
        limitations.add('dictionnaire de flux non interprété');
        continue;
      }

      streams++;
      const extent = streamExtent(text, start, dictionary);
      if (!extent || !extent.exact) limitations.add('longueur de flux non confirmée');
      if (!extent) break;
      marker.lastIndex = extent.next;

      if (/\/F(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)/.test(dictionary)) {
        seen('Flux PDF externe', 'Un dictionnaire de flux fait référence à des données externes. Le site ne consulte aucun fichier externe.');
        limitations.add('contenu de flux externe');
        continue;
      }
      if (!/\/Filter(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)/.test(dictionary)) continue;
      const singleFlate = /\/Filter[\x00\t\n\f\r ]*(?:\/FlateDecode(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)|\[[\x00\t\n\f\r ]*\/FlateDecode[\x00\t\n\f\r ]*\])/.test(dictionary);
      const hasPredictor = /\/Predictor[\x00\t\n\f\r ]+(\d+)/.exec(dictionary);
      if (!singleFlate || (hasPredictor && Number(hasPredictor[1]) > 1)) {
        limitations.add('filtre ou paramètres PDF non pris en charge');
        continue;
      }
      if (encrypted) continue;
      if (typeof DecompressionStream !== 'function') {
        limitations.add('décompression indisponible dans ce navigateur');
        continue;
      }
      const length = extent.end - start;
      if (length > maxCompressedStream || length > budget.compressed || !budget.expanded) {
        limitations.add('limite de décompression atteinte');
        continue;
      }
      budget.compressed -= length;
      try {
        const inflated = await inflate(bytes.subarray(start, extent.end), budget);
        if (inflated.complete) expanded++;
        else limitations.add('flux tronqué, illisible ou trop volumineux');
        for (const [name] of inflated.text.matchAll(/\/[#A-Za-z0-9]{2,36}(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)/g)) {
          const token = decodeName(name);
          if (active.has(token)) seen('Action dans un flux PDF décodé', 'Un flux décompressé contient un marqueur JavaScript, média actif ou lancement de programme.', true);
          if (embedded.has(token)) seen('Contenu intégré dans un flux PDF décodé', 'Un flux décompressé contient un marqueur de fichier intégré, de formulaire ou d’action automatique.');
        }
      } catch {
        limitations.add('flux illisible ou décompression indisponible');
      }
    }

    if (!streams && /\/ObjStm\b/.test(text)) limitations.add('flux d’objets PDF non interprété');
    return { expanded, limited: limitations.size > 0, findings: [...findings.values()], limitations: [...limitations] };
  }

  return { inspect };
})();
if (typeof module !== 'undefined') module.exports = PdfContent;
