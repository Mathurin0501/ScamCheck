'use strict';

const FileScan = (() => {
  const maxEntryChecks = 1000;
  const maxEntryBytes = 32 * 1024 * 1024;
  const maxNestedArchives = 6;
  const maxArchiveDepth = 2;

  function inspect(bytes, name) {
    return inspectFile(bytes, name, { entries: 0, bytes: 0, archives: 0 }, 0);
  }

  async function inspectFile(bytes, name, budget, depth) {
    const report = FileCheck.inspect(bytes, name);
    const archive = bytes[0] === 0x50 && bytes[1] === 0x4b &&
      ((bytes[2] === 3 && bytes[3] === 4) || (bytes[2] === 5 && bytes[3] === 6));
    if (archive && depth && (depth > maxArchiveDepth || budget.archives >= maxNestedArchives)) {
      report.partial = true;
      report.scopeNote = 'Le contrôle du répertoire a été effectué. La décompression de cette archive interne dépasse le budget d’analyse du lot.';
      return report;
    }
    if (archive && depth) budget.archives++;
    const deep = archive ? await ZipContent.inspect(bytes, (payload, entryName) => {
      if (budget.entries >= maxEntryChecks || budget.bytes + payload.byteLength > maxEntryBytes) return null;
      budget.entries++;
      budget.bytes += payload.byteLength;
      return inspectFile(payload, entryName, budget, depth + 1);
    }) : await PdfContent.inspect(bytes);
    if (!deep) return report;

    if (!archive && !deep.limited && deep.expanded > 0) {
      report.findings = report.findings.filter(finding => finding.title !== 'Objets PDF compressés');
    }

    if (archive) {
      const items = deep.items;
      const childSignals = items.flatMap(item => item.report?.findings || []);
      if (childSignals.length) {
        deep.findings.push({
          title: 'Signaux dans les fichiers de l’archive',
          detail: 'Ouvrez les lignes du rapport pour voir les fichiers et les indices concernés.',
          strong: childSignals.some(finding => finding.strong)
        });
      }
      deep.limited ||= items.some(item => item.state !== 'scanned' || !item.report || item.report.partial);
      report.archive = { items, limited: deep.limited };
    }

    const known = new Set(report.findings.map(finding => finding.title));
    for (const finding of deep.findings) {
      if (!known.has(finding.title)) {
        report.findings.push(finding);
        known.add(finding.title);
      }
    }

    const summary = archive
      ? 'Entrées ouvertes : ' + deep.inspected + '/' + deep.entries + ', dont ' + deep.expanded + ' décompressées.'
      : 'Flux PDF décompressés et examinés : ' + deep.expanded + '.';
    const limitations = deep.limitations?.length
      ? 'Couverture limitée : ' + deep.limitations.join(', ') + '.'
      : deep.limited && archive
        ? 'Certaines entrées sont protégées, non prises en charge ou hors des limites de lecture. Consultez le détail par fichier.'
        : '';
    report.partial = deep.limited;
    report.checks.push({
      label: archive ? 'Contenu des entrées ZIP ou Office' : 'Inspection des flux PDF',
      checked: !deep.limited,
      partial: deep.limited,
      signals: deep.findings.map(finding => finding.title),
      note: limitations ? summary + ' ' + limitations : summary
    });
    report.level = report.findings.some(finding => finding.strong) || report.findings.length >= 3 ? 'prudence' :
      report.findings.length || deep.limited ? 'attention' : 'aucun';
    return report;
  }

  return { inspect };
})();
