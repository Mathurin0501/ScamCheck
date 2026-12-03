'use strict';

const FileScan = (() => {
  async function inspect(bytes, name) {
    const report = FileCheck.inspect(bytes, name);
    const archive = bytes[0] === 0x50 && bytes[1] === 0x4b &&
      ((bytes[2] === 3 && bytes[3] === 4) || (bytes[2] === 5 && bytes[3] === 6));
    const deep = archive ? await ZipContent.inspect(bytes) : await PdfContent.inspect(bytes);
    if (!deep) return report;

    if (!archive && !deep.limited && deep.expanded > 0) {
      report.findings = report.findings.filter(finding => finding.title !== 'Objets PDF compressés');
    }

    const known = new Set(report.findings.map(finding => finding.title));
    for (const finding of deep.findings) {
      if (!known.has(finding.title)) {
        report.findings.push(finding);
        known.add(finding.title);
      }
    }

    const summary = archive
      ? 'Entrées inspectées : ' + deep.inspected + '/' + deep.entries + ', dont ' + deep.expanded + ' décompressées.'
      : 'Flux PDF décompressés et examinés : ' + deep.expanded + '.';
    const limitations = deep.limitations?.length
      ? 'Couverture limitée : ' + deep.limitations.join(', ') + '.'
      : deep.limited && archive
        ? 'Certaines entrées sont protégées, imbriquées, non prises en charge ou hors des limites de lecture.'
        : '';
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
