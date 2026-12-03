'use strict';

const ScamCheck = (() => {
  const maxLength = 12000;
  const messageRules = [
    [/\b(?:urgent|imm[eé]diat(?:ement)?|derni[eè]re chance|sous \d+ heures?|today only|act now)\b/i,
      'Pression temporelle', 'Une échéance courte peut vous pousser à agir avant de vérifier.'],
    [/\b(?:compte|carte|acc[eè]s)\b.{0,30}\b(?:bloqu[eé]|suspendu|d[eé]sactiv[eé])|\baccount\b.{0,30}\b(?:locked|suspended)/i,
      'Menace de blocage', 'Vérifiez l’état du compte depuis l’application officielle.'],
    [/\b(?:envoyez|communiquez|saisissez|confirmez|transmettez|indiquez|partagez|enter|send|share)\b.{0,45}\b(?:code|mot de passe|identifiants?|iban|num[eé]ro de carte|password|pin|otp)\b/i,
      'Demande de données sensibles', 'Gardez secrets les mots de passe, les données bancaires et les codes de validation.', true],
    [/\b(?:payez|r[eé]glez|frais de livraison|carte cadeau|virement|gift card|pay now)\b/i,
      'Paiement évoqué', 'Vérifiez le motif et le destinataire du paiement par un canal officiel.'],
    [/\b(?:vous avez gagn[eé]|prix [àa] r[eé]clamer|cadeau garanti|claim your prize)\b/i,
      'Promesse de gain', 'Un gain inattendu peut servir d’appât pour obtenir un paiement ou des données.']
  ];
  const shorteners = new Set(['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'buff.ly', 'ow.ly', 't.ly']);
  const urlPattern = /(?:\b(?:https?|hxxps?):\/\/|\b[a-z][a-z0-9+.-]*:\/\/|\b(?:javascript|data|mailto|tel|file):|(?:^|[\s(])\/\/(?=[\p{L}\d])|(?<![@\p{L}\d.-])(?:[\p{L}\d-]+(?:\.|\[\.\]))+(?:[\p{L}]{2,}|xn--[\p{L}\d-]+)(?=[:/#?\s"'<>),;.!]|$))(?:(?:\[[a-f0-9:.]+\]|\[\.\])|[^\s<>"'()[\]])*/giu;

  function analyze(input, mode) {
    const raw = input.trim();
    if (!raw || input.length > maxLength || !['sms', 'email', 'url'].includes(mode)) {
      return { error: 'Saisissez un contenu de 1 à 12 000 caractères et sélectionnez son type.' };
    }

    const signals = new Map();
    const add = (title, detail, strong = false) => signals.set(title, { title, detail, strong });
    const text = raw.normalize('NFKC');
    if (mode !== 'url') {
      for (const [pattern, title, detail, strong] of messageRules) {
        if (pattern.test(text)) add(title, detail, strong);
      }
    }

    const candidates = mode === 'url' ? [text] :
      [...new Set(text.match(urlPattern) || [])].map(candidate => candidate.trim().replace(/[.,;!?]+$/, ''));
    let readableLinks = 0;
    for (const candidate of candidates) {
      const disguised = /^hxxps?:/i.test(candidate) || candidate.includes('[.]');
      const address = candidate.replace(/^hxxp/i, 'http').replaceAll('[.]', '.');
      const scheme = address.match(/^([a-z][a-z0-9+.-]*):/i)?.[1].toLowerCase();
      const hostWithPort = /^[^/:@\s]+\.\w+:\d+(?:[/?#]|$)/u.test(address);
      if (scheme && !hostWithPort && !['http', 'https'].includes(scheme)) {
        add('Type de lien inhabituel', 'Ce lien utilise un protocole différent de HTTP ou HTTPS. Évitez de le lancer.', true);
        continue;
      }

      const source = /^https?:\/\//i.test(address) ? address :
        address.startsWith('//') ? 'https:' + address : 'https://' + address;
      let url;
      try {
        if (/[\s\\\u0000-\u001f\u007f]/u.test(address) || (scheme && !hostWithPort && !/^https?:\/\/[^/]/i.test(address))) {
          throw new TypeError('Format URL');
        }
        url = new URL(source);
        if (!url.hostname.includes('.') && !url.hostname.startsWith('[')) throw new TypeError('Hôte incomplet');
      } catch {
        if (mode === 'url') return { error: 'Adresse web incomplète ou illisible. Collez une seule URL, avec ou sans https://.' };
        add('Lien difficile à lire', 'Le format du lien empêche d’identifier clairement le domaine.');
        continue;
      }

      readableLinks++;
      const host = url.hostname.toLowerCase().replace(/\.$/, '');
      if (disguised) add('Adresse modifiée', 'Le lien contient une écriture comme hxxp ou [.] qui masque sa forme habituelle.');
      if (url.protocol === 'http:') add('Connexion HTTP', 'HTTP ne chiffre pas la connexion. HTTPS, à lui seul, ne garantit pas la fiabilité du site.');
      if (url.username || url.password) add('Adresse avec un caractère @', 'Le texte avant le @ peut faire croire à un autre site. Le domaine réel vient après.', true);
      if (host.startsWith('[') || /^\d+(?:\.\d+){3}$/.test(host)) {
        add('Adresse IP', 'Hôte détecté : ' + host + '. Une adresse IP remplace le nom de domaine habituel du service.');
      }
      if (host.split('.').some(label => label.startsWith('xn--'))) {
        add('Domaine internationalisé', 'Certains caractères peuvent se ressembler. Les domaines internationalisés peuvent aussi être légitimes.');
      }
      if (shorteners.has(host)) add('Lien raccourci', 'Ce lien cache sa destination finale, que ScamCheck ne suit pas.');
      if (host.split('.').length >= 5) add('Domaine à plusieurs niveaux', 'Des sous-domaines nombreux peuvent rendre le site difficile à identifier.');
    }

    const findings = [...signals.values()];
    return {
      level: findings.some(signal => signal.strong) || findings.length >= 3 ? 'prudence' :
        findings.length ? 'attention' : 'aucun',
      findings,
      checks: [
        ...messageRules.map(([, title]) => ({ label: title, signals: [title], checked: mode !== 'url' })),
        ...[
          ['Adresse IP', ['Adresse IP']],
          ['Destination cachée ou déguisée', ['Lien raccourci', 'Adresse modifiée', 'Adresse avec un caractère @']],
          ['Connexion non chiffrée', ['Connexion HTTP']],
          ['Caractères et structure du domaine', ['Domaine internationalisé', 'Domaine à plusieurs niveaux']],
          ['Format du lien', ['Type de lien inhabituel', 'Lien difficile à lire']]
        ].map(([label, signals]) => ({ label, signals, checked: readableLinks > 0 && readableLinks === candidates.length }))
      ].filter(check => mode !== 'url' || !messageRules.some(([, title]) => title === check.label))
    };
  }

  return { analyze, maxLength };
})();
if (typeof module !== 'undefined') module.exports = ScamCheck;
