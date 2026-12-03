const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyze, maxLength } = require('./analyse.js');

const cases = [
  ['message courant', 'On se retrouve demain à midi ?', 'sms', 'aucun', []],
  ['message urgent légitime possible', 'Urgent : la réunion est avancée.', 'sms', 'attention', ['Pression temporelle']],
  ['demande de code', 'Communiquez votre code de validation.', 'email', 'prudence', ['Demande de données sensibles']],
  ['signaux cumulés', 'Urgent ! Votre compte est suspendu. Payez les frais.', 'sms', 'prudence',
    ['Pression temporelle', 'Menace de blocage', 'Paiement évoqué']],
  ['lien raccourci', 'Consultez https://bit.ly/demo.', 'email', 'attention', ['Lien raccourci']],
  ['lien écrit autrement', 'Voir hxxp://exemple[.]org', 'sms', 'attention', ['Adresse modifiée', 'Connexion HTTP']],
  ['adresse avec @', 'https://banque.example@autre.example', 'url', 'prudence', ['Adresse avec un caractère @']],
  ['adresse internationale', 'https://café.example', 'url', 'attention', ['Domaine internationalisé']],
  ['adresse IP', 'http://192.0.2.1', 'url', 'attention', ['Connexion HTTP', 'Adresse IP']],
  ['adresse IPv6 dans un message', 'Lien : https://[2001:db8::1]/', 'sms', 'attention', ['Adresse IP']],
  ['adresse sans protocole', 'example.org:8080/a', 'url', 'aucun', []],
  ['protocole inhabituel', 'javascript:alert(1)', 'url', 'prudence', ['Type de lien inhabituel']],
  ['site en HTTPS', 'https://example.org/a?x=3', 'url', 'aucun', []],
  ['lien répété', 'https://bit.ly/a https://bit.ly/b', 'sms', 'attention', ['Lien raccourci']],
  ['adresse e-mail ordinaire', 'Contact : aide@service.example.org', 'email', 'aucun', []]
];
for (const [name, content, mode, level, titles] of cases) {
  test(name, () => {
    const report = analyze(content, mode);
    assert.equal(report.level, level);
    assert.deepEqual(report.findings.map(signal => signal.title), titles);
  });
}

test('rejet des saisies invalides', () => {
  for (const value of [' ', 'bonjour tout le monde', 'https://', 'https:///example.org', 'https://example.org https://example.net']) {
    assert.ok(analyze(value, 'url').error);
  }
  assert.ok(analyze('x'.repeat(maxLength + 1), 'sms').error);
  assert.ok(analyze('Bonjour', 'inconnu').error);
  assert.equal(analyze('a'.repeat(maxLength), 'sms').level, 'aucun');
});

test('les indicateurs URL distinguent un lien contrôlé et une adresse absente', () => {
  const ipCheck = report => report.checks.find(check => check.label === 'Adresse IP');
  assert.equal(ipCheck(analyze('Bonjour', 'sms')).checked, false);
  assert.equal(ipCheck(analyze('javascript:alert(1)', 'url')).checked, false);
  assert.equal(ipCheck(analyze('https://example.org', 'url')).checked, true);
  assert.match(analyze('https://192.0.2.1', 'url').findings[0].detail, /192\.0\.2\.1/);
});