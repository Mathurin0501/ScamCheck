# ScamCheck

ScamCheck aide à repérer des indices d’arnaque dans un SMS, un e-mail ou une URL. Ouvrez **index.html** dans un navigateur récent pour l’essayer, même hors connexion. Aucun compte, serveur, service tiers ou installation n’est nécessaire.

## Utilisation

1. Choisissez SMS, E-mail ou URL.
2. Retirez les données sensibles, puis collez le contenu. Pour un e-mail, vous pouvez inclure l’objet et le corps du message.
3. Cliquez sur **Analyser**. Chaque signal explique ce qui mérite une vérification. Le bouton **Essayer un exemple** propose un contenu fictif.

## Indicateurs et limites

- **Aucun signal détecté** signifie qu’aucune règle locale ne s’est déclenchée.
- **Vérification conseillée** correspond à un ou deux signaux ordinaires.
- **Forte prudence** correspond à trois signaux ordinaires ou à un signal marqué comme particulièrement préoccupant, par exemple une demande explicite de communiquer un code ou une URL comportant des informations avant le caractère @.

Ces niveaux sont pédagogiques. Ils ne mesurent pas une probabilité d’arnaque. Les règles textuelles ciblent surtout le français, avec quelques formulations anglaises. Des messages légitimes peuvent évoquer un paiement ou une échéance. Des arnaques peuvent utiliser une adresse HTTPS ordinaire et un ton rassurant. ScamCheck n’établit ni l’identité de l’expéditeur ni la réputation d’un domaine. Il ne consulte pas les redirections, les pièces jointes, les images ou les en-têtes d’authentification.

En cas de doute, contactez l’organisme via l’application officielle ou un numéro que vous connaissez déjà.

## Vie privée

Le site analyse la saisie dans la page, sans requête réseau liée à l’analyse, cookies, stockage applicatif ou statistiques. Il ne transforme pas les liens analysés en liens cliquables. L’hébergeur reçoit les requêtes habituelles de chargement des fichiers. Les extensions et fonctionnalités de votre navigateur relèvent de ses propres réglages. Le bouton **Effacer** vide la saisie et le résultat.

## Déployer sur GitHub Pages

1. Décompressez l’archive. Sur GitHub, créez un dépôt public, par exemple `scamcheck`, pour bénéficier de GitHub Pages avec GitHub Free.
2. Ajoutez le **contenu** du dossier ScamCheck à la racine du dépôt. Vérifiez que `index.html`, `styles.css`, `analyse.js`, `app.js` et le fichier vide `.nojekyll` apparaissent directement à la racine. Le README et le fichier de tests peuvent rester dans le dépôt. Validez sur la branche `main`.
3. Ouvrez **Settings → Pages**. Sous **Build and deployment**, choisissez **Deploy from a branch**, puis **main** et **/(root)**. Cliquez sur **Save**.
4. Attendez la publication et ouvrez l’adresse indiquée dans **Settings → Pages**, généralement `https://VOTRE-COMPTE.github.io/scamcheck/`. Testez un exemple. Les prochains changements sur `main` déclencheront une mise à jour.

[Guide officiel GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)

## Autres hébergements gratuits

- **Cloudflare Pages** accepte le dépôt direct d’un dossier ou d’une archive. Ouvrez **Workers & Pages**, créez un projet Pages avec **Direct Upload**, puis envoyez le dossier qui contient directement `index.html`. [Dépôt direct](https://developers.cloudflare.com/pages/get-started/direct-upload/) · [Limites gratuites](https://developers.cloudflare.com/pages/platform/limits/)
- **Netlify** accepte le glisser-déposer du dossier décompressé qui contient directement `index.html`. Utilisez l’offre **Free**, soumise à un quota de crédits. [Publication manuelle](https://docs.netlify.com/deploy/create-deploys/) · [Offre Free](https://docs.netlify.com/manage/accounts-and-billing/billing/billing-for-credit-based-plans/credit-based-pricing-plans/)

Les trois hébergements utilisent les mêmes fichiers, sans commande de compilation. Pour un dossier de publication minimal, conservez les quatre fichiers du site et le fichier `.nojekyll`.

## Tests

Avec Node.js 20 ou ultérieur, lancez la commande suivante depuis le dossier ScamCheck. Aucune dépendance à installer.

```sh
node --test analyse.test.cjs
```

Dans un navigateur, essayez les trois formats, vérifiez que la modification du texte efface le résultat précédent et que **Effacer** vide le formulaire. Testez à largeur mobile et au clavier. Dans l’onglet Réseau des outils de développement, vérifiez que le bouton **Analyser** n’émet aucune requête après le chargement de la page.

## Idées conservées pour la suite

1. **ScamCheck** — Détecteur pédagogique d’arnaques. Première version dans ce dossier.
2. **FileFlow** — Boîte à outils universelle pour les fichiers.
3. **FixIt** — Assistant de dépannage numérique.
