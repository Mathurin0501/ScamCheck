# ScamCheck

ScamCheck examine les SMS, les e-mails, les URL et les fichiers dans le navigateur. Ouvrez **index.html** pour l’essayer, ou publiez le dossier sur un hébergeur statique. Le mode **Documents et fichiers** est affiché dès l’ouverture. Choisissez vos fichiers avec le sélecteur natif du navigateur ou glissez-les dans la zone, puis lancez l’analyse. JavaScript et un navigateur récent sont nécessaires pour les contrôles.

## Contrôles disponibles

- **SMS, e-mails et URL** — Indices d’hameçonnage comme l’urgence, les demandes de code ou de paiement, les liens raccourcis et les formes d’adresse inhabituelles. Les liens ne sont jamais visités.
- **Fichiers** — Glisser-déposer ou sélection de cinq fichiers au maximum, jusqu’à 32 Mio chacun. Contrôles du nom et des signatures de plusieurs formats (programmes Windows, Linux et macOS, raccourcis Windows, PDF, images et archives), marqueurs d’actions dans les PDF, y compris dans les flux Flate décompressés lorsque le filtre et la structure sont pris en charge, objets RTF, contenu web actif en UTF‑8 ou UTF‑16 avec BOM et formules CSV ou TSV.
- **ZIP et documents Office modernes** — Validation du répertoire et des en-têtes des entrées. Signalement des chemins d’extraction suspects, des noms ambigus, des liens symboliques, des scripts, des projets VBA, des entrées chiffrées, des archives imbriquées et des tailles décompressées élevées. Le navigateur ouvre les entrées stockées et décompresse les entrées Deflate en mémoire. Pour chaque entrée, le rapport donne son nom, ses signaux éventuels et ce qui a pu être contrôlé. Les entrées lisibles passent aussi par le moteur de contrôle de fichiers. Aucun fichier interne n’est écrit sur disque ou exécuté.
- **Empreinte SHA-256** — Calculée si le contexte du navigateur autorise Web Crypto. Elle identifie le fichier, sans établir sa réputation.

Le panneau suit quatre étapes réelles : lecture locale, inspection du format et des signaux, calcul de l’empreinte et préparation du rapport. La progression reste visible au moins cinq secondes par fichier sélectionné et examiné, même si les contrôles se terminent plus vite. Les étapes non disponibles sont signalées. Sur GitHub Pages, l’inspection des octets peut être exécutée en arrière-plan pour garder la page réactive.

## Interpréter le résultat

**Vérification conseillée** signifie qu’un ou deux indices ordinaires ont été repérés. **Forte prudence** signale un indice jugé préoccupant ou trois indices ordinaires ou plus. **Aucun signal détecté** signifie qu’aucune règle locale ne s’est déclenchée. Le résultat indique aussi les contrôles réellement appliqués. Un document légitime peut déclencher une alerte et un fichier malveillant peut passer inaperçu.

Les heuristiques sont limitées. Il n’y a ni base de signatures antivirus, ni exécution isolée, ni consultation de réputation ou suivi des redirections. Le rapport distingue les contrôles sans objet de la couverture partielle. Les archives ZIP imbriquées sont parcourues sur deux niveaux à l’intérieur de l’archive principale, avec au plus six archives internes approfondies et un budget global d’inspection. Le contenu chiffré, les formats non pris en charge et les entrées hors des limites sont signalés dans le rapport. Un contrôle affiché en vert concerne uniquement les règles exécutées. ScamCheck n’établit pas l’identité de l’expéditeur. Pour un fichier douteux, utilisez un antivirus à jour et vérifiez sa provenance avant de l’ouvrir.

Le site ne transmet ni saisie, ni fichier, ni empreinte. Il n’utilise aucun compte, cookie ou service tiers. En HTTPS, seul le contenu statique de l’application est conservé dans le cache du navigateur pour permettre l’accès hors connexion. Les fichiers, messages, URL saisis et rapports ne sont pas conservés dans ce cache. L’hébergeur reçoit les requêtes habituelles de chargement du site. Masquez vos données sensibles avant de coller un message.

## Publier sur GitHub Pages

1. Décompressez l’archive et ajoutez tous ses fichiers à la racine d’un dépôt public GitHub, sur la branche `main`. Vérifiez la présence de `index.html`, de `file-worker.js` et du fichier vide `.nojekyll`. Pour mettre à jour un site existant, remplacez les fichiers portant les mêmes noms.
2. Dans **Settings → Pages**, choisissez **Deploy from a branch**, puis **main** et **/(root)**. Cliquez sur **Save**.
3. Après la publication, ouvrez l’adresse indiquée dans **Settings → Pages**. Essayez un exemple et un fichier local. Les changements sur `main` déclenchent une mise à jour.

[Guide officiel GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)

**Alternatives gratuites** — Envoyez le dossier contenant directement `index.html` à Cloudflare Pages via Direct Upload, ou déposez ce dossier dans Netlify avec son offre Free soumise à un quota. Aucune commande de compilation. [Cloudflare Pages](https://developers.cloudflare.com/pages/get-started/direct-upload/) · [Netlify](https://docs.netlify.com/deploy/create-deploys/)

## Installer ScamCheck

Ouvrez l’adresse HTTPS de GitHub Pages et cliquez sur **Installer ScamCheck** en bas de la page. Si le navigateur présente sa propre confirmation, acceptez-la pour ajouter l’application. Sur iPhone ou iPad, utilisez **Partager → Sur l’écran d’accueil** dans Safari. Le bouton affiche les instructions si une installation directe est indisponible.

L’ouverture d’une copie locale de `index.html` permet d’analyser les fichiers, tandis que l’installation se fait depuis le site publié. Après un premier chargement réussi du site, le cache des ressources statiques permet également d’y accéder hors connexion dans les navigateurs compatibles.

## Tests

```sh
node --test analyse.test.cjs files.test.cjs pdf-content.test.cjs zip-content.test.cjs ui.test.cjs install.test.cjs
```

Dans un navigateur récent, essayez les trois formats de message, puis déposez un PDF et un ZIP. Vérifiez le retour de progression, la remise à zéro, l’utilisation au clavier et la disposition sur petit écran. Après le chargement du site, le panneau Réseau du navigateur doit rester vide pendant les analyses.

## Idées conservées

1. **ScamCheck** — Détecteur pédagogique d’arnaques et de signaux suspects dans les fichiers.
2. **FileFlow** — Boîte à outils universelle pour les fichiers.
3. **FixIt** — Assistant de dépannage numérique.
