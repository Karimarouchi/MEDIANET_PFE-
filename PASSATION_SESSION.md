# Passation de session : Vulnix (rapport, présentation, vidéo de démo, voix)

Dernière mise à jour : 8 novembre 2026. À lire en entier avant de reprendre.
Ce fichier n'est pas destiné à être commité (ne pas l'ajouter à Git).

---

## 1. Qui, quoi, comment travailler

- **Utilisateur** : Abd El Karim Arouchi, PFE ESPRIT (option NIDS, 2025-2026), stage chez Medianet. Projet : **Vulnix**, plateforme DevSecOps de gestion des vulnérabilités. Il écrit en français, souvent en majuscules avec des fautes de frappe : **répondre en français, simplement**.
- **Méthode exigée** : vérifier d'abord (rapport, code), poser les questions **une par une** (avec une option recommandée), résumer et attendre son accord, puis faire, puis vérifier visuellement le résultat.
- **Règles permanentes** :
  - Ne jamais committer ni pousser sans demande explicite. Ne jamais stager `Backend/src/main/resources/application.properties`.
  - Ne pas modifier le code applicatif de Vulnix sans demande explicite. Ne pas déployer : l'utilisateur lance les commandes serveur lui-même.
  - **Aucun secret** dans les fichiers ou le chat (mots de passe, jetons). Le mot de passe admin local a été donné dans le chat : ne pas le réécrire ; le redemander si besoin, ou le lire depuis un fichier fourni par l'utilisateur.
  - Gros téléchargements sur le disque **E:** (exFAT : pas de liens symboliques).
  - Le rapport et les diapos doivent refléter l'application réelle : toujours vérifier dans le rapport (`rapport_karim/chapter*.tex`) et le code avant d'écrire un fait.
  - Ne pas cibler de systèmes non autorisés ; ne pas modifier de données de production ; captures de production en lecture seule.

## 2. Git et production

- Dernier commit : **`7b50065`** « Vulnix : version de production… » sur `main`, **poussé** sur GitHub (`origin`). Le rapport, la vidéo, la soutenance, etc. sont dans `.gitignore`.
- Serveur : `/var/www/pfe/MEDIANET_PFE-` (Docker Compose). L'utilisateur reconstruit `backend` et `frontend` avec la nouvelle version.
- **Image de scan** : la production tourne encore en **`medianet-kali-scanner:v5`** (`.env`). Le rapport et les diapos disent **v6** : l'utilisateur fait la mise à jour **cette nuit**. Commandes :
  ```bash
  cd /var/www/pfe/MEDIANET_PFE-
  sed -i 's|^VULNIX_DOCKER_IMAGE=.*|VULNIX_DOCKER_IMAGE=medianet-kali-scanner:v6|' .env
  docker compose build kali-scanner && docker compose up -d
  docker compose exec backend printenv VULNIX_DOCKER_IMAGE   # doit afficher v6
  ```
  Si la v6 échoue, il faudra remettre v5 dans les diapos et le rapport.
- Vérifié en production : front `127.0.0.1:3080`, Woodpecker `127.0.0.1:8000`, back-end et PostgreSQL sains. **Uptime Kuma** ne tourne plus mais reste déclaré dans `vulnix-ci/docker-compose.yml` (un `up -d` le relancerait ; proposer de le retirer, ce qui demande un commit).

## 3. Rapport (LaTeX)

- Version courante : `rapport_karim/rapport claude/mainsv20.pdf` (compilation : `tectonic -X compile main.tex --outdir "rapport claude"` puis renommer en `mainsvNN.pdf`).
- Passation détaillée du rapport : `rapport_karim/PASSATION.md`.
- Problèmes connus :
  - 4 images manquantes (`ui_server_vuln.png`, `term_tests_backend.png`, `term_scan_container.png`, `term_backend_logs.png`) : cadres « Capture à insérer » pages 120, 139 et 141 de la v20.
  - Captures du rapport encore avec l'ancienne interface « Tactical OS ». Nouvelles captures locales : `rapport_karim/captures_v21/` (32 images, données locales avec vrais noms ; l'utilisateur a choisi de **garder les vrais noms** dans le rapport).
  - Captures à faire en production par l'utilisateur : 4 écrans serveurs, cartographie, `ui_project_ci`, `ui_scan_live`, `ui_pipeline_run`, terminaux, `prod_login`.
  - Bibliographie : « and », « In », « pages » viennent du style `unsrt` (à franciser si demandé).
  - 805 tests = 438 back-end (437 + MedianetApplicationTests) + 297 front + 70 pytest.

- **v21 (11 nov.)** : `rapport claude/mainsv21.pdf` (149 p.). Page de garde = modèle officiel ESPRIT `Image/garde_esprit.pdf` complété par-dessus (`PageDeGarde.tex`, ancienne dans `PageDeGarde_ancienne.tex`) ; dernière page = `Image/page_fin.pdf` ajoutée après le résumé (`main.tex`). Formulaire de validation de la fac (docx « Page Garde Rapport Stage ») pas encore inséré après la page de garde.

## 4. Présentation de soutenance

- Fichier principal (Canva → PowerPoint) : `rapport_karim/prentation/Soutenance PFE Vulnix.pptx.pptx` (20 diapos à la dernière lecture). Exemple d'un ami : `2eme restitution de projet de fin d'études.pptx`.
- **Exposé : 15 minutes + vidéo de démo** (la vidéo actuelle dure 4 min 41).
- Diapos générées (PowerPoint, même style, notes du présentateur avec le texte à dire, animations au clic ajoutées via PowerPoint COM) dans `rapport_karim/prentation/` :
  `Diapo_Plan`, `Diapo_Problematique`, `Diapo_Cas_utilisation_general`, `Diapo_Acteur_Ingenieur`, `Diapo_Acteur_Chef_securite`, `Diapo_Acteur_Administrateur`, `Diapo_DevSecOps_CICD`, `Diapo_Machine_Learning` (3 modèles séparés).
  D'autres ont déjà été intégrées par l'utilisateur (existant, cycle, valeurs « Ce qui distingue Vulnix », Scrum, acteurs, besoins, architectures logique/physique, technologies, du scan au résultat, priorisation-remédiation, domaine-serveurs, démonstration).
- Scripts de génération : `rapport_karim/prentation/sources/` (`mk_*.py`). **Attention** : ils contiennent des chemins vers l'ancien dossier temporaire (`…\scratchpad\`) ; remplacer par `rapport_karim/prentation/sources/` avant de les relancer (`cycle_bg.png` y est copié). Rendu de contrôle : PowerPoint COM (`Export` PNG) ; ne fermer PowerPoint que si aucune autre présentation n'est ouverte.
- À faire / signalé :
  - Il manquait dans la dernière version : la page DevSecOps (« La sécurité entre dans le pipeline »), la page ML à 3 modèles, la page **805 tests**, la **conclusion** ; la diapo Démonstration était en double.
  - Animations perdues à l'import Canva : l'utilisateur les remet avec « Animer ».
  - Pages facultatives non créées : « Un cas réel de bout en bout » (CVE-2025-24813 Tomcat, KEV, EPSS 99,9 %) et « Vulnix se protège aussi » (jetons chiffrés, anti-SSRF, requêtes Woodpecker signées, auto-analyse → montée Spring Boot 3.2 → 3.5).
  - Budget temps proposé : environ 14 min 50 ; avec les 4 pages acteurs (+2 min) il faut raccourcir (options proposées : retirer les pages facultatives, raccourcir Scrum/Besoins/Technologies).
  - Ne jamais affirmer « aucun autre outil ne fait ça » : formulation sûre « Vulnix réunit ces mécanismes dans le même espace projet ».

## 5. Vidéo de démo v2 (en cours)

- Ancienne vidéo : `demo-video-vulnix/Vulnix_PFE_Demo_Final.mp4` (4 min 41, ancienne interface, voix edge-tts). Pipeline existant : `demo-video-vulnix/editing/` (Playwright `record.js`, `lib.js` = prod en lecture seule + anonymisation, mot de passe via la variable `VULNIX_PASS` ; `build.py` FFmpeg ; `tts.py` edge-tts). `lib.js` contient la table d'anonymisation des vrais noms : ne pas la diffuser.
- **Skill installée : huashu-motion** (MIT, auditée : aucune dépendance, rien n'est envoyé en ligne).
  - Skill : `.claude/skills/huashu-motion/` (lanceur `bin/om` modifié pour utiliser la copie locale, sans `npx --yes`).
  - Programme : `demo-video-vulnix/tools/huashu-motion/` (provenance dans `INSTALLED_FROM.txt`).
  - Autorisation ajoutée par l'utilisateur dans les réglages locaux : `Bash(.claude/skills/huashu-motion/bin/om:*)`. Lancer depuis la racine : `.claude/skills/huashu-motion/bin/om <commande>`.
  - `om doctor` : Node 22, FFmpeg et Chrome OK.
  - Non installées (jugées inadaptées) : huashu-art-motion, rossark-motion-skill, reanimate.
- **Décisions de l'utilisateur** : style **A (interface réelle en 3D) + titres de chapitre du style B** ; **signature « Made with huashu-motion » retirée** ; voix = **voix clonée de l'utilisateur** ; durée visée 4:00, 1080p30.
- Pièces faites (toutes `om check` sans erreur, `om qa` OK, sans son pour l'instant) :
  - Script de narration technique : `demo-video-vulnix/script-v2.md` (454 mots ≈ 3 min 30, faits vérifiés dans le rapport).
  - Ouverture : `demo-video-vulnix/motion/ouverture/out/ouverture-v2.mp4` (9,7 s). **Capture provisoire locale** (projet réel « hostinger ») à remplacer par une capture de production (`assets/ecran.png`, 2000×1125).
  - Titres : `demo-video-vulnix/motion/chapitre/rendus/chapitre-01.mp4` … `06` (Centraliser, Analyser, Prioriser, Surveiller, Bloquer, Filtrer). Un seul `index.html` avec variables (`om set num=… word=… sub=… key=… bg=… fg=… accent=… band=…`).
  - Schéma « Du scan au résultat » : `demo-video-vulnix/motion/schema-scan/out/schema-scan-v4.mp4` (11,6 s).
  - Plan de tournage : `demo-video-vulnix/motion/treatment.md` (rythme, continuité, reste à faire).
  - Pistes de style écartées : `demo-video-vulnix/motion/directions/` (ui-space, kinetic-type, keynote-ui).
- **Pause en cours** : l'utilisateur met la production à jour. Questions posées, réponses attendues :
  1. La mise à jour (back, front, et image Kali v6) est-elle terminée ?
  2. Source des enregistrements : production en lecture seule et anonymisée (recommandé) ou instance locale ?
  3. Mot de passe de production : à fournir dans `C:\Users\user\.vulnix_demo` (ligne 1 e-mail, ligne 2 mot de passe), à lire sans l'afficher et à supprimer après.
- **Mise à jour (8 nov.)** : enregistrements de production refaits (`recordings/`, anciens dans `recordings_v1/`), ouverture v3 avec écran de production, schéma CI fait. **Vidéo sans voix livrée** : `demo-video-vulnix/Vulnix_Demo_V2_Sans_Voix.mp4` (3 min 55, 1080p30, sous-titres incrustés, sans son). Montage : `cd demo-video-vulnix/editing && PYTHONIOENCODING=utf-8 python build_v2.py` ; dès que `voix/section_N.wav` existe, la section s'allonge pour contenir la voix (mixage de la voix et musique encore à ajouter au script).
- Voix : test 2 (`test_voix_clonee_2.wav`, nouvel échantillon `E:\voice-clone\ma voix\`, référence `work/reference2.wav`) en attente d'écoute ; générateur complet prêt : `E:\voice-clone\work\gen_narration.py` (mettre `reference2.wav` si validé).
- **Version finale demandée par l'utilisateur** : narration en cours avec `reference2.wav` (`E:\voice-clone\work\gen_narration.py`, reprise possible, journal `narration.log`, sorties `demo-video-vulnix/voix/section_N.wav`). Une fois finie : `cd demo-video-vulnix/editing && PYTHONIOENCODING=utf-8 python build_v2.py && PYTHONIOENCODING=utf-8 python final_mix.py` → `Vulnix_Demo_V2_Final.mp4` (musique huashu-motion et baisse automatique sous la voix). Vérifier qu'aucune phrase n'est coupée (test 2 anormalement court : 7,6 s contre 10,8 s).
- Intro logo 3D ajoutée (`motion/intro-logo/`, 5,6 s, Three.js, logo tracé depuis `vulnix-logo.png`) : déjà intégrée en tête dans `build_v2.py` (ORDER) et `final_mix.py` (sons). Elle apparaîtra au prochain montage.
- **Version finale livrée** : `demo-video-vulnix/Vulnix_Demo_V2_Final.mp4` (4 min 22, intro 3D, voix clonée avec `reference2.wav`, musique, sous-titres incrustés). Remontage : `build_v2.py` puis `final_mix.py`. Attente de l'avis de l'utilisateur (durée visée 4:00, ressemblance de la voix).
- **Version v3 livrée (9 nov.)** : `Vulnix_Demo_V2_Final.mp4` (4 min 26). Nouvelle présentation `motion/presentation/` (remplace l'ouverture), titre Centraliser à 0:29 après le tableau de bord, couche de motion par phrase (`editing/gen_overlay.py` → `motion/overlay/`, rendu `--transparent --workers 1`), schémas calés mot par mot (KN dans `schema-scan` et `schema-ci`). Toujours rendre avec `--workers 1` (sinon `Page.captureScreenshot` expire). Chaîne : `editing/run_v3d.sh`.
- Reste à faire (ancienne liste) : enregistrements d'écran (Playwright, écritures bloquées), voix clonée complète, `om voice --audio` pour caler les animations sur les mots, schéma « barrière CI », encadrés synchronisés (KEV, FAIL), musique et effets (`om sound`), sous-titres intégrés, montage 4:00, `om qa`.

## 6. Voix clonée (Chatterbox multilingue, local)

- Échantillon de l'utilisateur : `E:\mavoix\20261108_161502.m4a` (36 s ; un peu de bruit de fond). Version nettoyée : `E:\voice-clone\work\reference.wav` (mono 24 kHz, débruitée).
- Installation : `E:\voice-clone\` (`bin\uv.exe`, Python 3.11.18 dans `python\`, environnement `venv\`, cache `cache\`, modèles `hf\`). PyTorch 2.6.0+cu124, CUDA OK sur GTX 1650 (4 Go). E: est en exFAT : créer les environnements avec l'interpréteur directement (`uv venv --python E:\voice-clone\python\cpython-3.11.18-windows-x86_64-none\python.exe`).
- Choix : Chatterbox (MIT, gère le français, filigrane audio inaudible) plutôt que XTTS-v2 (licence non commerciale à accepter).
- Test lancé : `E:\voice-clone\work\test_voix.py` → `test_voix.wav`, journal `test_voix.log` (téléchargement du modèle dans `hf\` au premier lancement). Si la carte graphique manque de mémoire, le script passe sur le processeur.
- Commande : `cd /e/voice-clone/work && HF_HOME='E:\voice-clone\hf' ../venv/Scripts/python.exe test_voix.py`
- Modèle déjà téléchargé dans `E:\voice-clone\hf\hub\models--ResembleAI--chatterbox`.
- Correctif appliqué : le filigrane `perth` échouait (`pkg_resources` absent) → `uv pip install "setuptools<81"` dans le venv. Ne pas retirer le filigrane : il signale honnêtement une voix générée.
- La GTX 1650 manque de mémoire pendant la génération (`CUDA out of memory`) : `test_voix.py` utilise maintenant le **processeur** par défaut (variable `VOICE_DEVICE`, `cpu` par défaut). Plus lent, mais fonctionne.
- **Premier test réussi** : 10,8 s de voix générées en 111 s sur le processeur (environ 10 fois le temps réel ; la narration complète de 3 min 30 prendra donc environ 35 à 40 min). Copie à écouter : `demo-video-vulnix/test_voix_clonee.wav`. **En attente de l'avis de l'utilisateur sur la ressemblance** avant de générer toute la narration.
- Prochaine étape : faire écouter `test_voix.wav` à l'utilisateur ; si la ressemblance convient, générer la narration complète séquence par séquence depuis `script-v2.md`. Si le bruit de fond est reproduit, demander un nouvel échantillon dans une pièce plus calme.

## 7. Application locale (si besoin de captures locales)

- Base : PostgreSQL 16 local (`medianet_db`). Back-end : `cd Backend; .\mvnw.cmd -q -o spring-boot:run` (port 8080). Front : `cd Frontend; $env:BROWSER='none'; npm start` (port 3000). Ces deux services ne tournent plus.
- Compte admin local : e-mail `Admin@medianet.com` ; mot de passe donné par l'utilisateur dans le chat (ne pas l'écrire ; le redemander).
- Navigateur de capture local en lecture seule : `demo-video-vulnix/editing/cap_lib.js` et `cap_all.js` (identifiants via `VX_USER` / `VX_PASS`).

## Page de révision soutenance (12/11/2026)
- Publiée (privée) : https://claude.ai/artifact/DbajfXULeaK25dA81bWHa7 (slug 6601be0d-aa27-4265-94e3-2c5f365da6a8)
- Sources : rapport_karim/revision/data.part.js (contenu : 37 parties, 60 questions, 26 termes) + shell.html (mise en page)
- Reconstruire : python build_revision.py (concatène dans index.html), puis republier index.html sur le même slug.
