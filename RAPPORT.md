# RAPPORT DevSecOps · NexaNotes

Nom(s) : Rémi La Roze

Dépôt GitHub : https://github.com/Edouard-LR/nexanotes

## Jour 1 · Pipeline CI, SAST et secrets
- Lien de la première exécution verte : https://github.com/Edouard-LR/nexanotes/actions/runs/47824725579 (CI #1, pull request #1, job `build-test` réussi en 34 s)
- Capture de la protection de branche : voir [TP 1 · Étape 5](#étape-5--protection-de-main) ci-dessous
- Findings Semgrep (règle, fichier:ligne, décision, justification) : 4 findings (injection SQL `app/routes.py:52-53`, `yaml.load` non sûr `app/routes.py:61`), tous corrigés. Détail dans le tableau du [TP 2 · Étape 3](#étape-3--lecture-des-échecs)
- Findings Gitleaks (règle, fichier, décision, justification) : `generic-api-key`, `app/config.py` (commit `1e2f979`) : clé révoquée (simulé), lue depuis l'environnement, exception déclarée par empreinte dans `.gitleaksignore`. Détail au [TP 2 · Étape 5](#étape-5--traitement-du-secret)

### TP 1 · Premier pipeline CI

#### Étape 1 · Import et vérification locale

- Code de départ importé et poussé sur `main`.
- `pytest -q` en local : **6 passed**.
- Remarques d'environnement (poste Windows, Python 3.13) :
  - **PyYAML 5.3.1** n'existe pas en version précompilée pour les versions récentes de Python sous Windows. Son installation a demandé une compilation, et donc l'installation des Microsoft C++ Build Tools.
  - **Werkzeug 2.2.2** génère environ 1 800 avertissements `DeprecationWarning` sous Python 3.13 (API `ast.Str` obsolète).
  - Ces deux dépendances sont anciennes. Elles seront à réexaminer lors de l'analyse des dépendances (jour 2).

#### Étape 2 · Workflow CI

Fichier `.github/workflows/ci.yml` :

- déclenchement sur `push` vers `main` et sur toute `pull_request` ;
- `permissions: contents: read` : le `GITHUB_TOKEN` est limité à la lecture du code (moindre privilège) ;
- job `build-test` : checkout, Python 3.12 avec cache pip, installation de `requirements-dev.txt`, `pytest -q`, puis construction de l'image Docker taguée avec le SHA du commit (`nexanotes:${{ github.sha }}`), pour relier chaque image au commit exact qui l'a produite.

#### Étape 3 · Passage par une pull request

- Branche `feat/ci`, pull request #1 vers `main`.
- Check **CI / build-test** vert, **durée du job : 34 s**.
- Exécution : https://github.com/Edouard-LR/nexanotes/actions/runs/47824725579

![Première exécution verte](captures/01-premiere-execution-verte.png)

#### Étape 4 · Échec volontaire

Modification de l'assertion `assert r.status_code == 201` en `== 999` dans `test_import_yaml`.

- Exécution en échec : https://github.com/Edouard-LR/nexanotes/actions/runs/47826195805
- Ligne du log qui indique le test en échec :
  ```
  FAILED tests/test_notes.py::test_import_yaml - assert 201 == 999
  ```
- Le détail précise aussi l'emplacement exact (`tests/test_notes.py:31: AssertionError`) et les valeurs comparées (`E  assert 201 == 999` : obtenu 201, attendu 999).
- Le bilan est `1 failed, 5 passed`, et pytest termine avec `exit code 1`. C'est ce code de sortie non nul qui fait échouer le job.
- **L'étape « Construire l'image Docker » n'a pas été exécutée** : un code qui casse les tests ne produit jamais d'image déployable.

![Log de l'échec : assertion](captures/02-log-echec-assertion.png)

![Log de l'échec : résumé](captures/03-log-echec-resume.png)

La modification a été annulée avec `git revert`. Le check est repassé au vert (37 s, exécution https://github.com/Edouard-LR/nexanotes/actions/runs/47828664536).

![Historique de la PR : vert, rouge, vert](captures/04-historique-pr-vert-rouge-vert.png)

#### Étape 5 · Protection de main

Ruleset `protect-main`, statut **Active**, appliqué à la branche par défaut (`main`) :

- bypass list **vide** : la règle s'applique à tous, administrateur compris ;
- **Require a pull request before merging** ;
- **Require status checks to pass** : `build-test`, rattaché à la source GitHub Actions. Une autre application ne peut donc pas publier un faux statut vert sous ce nom ;
- **Block force pushes** et **Restrict deletions**.

Piste d'amélioration : activer **Require branches to be up to date before merging**, pour qu'une PR soit testée sur la dernière version de `main` avant sa fusion (utile quand plusieurs PR sont fusionnées en parallèle).

![Ruleset : cible et bypass](captures/05-ruleset-cible.png)

![Ruleset : règles](captures/06-ruleset-regles.png)

#### Preuve du refus de push direct

Après la fusion de la PR #1, un commit poussé directement sur `main` est refusé :

```
remote: error: GH013: Repository rule violations found for refs/heads/main.
remote: - Changes must be made through a pull request.
remote: - Required status check "build-test" is expected.
 ! [remote rejected] main -> main (push declined due to repository rule violations)
```

![Push direct refusé](captures/07-push-direct-refuse.png)

### TP 2 · SAST, secrets et quality gate bloquant

Pull request : https://github.com/Edouard-LR/nexanotes/pull/3 (branche `feat/sast-secrets`)

#### Étape 1 · Job sast avec Semgrep

- Job `sast` exécuté dans le conteneur `semgrep/semgrep` :
  `semgrep scan --config p/python --config rules/ --severity ERROR --error --sarif --output semgrep.sarif`
- Le SARIF est publié avec `github/codeql-action/upload-sarif` et `if: always()`, pour que les résultats remontent dans **Security › Code scanning** même quand le scan échoue.
- Le droit `security-events: write` est donné **à ce job uniquement**. Les autres jobs restent en `contents: read` (moindre privilège). Un bloc `permissions:` au niveau d'un job remplace les droits globaux, d'où le `contents: read` répété dans ce job.

**Question : que cherchent les deux règles maison de `rules/` ?**

- `sqli.yml` (`sqli-string-concat`) : les appels `execute(...)` dont la requête SQL est construite par concaténation (`"..." + x`) ou par f-string. C'est le schéma classique d'une injection SQL.
- `yaml-load.yml` (`unsafe-yaml-load`) : les appels `yaml.load(...)` sans `SafeLoader` ni `CSafeLoader`. Un loader non sûr peut instancier des objets Python arbitraires à partir du YAML reçu, ce qui peut mener à une exécution de code.

Remarque : le dossier `tests/` est ignoré par Semgrep par défaut (`Files matching .semgrepignore patterns: 3`). Les tests ne sont donc pas analysés.

#### Étape 2 · Job secrets avec Gitleaks

Job `secrets` : checkout avec `fetch-depth: 0`, puis `gitleaks git /repo --redact -v` dans le conteneur `ghcr.io/gitleaks/gitleaks:v8.28.0`.

**Question : pourquoi `fetch-depth: 0` ?** Par défaut, `actions/checkout` ne récupère que le dernier commit. Or un secret supprimé du code reste présent dans les commits précédents. `fetch-depth: 0` récupère tout l'historique, ce qui permet à Gitleaks d'analyser chaque commit.

**Question : pourquoi `--redact` ?** Pour que Gitleaks masque la valeur du secret dans ses logs (`Secret: REDACTED`). Sans cette option, l'outil de détection afficherait lui-même la clé en clair dans les logs de la CI, publics puisque le dépôt est public.

#### Étape 3 · Lecture des échecs

Les deux nouveaux jobs échouent dès l'ouverture de la PR #3 (run CI #7) : `Findings: 4 (4 blocking)` pour Semgrep, `leaks found: 1` pour Gitleaks.

Les détails Semgrep n'apparaissent pas dans le log, car avec `--sarif --output`, les résultats sont écrits dans le fichier SARIF. Ils sont consultables dans **Security › Code scanning** avec le filtre `is:open pr:3`. Le filtre par défaut (`branch:main`) n'affichait rien, puisque `main` n'avait pas encore été analysée.

| # | Outil | Règle | Fichier:ligne | Gravité | Décision | Justification |
|---|---|---|---|---|---|---|
| 1 | Semgrep | `rules.sqli-string-concat` (règle maison) | `app/routes.py:52` | ERROR | Corriger | Injection SQL réelle : le paramètre `q` de `/notes/search` est concaténé dans la requête |
| 2 | Semgrep | `python.flask.security.injection.tainted-sql-string` | `app/routes.py:53` | ERROR | Corriger | Même faille, détectée par le pack `p/python` (donnée utilisateur qui atteint une chaîne SQL) |
| 3 | Semgrep | `rules.unsafe-yaml-load` (règle maison) | `app/routes.py:61` | ERROR | Corriger | Désérialisation non sûre dans `/notes/import` : `yaml.Loader` peut instancier des objets arbitraires |
| 4 | Semgrep | `python.lang.security.deserialization.avoid-pyyaml-load` | `app/routes.py:61` | ERROR | Corriger | Même faille, détectée par le pack `p/python` |
| 5 | Gitleaks | `generic-api-key` | `app/config.py:8`, commit `1e2f979` | Critique | Révoquer, retirer du code, puis exception justifiée | Clé `PAPERVAULT_API_KEY` en clair dans le code et dans l'historique Git |

Aucun faux positif : 5 findings pour 3 vulnérabilités réelles. Chaque faille de code est détectée deux fois, par la règle maison et par le pack officiel. C'est de la défense en profondeur : si l'une des deux règles est contournée ou désactivée, l'autre détecte quand même la faille.

![PR #3 : sast et secrets en échec](captures/08-pr3-checks-rouges.png)

![Log Semgrep](captures/09-log-semgrep.png)

![Log Gitleaks](captures/10-log-gitleaks.png)

![Findings Semgrep dans Code scanning](captures/11-code-scanning-findings.png)

#### Étape 4 · Correction du code

- **Recherche (`/notes/search`)** : requête paramétrée. La requête SQL est fixe, et la saisie de l'utilisateur est passée à part, comme une donnée :
  ```python
  rows = db.execute(
      "SELECT * FROM notes WHERE title LIKE ? ORDER BY id", ("%" + q + "%",)
  ).fetchall()
  ```
- **Import YAML (`/notes/import`)** : `yaml.safe_load`, qui ne construit que des types simples, et erreur 400 si le YAML est invalide (au lieu d'une erreur 500) :
  ```python
  try:
      data = yaml.safe_load(request.get_data(as_text=True))
  except yaml.YAMLError:
      abort(400, description="YAML invalide")
  ```
- **Test anti-injection** ajouté (`test_search_injection_sql`). Il vérifie que la recherche renvoie une liste vide, et non toutes les notes, pour deux charges.

**Remarque sur la charge du TP.** La charge `x' OR '1'='1` seule ne fonctionne pas sur le code vulnérable : la requête devient `... LIKE '%x' OR '1'='1%'`, et `'1'='1%'` est faux à cause du `%` ajouté par le code. Elle ne renvoie donc déjà rien avant la correction, et un test basé uniquement sur elle passerait au vert même sur le code vulnérable. Avec `x' OR '1'='1' --`, la fin de la requête est commentée, et la charge renvoie bien toutes les notes sur le code vulnérable. Le test utilise les deux charges : **un test de sécurité doit d'abord échouer sur le code vulnérable**, sinon il ne prouve rien.

Résultat : `pytest -q` donne **7 passed**, et le job `sast` est vert.

#### Étape 5 · Traitement du secret

1. **Révocation (simulée)** : la clé `PAPERVAULT_API_KEY` est considérée comme compromise. Elle a été révoquée chez le fournisseur PaperVault le 07/12/2026 et remplacée par une nouvelle clé, qui n'est jamais stockée dans le code. La révocation vient en premier : la clé reste lisible dans l'historique public, donc la retirer du code ne la rend pas secrète à nouveau. Seule la révocation la rend inutilisable.
2. **Lecture depuis l'environnement**, dans `app/config.py` :
   ```python
   PAPERVAULT_API_KEY = os.environ.get("PAPERVAULT_API_KEY", "")
   ```
3. **Exception Gitleaks** : la clé reste dans le commit `1e2f979`, et Gitleaks continue d'échouer. L'empreinte du finding est déclarée dans `.gitleaksignore`, avec un commentaire :
   ```
   # Clé PaperVault factice (exercice TP), commitée dans l'import initial (1e2f979).
   # Révoquée le 07/12/2026 et retirée du code (lue depuis l'environnement).
   # Elle reste dans l'historique Git : exception limitée à ce commit précis.
   1e2f979b45d4e013728f9cf89bcca60162a0ad65:app/config.py:generic-api-key:8
   ```
   L'empreinte contient le commit, le fichier, la règle et la ligne. L'exception ne couvre que cette occurrence : une nouvelle clé commitée, même au même endroit, serait de nouveau détectée. C'est plus sûr que de désactiver la règle.

**Difficulté rencontrée.** Le premier `.gitleaksignore` contenait une empreinte mal recopiée (un caractère de trop dans le SHA du commit). Gitleaks n'a signalé aucune erreur : l'exception ne s'appliquait simplement pas, et le job restait rouge. L'option `--gitleaks-ignore-path /repo/.gitleaksignore`, ajoutée pendant le diagnostic, a été conservée : elle rend explicite le fichier utilisé. Leçons :
- copier-coller l'empreinte depuis le log, ne jamais la retaper ;
- **une exception mal écrite échoue en silence**. Ici, l'erreur laissait le contrôle bloquant, donc sans danger. Mais une exception trop large ferait passer le pipeline au vert sans que personne ne le remarque. Il faut donc toujours vérifier dans le log que l'exception fait exactement ce qui est attendu.

![Exception non appliquée : même empreinte, job toujours rouge](captures/12-gitleaks-exception-non-appliquee.png)

Après correction de l'empreinte, les quatre checks sont verts :

![Pipeline vert](captures/13-pipeline-vert.png)

#### Étape 6 · Contrôles obligatoires

Avant cette étape, seul `build-test` était obligatoire : le bouton **Merge pull request** restait utilisable alors que `sast` et `secrets` étaient rouges. Une PR contenant une injection SQL ou un secret aurait donc pu être fusionnée.

`sast` et `secrets` ont été ajoutés aux status checks obligatoires du ruleset `protect-main`, tous rattachés à la source GitHub Actions. Les trois checks portent désormais l'étiquette **Required**, et la PR #3 a été fusionnée une fois tout vert.

![Status checks obligatoires](captures/14-status-checks-obligatoires.png)

![PR #3 : trois checks obligatoires](captures/15-pr3-checks-required.png)

![PR #3 fusionnée](captures/16-pr3-fusionnee.png)

## Jour 2 · Dépendances, image et IaC
- Nombre de CVE HIGH/CRITICAL avant / après (trivy fs, trivy image) : `trivy fs` **6 → 0** ; `trivy image` **140 → 0** (128 OS + 12 Python), plus 12 erreurs de configuration → 0. Détail au [TP 3](#tp-3--dépendances-image-et-politique)
- Exceptions déclarées (.trivyignore) et justification : aucune exception active. Exception CVE-2024-34069 (Werkzeug, débogueur jamais activé en production) rédigée en commentaire, expiration 2027-01-07. Voir [TP 3 · Étape 7](#étape-7--exception-datée)
- Contrôles Checkov en échec avant / après, suppressions justifiées : `infra/` **12 → 0**, `k8s/` **19 → 0** ; 4 contrôles écartés dans `.checkov.yaml`, chacun justifié avec un ticket (SEC-51 à SEC-54). Détail au [TP 4](#tp-4--scans-iac-bloquants)

### TP 3 · Dépendances, image et politique

Branche `feat/sca-image`, fusionnée dans `main` une fois les cinq checks obligatoires au vert.

#### Synthèse avant / après

| Scan | Avant | Après |
|---|---|---|
| `sca` (`trivy fs`, `requirements.txt`) | **6** (5 HIGH, 1 CRITICAL) | **0** |
| `image-scan` (`trivy image`) : CVE OS Debian | **128** (126 HIGH, 2 CRITICAL) | **0** |
| `image-scan` : CVE bibliothèques Python | **12** (11 HIGH, 1 CRITICAL) | **0** |
| **Total CVE HIGH/CRITICAL de l'image** | **140** (137 HIGH, 3 CRITICAL) | **0** |
| `image-scan` : erreurs de configuration HIGH/CRITICAL | **12** (Dockerfile : 1, `infra/main.tf` : 8, `k8s/deployment.yaml` : 3) | **0** |
| Paquets OS dans l'image | 469 | 87 |

Étape intermédiaire : après le passage à `python:3.12-slim`, il restait **7 CVE HIGH** (OpenSSL et zstd), corrigées ensuite par l'application des mises à jour Debian (voir étape 6).

#### Étapes 1 et 2 · Jobs `sca` et `image-scan`

- `sca` : `trivy fs` sur le dépôt, `scanners: vuln`.
- `image-scan` : `needs: build-test` (on ne scanne pas l'image d'un code dont les tests échouent), construction de l'image puis `trivy image` avec `scanners: vuln,misconfig,secret`. L'image est reconstruite dans ce job, car chaque job tourne sur une machine neuve.
- Options communes : `severity: CRITICAL,HIGH`, `ignore-unfixed: true` (pas de blocage sans correctif disponible), `exit-code: "1"` (le job échoue au-dessus du seuil : c'est la quality gate).

**Question : pourquoi épingler l'action Trivy par SHA plutôt que par tag ?** Un tag (`@v0.35.0`) est une étiquette déplaçable : quiconque contrôle le dépôt de l'action, y compris un attaquant qui l'aurait compromis, peut la faire pointer vers un autre code, que le pipeline exécuterait sans aucune modification visible dans `ci.yml`. Un SHA de commit désigne un contenu précis et immuable. Le commentaire `# v0.35.0` sert seulement à la lisibilité. Le risque est réel pour une action de sécurité qui s'exécute avec les droits du pipeline : le support de cours cite un avis d'Aqua Security de mars 2026 sur une attaque de la chaîne d'approvisionnement visant Trivy.

![sca et image-scan en échec](captures/17-tp3-sca-image-scan-rouges.png)

#### Étape 3 · Lecture des résultats (avant)

**`sca` : 6 CVE (5 HIGH, 1 CRITICAL)**

| Bibliothèque | CVE | Gravité | Installée | Corrigée |
|---|---|---|---|---|
| pyyaml | CVE-2020-14343 | CRITICAL | 5.3.1 | 5.4 |
| flask | CVE-2023-30861 | HIGH | 2.2.2 | 2.2.5 / 2.3.2 |
| werkzeug | CVE-2023-25577 | HIGH | 2.2.2 | 2.2.3 |
| werkzeug | CVE-2024-34069 | HIGH | 2.2.2 | 3.0.3 |
| gunicorn | CVE-2024-1135 | HIGH | 20.0.4 | 22.0.0 |
| gunicorn | CVE-2024-6827 | HIGH | 20.0.4 | 22.0.0 |

![Log sca avant correction](captures/18-tp3-log-sca-avant.png)

**`image-scan` : 140 CVE et 12 erreurs de configuration**

- **Paquets OS (Debian 13.8) : 128 CVE.** Presque toutes concernent `linux-libc-dev`, les en-têtes du noyau Linux, qui ne servent qu'à compiler. Ils sont présents parce que `python:3.12` est l'image complète, avec ses outils de build.
- **Bibliothèques Python : 12 CVE.** Les 6 de `sca`, plus **6 CVE sur urllib3 1.26.20** (corrigées entre 2.6.0 et 2.8.0).
- **Configuration :** `DS-0002` (HIGH), l'image tourne en root faute de ligne `USER`. Les 11 autres erreurs portent sur `infra/main.tf` et `k8s/deployment.yaml`, présents **dans l'image** à cause du `COPY . .` sans `.dockerignore`. Ces fichiers n'ont rien à faire dans l'image de l'application ; leur contenu est traité au TP 4.

**Pourquoi 6 CVE Python pour `sca` et 12 pour `image-scan` ?** Les 6 manquantes sont celles d'urllib3. `sca` lit `requirements.txt`, qui ne déclare que les dépendances **directes**. urllib3 est une dépendance **transitive**, installée par `requests` : elle n'apparaît nulle part dans le dépôt. `image-scan` analyse ce qui est réellement installé, transitives comprises. C'est la leçon de Log4Shell, observée sur le projet, et la raison pour laquelle il faut versionner un lockfile figeant toutes les dépendances. Cette limite est documentée dans `SECURITY-POLICY.md`.

#### Étape 4 · `SECURITY-POLICY.md`

Le modèle `SECURITY-POLICY_modele.md` n'étant pas disponible, la politique a été rédigée en reprenant les attendus du TP. Elle est cohérente avec les options réelles des jobs :

- **ce qui bloque** : un tableau des six jobs avec leur seuil exact, plus la règle KEV / EPSS (bloquant quel que soit le score) et le traitement des CVE sans correctif (conséquence de `ignore-unfixed`) ;
- **les délais** : CRITICAL 7 jours, HIGH 30 jours, MEDIUM 90 jours, LOW au fil de l'eau, KEV immédiat. Le blocage en CI empêche d'**introduire** une faille ; les délais s'appliquent aux failles **découvertes après coup** sur `main` ;
- **les exceptions** : contenu obligatoire (identifiant, justification, responsable, ticket, expiration), format par outil (`.trivyignore`, `.gitleaksignore`, `.checkov.yaml`), validation (RSSI pour CRITICAL, référent sécurité pour HIGH) ;
- **ce qui est interdit** : secrets dans le code, affaiblissement d'un contrôle (`continue-on-error`, seuil abaissé), exception sans date, contournement de `main`, `pull_request_target` sur du code de fork, tag `latest`, conteneur root ou `privileged` ;
- **les limites connues**, présentées comme telles plutôt que masquées : dépendances transitives invisibles pour `sca`, MEDIUM/LOW filtrés par le pipeline, KEV/EPSS non automatisés, revue des exceptions non imposée techniquement sur un projet maintenu seul.

Choix assumé sur les actions GitHub : les actions **tierces** sont épinglées par SHA (`trivy-action`) ; les actions **officielles** `actions/*` et `github/*` restent sur un tag majeur. C'est un risque accepté et écrit dans la politique, pour que celle-ci reste cohérente avec le pipeline.

#### Étape 5 · Correction des dépendances

| Bibliothèque | Avant | Après | CVE corrigées |
|---|---|---|---|
| flask | 2.2.2 | 3.1.3 | CVE-2023-30861 |
| werkzeug | 2.2.2 | 3.1.9 | CVE-2023-25577, CVE-2024-34069 (Werkzeug 3 impose Flask 3) |
| pyyaml | 5.3.1 | 6.0.4 | CVE-2020-14343 |
| gunicorn | 20.0.4 | 27.0.1 | CVE-2024-1135, CVE-2024-6827 |
| requests | 2.25.0 | 2.34.2 | aucune directe ; permet à urllib3 de passer en 2.8.0 (6 CVE corrigées) |

- `pytest -q` : **7 passed**, sans modification du code. Les quelque 2 000 avertissements `DeprecationWarning` du jour 1 ont disparu : ils venaient de Werkzeug 2.2.2.
- urllib3 n'a pas été ajoutée à `requirements.txt` : elle a été corrigée en montant `requests`, qui l'installe.
- Effet secondaire : PyYAML 6 existe en version précompilée pour Windows, les Microsoft C++ Build Tools ne sont plus nécessaires pour installer le projet en local.

![sca vert, image-scan encore rouge](captures/19-tp3-sca-vert-image-rouge.png)

#### Étape 6 · Durcissement du Dockerfile

| Levier | Avant | Après |
|---|---|---|
| Image de base | `python:3.12` (complète) | `python:3.12-slim` |
| Build | Une seule étape | Deux étapes : les dépendances sont installées dans un venv à l'étape `build`, seul le venv est copié dans l'image finale |
| Utilisateur | root | `USER 10001` (utilisateur `app`, UID non nul, sans shell) |
| Contexte | `COPY . .` sans `.dockerignore` | `.dockerignore` strict (`.git`, `.venv`, `tests/`, `*.db`, `.env`, `infra/`, `k8s/`…) et copie de `app/` et `wsgi.py` uniquement |
| Correctifs OS | Ceux de l'image de base | `apt-get upgrade` à la construction |

Points de conception :

- **Base de données SQLite :** l'application crée sa base au démarrage, dans le dossier courant par défaut. `/app` appartenant à root, l'utilisateur `10001` ne peut pas y écrire. La variable `NEXANOTES_DB` (déjà prévue dans `app/config.py`) redirige la base vers `/data`, un dossier qui appartient à l'utilisateur. Ce choix prépare aussi le TP 4 : avec `readOnlyRootFilesystem`, seul un volume monté sur `/data` restera inscriptible.
- **CVE résiduelles :** après le passage à `slim`, le scan relevait encore 7 CVE HIGH sur OpenSSL et zstd, toutes au statut `fixed`. Debian avait publié les correctifs **après** la construction de l'image officielle `python:3.12-slim`. L'ajout de `apt-get update && apt-get upgrade` dans l'étape finale les applique au build. Compromis : le build devient moins reproductible (deux builds à quelques jours d'écart peuvent embarquer des versions différentes). En entreprise, l'alternative est d'épingler l'image de base par digest (`python:3.12-slim@sha256:…`) et de laisser Dependabot proposer les mises à jour.
- **Effet du `.dockerignore` :** le contexte envoyé à Docker est tombé à 11,71 ko.

Vérification locale de l'image durcie :

```
> docker run --rm -d -p 5000:5000 --name nn nexanotes:local
> curl.exe http://localhost:5000/health
{"status":"ok"}
> docker exec nn id
uid=10001(app) gid=10001(app) groups=10001(app)
```

L'application démarre et répond, et elle ne tourne plus en root.

#### Étape 7 · Exception datée

Toutes les CVE ayant été corrigées, `.trivyignore` ne contient **aucune exception active**. L'exception demandée pour CVE-2024-34069 est rédigée **en commentaire** :

```
# CVE-2024-34069 · Werkzeug 2.2.2 (HIGH) · Corrigée en 3.0.3, qui impose Flask 3
# Justification : la faille touche uniquement le débogueur interactif de Werkzeug.
#   En production, l'application est servie par gunicorn (CMD du Dockerfile) :
#   le bloc app.run(debug=True) de wsgi.py n'est jamais exécuté, le débogueur
#   n'est donc jamais activé. Risque résiduel faible dans notre contexte.
# Mesure compensatoire : interdiction de debug=True hors poste de développement,
#   vérifiée en revue de code.
# Responsable : Rémi La Roze (référent sécurité)
# Ticket : SEC-42 · Migration Flask 3 / Werkzeug 3 planifiée
# Validation : référent sécurité (exception HIGH, 30 jours maximum)
# Posée le 2026-12-08, expire le 2027-01-07 : le pipeline redevient bloquant à cette date.
#
# CVE-2024-34069 exp:2027-01-07
```

La date d'expiration (7 janvier, et non 31 janvier comme dans l'exemple du cours) respecte la durée maximale de 30 jours fixée par la politique pour une exception HIGH. L'exemple de `SECURITY-POLICY.md` a été aligné sur cette règle.

#### Contrôles obligatoires et fusion

`sca` et `image-scan` ont été ajoutés aux status checks obligatoires du ruleset `protect-main`, qui en compte désormais cinq. La PR a été fusionnée une fois tous les checks au vert.

![Tous les checks au vert](captures/20-tp3-tous-checks-verts.png)

![Cinq status checks obligatoires](captures/21-tp3-status-checks-obligatoires.png)

![Historique des commits : du rouge au vert](captures/22-tp3-historique-commits.png)

![PR : cinq checks Required](captures/23-tp3-pr-checks-required.png)

![PR fusionnée](captures/24-tp3-pr-fusionnee.png)

### TP 4 · Scans IaC bloquants

Branche `feat/iac`, fusionnée dans `main` une fois les six checks obligatoires au vert.

#### Synthèse avant / après (Checkov 3.4.14)

| Dossier | Avant | Après |
|---|---|---|
| `infra/` (Terraform) | **12** contrôles en échec, 9 réussis | **0** en échec, 25 réussis, 3 écartés (`.checkov.yaml`) |
| `k8s/` (Kubernetes) | **19** contrôles en échec, 71 réussis | **0** en échec, 89 réussis, 1 écarté (`.checkov.yaml`) |

Les contrôles réussis augmentent après correction, car les nouvelles ressources (clé KMS, blocage d'accès public, NetworkPolicy…) sont elles-mêmes analysées.

#### Étape 1 · Checkov en local

`checkov -d infra/ --compact` et `checkov -d k8s/ --framework kubernetes --compact`. Le message Windows « Association de fichier introuvable pour l'extension .py » est sans effet : Windows cherche un programme associé au script `.py` installé par pip, puis la commande s'exécute normalement avec Python.

**Terraform : 12 échecs**

| Ressource | Contrôle | Problème | Décision |
|---|---|---|---|
| Groupe de sécurité | CKV_AWS_24 | SSH (22) ouvert à `0.0.0.0/0` | Corrigé |
| | CKV_AWS_382 | Sortie illimitée (tous ports, toutes destinations) | Corrigé |
| | CKV_AWS_23 | Règle de sortie sans description | Corrigé |
| | CKV2_AWS_5 | Groupe attaché à aucune ressource | Écarté (SEC-53) |
| Bucket S3 | CKV_AWS_20 | ACL `public-read` | Corrigé |
| | CKV2_AWS_6 | Pas de blocage de l'accès public | Corrigé |
| | CKV_AWS_145 | Pas de chiffrement KMS | Corrigé |
| | CKV_AWS_21 | Pas de versioning | Corrigé |
| | CKV2_AWS_61 | Pas de cycle de vie | Corrigé |
| | CKV_AWS_18 | Pas de journalisation des accès | Corrigé |
| | CKV_AWS_144 | Pas de réplication inter-régions | Écarté (SEC-51) |
| | CKV2_AWS_62 | Pas de notifications d'événements | Écarté (SEC-52) |

**Kubernetes : 19 échecs, tous sur le Deployment**

`privileged: true` (CKV_K8S_16), élévation de privilèges possible (CKV_K8S_20), exécution en root et UID faible (CKV_K8S_23, CKV_K8S_40), système de fichiers inscriptible (CKV_K8S_22), capacités non retirées (CKV_K8S_28, CKV_K8S_37), pas de seccomp (CKV_K8S_31), contexte de sécurité incomplet (CKV_K8S_29), jeton de compte de service monté (CKV_K8S_38), pas de requests ni de limits (CKV_K8S_10 à 13), pas de sondes (CKV_K8S_8, CKV_K8S_9), image `latest` (CKV_K8S_14) et sans digest (CKV_K8S_43), aucune NetworkPolicy (CKV2_K8S_6). Tous corrigés, sauf CKV_K8S_43, écarté (SEC-54).

#### Étape 2 · Job `iac`

```yaml
iac:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v7
    - uses: actions/setup-python@v6
      with:
        python-version: "3.12"
    - run: pip install checkov==3.4.14
    - run: checkov -d infra/ -d k8s/ --compact --quiet
```

- La version de Checkov est **figée** : un scanner qui change de version peut ajouter des contrôles et faire échouer le pipeline sans que le code ait changé.
- `--quiet` n'affiche que les échecs dans le log ; Checkov renvoie le code de sortie 1 dès qu'un contrôle échoue.
- Premier run : **iac en échec**, avec les mêmes 12 + 19 échecs qu'en local. Le pipeline voit la même chose que le poste du développeur.

![Job iac en échec](captures/25-tp4-iac-rouge.png)

#### Étape 3 · Correction de Terraform (`infra/main.tf`)

**Groupe de sécurité**

- SSH limité à une variable **`admin_cidr`** (plage du VPN d'administration ; valeur par défaut `203.0.113.0/24`, plage réservée à la documentation, à remplacer).
- Sortie limitée à **HTTPS (443)** au lieu de tous les ports.
- Une description sur chaque règle.

**Bucket S3 des exports**

- ACL `public-read` **supprimée** et remplacée par un `aws_s3_bucket_public_access_block` qui bloque toute exposition publique (ACL et politiques).
- Chiffrement **SSE-KMS** avec une clé dédiée (`aws_kms_key`, rotation automatique activée, politique de clé explicite sans principal générique).
- **Versioning** activé : protection contre l'écrasement et la suppression accidentelle.
- **Cycle de vie** : exports supprimés après 90 jours, anciennes versions après 30 jours, envois incomplets abandonnés après 7 jours.
- **Journalisation des accès** vers un bucket central de logs (`var.access_logs_bucket`), géré hors de ce module. Créer ici un second bucket pour les logs aurait demandé de le sécuriser à son tour.

Remarque : la sortie HTTPS reste ouverte vers `0.0.0.0/0`, ce que Checkov accepte (CKV_AWS_382 ne vise que la sortie sur tous les ports). Lors du premier scan d'image du TP 3, Trivy signalait déjà toute sortie vers `0.0.0.0/0` (AWS-0104). Comparer Checkov et `trivy config .` sur ce point est l'objet du bonus.

#### Étape 4 · Durcissement du Deployment (`k8s/deployment.yaml`)

| Exigence du profil restricted | Mise en œuvre |
|---|---|
| Pas de conteneur privilégié | `privileged: false`, `allowPrivilegeEscalation: false` |
| Pas de root | `runAsNonRoot: true`, `runAsUser: 10001` (le même UID que le `USER` du Dockerfile) |
| Système de fichiers immuable | `readOnlyRootFilesystem: true` |
| Capacités minimales | `capabilities.drop: [ALL]` |
| Filtrage des appels système | `seccompProfile: RuntimeDefault` |
| Ressources bornées | requests 100m / 128Mi, limits 500m / 256Mi |
| Santé de l'application | sondes `readinessProbe` et `livenessProbe` sur `/health` |
| Image traçable | `ghcr.io/edouard-lr/nexanotes:1.0.0`, plus jamais `latest` |
| Pas d'accès inutile à l'API Kubernetes | `automountServiceAccountToken: false` |

**Lien avec le TP 3 :** avec `readOnlyRootFilesystem`, l'application ne peut plus écrire nulle part. Deux volumes `emptyDir` restent inscriptibles : `/data` (la base SQLite, grâce à `NEXANOTES_DB=/data/nexanotes.db` prévu dans le Dockerfile) et `/tmp` (utilisé par gunicorn). C'est le choix du dossier `/data` fait au TP 3 qui rend ce durcissement possible sans modifier l'application. Limite pédagogique : avec un `emptyDir` et deux réplicas, chaque pod a sa propre base, perdue au redémarrage. En production, la base serait un service externe.

**NetworkPolicy** (`k8s/networkpolicy.yaml`) : trafic entrant autorisé seulement depuis le contrôleur d'ingress, sur le port 5000 ; trafic sortant limité à la résolution DNS du cluster ; tout le reste est refusé.

#### Étape 5 · Contrôles écartés (`.checkov.yaml`)

Une ligne par contrôle, chacune commentée avec sa justification et un ticket, conformément à `SECURITY-POLICY.md` :

| Contrôle | Justification | Ticket |
|---|---|---|
| CKV_AWS_144 | Réplication inter-régions : le bucket ne contient que des exports régénérables depuis la base, une perte de région ne fait perdre aucune donnée | SEC-51 |
| CKV2_AWS_62 | Notifications d'événements S3 : aucun traitement ne réagit aux dépôts ; la traçabilité est assurée par la journalisation des accès | SEC-52 |
| CKV2_AWS_5 | Groupe de sécurité non attaché : la machine d'administration est décrite dans un autre module Terraform | SEC-53 |
| CKV_K8S_43 | Image par digest : le digest n'est connu qu'après le build et sera injecté au déploiement ; le manifest garde un tag versionné | SEC-54 |

Les contrôles écartés par `skip-check` dans le fichier de configuration n'apparaissent pas dans le compteur « Skipped » de Checkov : ils sont retirés du scan. C'est pourquoi chaque exclusion doit être tracée dans `.checkov.yaml`, relue en PR, et non cachée dans un commentaire du code.

#### Étape 6 · `iac` obligatoire

`iac` a été ajouté aux status checks obligatoires du ruleset `protect-main`, qui en compte désormais **six** : `build-test`, `sast`, `secrets`, `sca`, `image-scan` et `iac`.

![Tous les checks au vert](captures/26-tp4-tous-checks-verts.png)

![PR : six checks Required](captures/27-tp4-six-checks-required.png)

![PR #7 fusionnée : iac rouge puis vert](captures/28-tp4-pr-fusionnee.png)


## Jour 3 · DAST, SBOM et pipeline complet
- Alertes ZAP avant / après : avant, **0 FAIL et 3 WARN** (10038 CSP absente, Medium ; 10063 Permissions-Policy absente, Low ; 10049 contenu non mis en cache, Info) et 65 règles PASS. En mode bloquant avec `rules.tsv`, 10038 passe en **FAIL** et le job `dast` échoue. Après l'ajout des en-têtes de sécurité : **0 FAIL**, 66 PASS, et seule l'alerte informative 10049 reste à traiter. Détail au [TP 5](#tp-5--dast-avec-owasp-zap)
- SBOM : nombre de composants, dont transitifs ; composant le plus surprenant : **2 818 composants** CycloneDX (dont 103 bibliothèques et 87 paquets Debian). Côté Python, **15 paquets** : 5 directs et **9 transitifs**, plus `pip` présent deux fois. Le plus surprenant : **`requests`**, embarqué avec ses 4 dépendances alors que l'application ne l'importe nulle part. Détail au [TP 6](#tp-6--sbom-et-chaîne-dapprovisionnement)
- Branche piège : quel job a arrêté chaque faille ? injection SQL : `sast` ; secret : `secrets` ; `pyyaml==5.3.1` : `sca` ; suppression de `USER` : `image-scan` (après correction de sa configuration) ; Terraform et Kubernetes dangereux : `iac`. Détail au [TP 7](#tp-7--pipeline-complet-et-branche-piège)
- Mini-audit : non-conformités trouvées et corrections proposées : **10 points sur 10 non conformes** dans `audit/legacy.yml`, plus 4 défauts hors grille. Corrections prioritaires : supprimer le `pull_request_target` avec checkout du code de la PR, ne plus afficher le jeton, épingler les actions par SHA. Version corrigée : `audit/legacy_corrige.yml`. Détail au [mini-audit](#mini-audit--workflow-legacyyml)

### TP 5 · DAST avec OWASP ZAP

Branche `feat/dast`, PR #9, fusionnée une fois les huit checks obligatoires au vert.

#### Synthèse avant / après (ZAP baseline)

| Étape | FAIL | WARN | PASS | Job `dast` |
|---|---|---|---|---|
| Mode observation (`-I`, sans `rules.tsv`) | 0 | 3 (10038, 10063, 10049) | 65 | Vert |
| Mode bloquant (`-c rules.tsv`) | **1** (10038) | 2 | 65 | **Rouge** |
| Après les en-têtes de sécurité | **0** | 2 (10055, 10049) | 66 | Vert |
| Après la CSP complète (`base-uri`, `form-action`) | 0 | 10049 seule attendue | 66 | Vert |

#### Étape 1 · Job `dast` en mode observation

Le job démarre l'image construite dans le pipeline, attend que l'application réponde, puis lance le scan passif de ZAP (version finale ; en mode observation, la ligne ZAP n'avait pas `-c rules.tsv`) :

```yaml
- name: Démarrer l'application
  run: |
    docker run -d --name app -p 5000:5000 nexanotes:${{ github.sha }}
    for i in $(seq 1 30); do curl -fsS http://localhost:5000/health && break; sleep 1; done
    curl -fsS http://localhost:5000/health   # échec franc si l'application n'a jamais démarré
- name: Baseline scan ZAP
  run: |
    chmod a+w "$PWD"   # ZAP tourne avec l'utilisateur zap (UID 1000) et doit écrire son rapport
    docker run --rm --network host -v "$PWD:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable \
      zap-baseline.py -t http://localhost:5000 -r zap-report.html -I -c rules.tsv
```

- Le dernier `curl -fsS` hors de la boucle évite un faux vert : sans lui, la boucle se termine sans erreur même si l'application n'a jamais répondu, et ZAP scanne alors une adresse vide.
- `-I` empêche les **WARN** de faire échouer le job, mais pas les **FAIL**. Le caractère bloquant se règle donc dans `rules.tsv`, règle par règle.
- Le rapport HTML est publié en artefact (`zap-report`) à chaque exécution, même en cas d'échec.

![Mode observation : huit checks au vert](captures/29-tp5-dast-observation-vert.png)

![Artefact zap-report](captures/30-tp5-artefact-zap-report.png)

#### Étape 2 · Mode bloquant

Avec `rules.tsv` (fourni), trois règles passent en FAIL : 10038 (CSP absente), 10020 (anti-clickjacking) et 10021 (`X-Content-Type-Options`). Seule 10038 était détectée sur NexaNotes : le job échoue avec `FAIL-NEW: 1`.

![Mode bloquant : dast rouge](captures/31-tp5-dast-bloquant-rouge.png)

![Log ZAP : 10038 en FAIL](captures/32-tp5-zap-log-fail.png)

#### Étape 3 · Correction : en-têtes de sécurité

Un `@app.after_request` dans `app/__init__.py` pose les en-têtes sur **toutes** les réponses, pages d'erreur comprises :

| En-tête | Valeur | Rôle |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` | API JSON : aucune ressource à charger, aucun cadre, aucun formulaire |
| `X-Frame-Options` | `DENY` | Anti-clickjacking pour les anciens navigateurs |
| `X-Content-Type-Options` | `nosniff` | Pas de devinette du type MIME |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | Traite l'alerte 10063 |
| `Referrer-Policy` | `no-referrer` | Aucune fuite d'URL vers un site tiers |
| `Cache-Control` | `no-store` | Les notes ne restent pas dans un cache |

- Le premier passage a fait apparaître **10055** : `base-uri` et `form-action` n'héritent pas de `default-src`. Elles ont été ajoutées explicitement à la CSP.
- Un test de non-régression, `test_entetes_securite`, vérifie les en-têtes sur `/health` et sur une page inexistante (404). Il échoue si on retire le hook : **8 passed**.

![Après correction : FAIL-NEW 0, PASS 66](captures/33-tp5-zap-apres.png)

#### Étape 4 · `dast` obligatoire

`dast` ajouté au ruleset `protect-main` (huit checks obligatoires à ce stade).

![PR #9 fusionnée](captures/34-tp5-pr9-fusionnee.png)

#### Limite constatée

Le rapport ZAP ne liste que des URL en **404** (`/`, `/robots.txt`, `/sitemap.xml`). NexaNotes est une API sans page d'accueil ni liens : le spider de la baseline ne découvre aucune route. Le scan a donc testé les en-têtes des réponses, mais pas les routes métier (`/notes`, `/notes/search`…). Le scan d'API du bonus (`zap-api-scan.py` avec une description `openapi.yaml`) corrigerait ce point en donnant à ZAP la liste des routes.

### TP 6 · SBOM et chaîne d'approvisionnement

Branche `feat/sbom`, PR #10.

#### Étape 1 · Job `sbom` (Syft + Grype)

```yaml
- name: Générer le SBOM (Syft, CycloneDX)
  run: docker run --rm -v "$PWD:/work" anchore/syft:v1.38.0 \
         docker-archive:/work/image.tar -o cyclonedx-json=/work/sbom.cdx.json
- name: Analyser le SBOM (Grype)
  run: docker run --rm -v "$PWD:/work" anchore/grype:v0.104.0 \
         sbom:/work/sbom.cdx.json --fail-on high --only-fixed
```

Les versions de Syft et Grype sont figées, comme Checkov au TP 4. Le SBOM est publié en artefact `sbom` (235 Ko), même si Grype échoue.

#### Étape 2 · Lecture du SBOM

**Combien de composants ?** 2 818 composants au format CycloneDX 1.6 : 2 701 fichiers, 103 bibliothèques, 13 applications et 1 système d'exploitation (Debian), dont **87 paquets Debian**.

**Combien de dépendances transitives ?** Côté Python, 16 entrées pypi pour 15 paquets distincts :

| Origine | Paquets |
|---|---|
| Directs (`requirements.txt`) | Flask, Werkzeug, gunicorn, PyYAML, requests |
| Transitifs de Flask | blinker, click, itsdangerous, Jinja2, MarkupSafe |
| Transitifs de requests | urllib3, certifi, idna, charset-normalizer |
| Outillage | pip (deux fois : `/opt/venv` et `/usr/local`) |

On a donc **9 dépendances transitives** pour 5 directes : près des deux tiers du code Python embarqué n'apparaissent pas dans `requirements.txt`.

**Le composant le plus surprenant : `requests`.** Aucun fichier de l'application ne l'importe. Il apporte pourtant 4 paquets, dont `urllib3`, qui avait 6 CVE au TP 3. C'est de la surface d'attaque sans aucune utilité. Sans le SBOM, cette dépendance inutile passait inaperçue.

Autres constats :
- **`pip` est présent deux fois**, alors qu'il ne sert plus une fois l'image construite. Le retirer de l'image finale réduirait la surface d'attaque.
- **12 exécutables Windows** (`.exe` du « Simple Launcher » de pip/setuptools) dans une image Linux : du poids mort, sans risque réel, mais visible seulement dans le SBOM.

#### Étape 3 · Grype et Trivy ne disent pas la même chose

Premier passage : Grype trouve **192 correspondances (95 CVE distinctes)**, dont **16 CVE High**, et fait échouer le job. Trivy, sur la même image, ne signalait rien.

| | Trivy (`image-scan`) | Grype (`sbom`) |
|---|---|---|
| Option | `ignore-unfixed: true` | aucune au départ |
| CVE High sans correctif | ignorées | comptées : **16**, toutes marquées « won't fix » par Debian |
| Résultat | Vert | Rouge |

La différence ne vient pas des bases de vulnérabilités mais de la politique : `SECURITY-POLICY.md` ne bloque que ce qui peut être corrigé. **Correction : `--only-fixed`** sur Grype, pour appliquer la même règle aux deux outils. Les seuls correctifs disponibles restants touchent `pip` (6 avis GHSA, Medium et Low) et le binaire Python (corrigé seulement en 3.13 et plus), sous le seuil High, avec des scores EPSS tous faibles.

#### Étape 4 · Épinglage de toutes les actions par SHA

Toutes les actions du workflow sont épinglées par **SHA de commit complet**, avec la version en commentaire :

| Action | Version |
|---|---|
| `actions/checkout` | v7.0.1 |
| `actions/setup-python` | v6.3.0 |
| `actions/upload-artifact` | v7.0.2 |
| `actions/download-artifact` | v8.0.2 |
| `github/codeql-action/upload-sarif` | v4.39.6 |
| `aquasecurity/trivy-action` | v0.35.0 |

Un tag (`@v7`, `@master`) peut être déplacé par le mainteneur ou par un attaquant qui a compromis le dépôt de l'action ; un SHA est immuable. `SECURITY-POLICY.md` passe en version 1.1 : les mises à jour d'actions passent par une PR relue (Dependabot à mettre en place). Les images Docker des outils restent épinglées par tag de version, ce qui est une limite (voir plus bas).

`sbom` ajouté au ruleset : **neuf checks obligatoires**.

![Neuf checks au vert](captures/35-tp6-neuf-checks-verts.png)

![PR #10 fusionnée](captures/36-tp6-pr10-fusionnee.png)

### TP 7 · Pipeline complet et branche piège

#### Étape 1 · Pipeline en vagues (PR #11)

| Vague | Jobs | Déclenchement |
|---|---|---|
| 1 · Contrôles rapides | `build-test`, `sast`, `secrets`, `sca`, `iac` | En parallèle, dès la PR |
| 2 · Image | `build-image`, puis `image-scan` et `sbom` en parallèle | Si toute la vague 1 est verte |
| 3 · Dynamique | `dast` | Si l'image est validée par `image-scan` et `sbom` |
| Publication | `publish` vers GHCR | Seulement sur un push vers `main`, si `dast` est vert |

- L'image est construite **une seule fois** (`build-image`), sauvegardée en `image.tar` et transmise aux jobs suivants par artefact (conservé 1 jour). Les scanners analysent donc exactement l'image qui sera publiée.
- `publish` est le **seul** job avec `packages: write` ; le reste du workflow garde `contents: read`.
- Connexion à GHCR avec `--password-stdin` : le jeton n'apparaît jamais dans la ligne de commande ni dans les logs.
- L'image est taguée avec le SHA du commit (`ghcr.io/edouard-lr/nexanotes:<sha>`), jamais `latest`.
- `publish` n'est **pas** un check obligatoire : il est toujours « skipped » sur une PR, il bloquerait donc toutes les fusions.

![Checks de la PR #11 : publish ignoré](captures/37-tp7-checks-vagues.png)

![PR #11 fusionnée](captures/38-tp7-pr11-fusionnee.png)

**Exécution sur `main` (run #41) : succès en 4 min 42 s**, image publiée.

![Graphe du pipeline sur main](captures/39-tp7-graphe-main.png)

| Job | Durée |
|---|---|
| `build-test` / `sast` / `secrets` / `sca` / `iac` | 13 s / 51 s / 15 s / 16 s / 35 s |
| `build-image` | 25 s |
| `image-scan` / `sbom` | 25 s / 1 min 57 s |
| `dast` | 1 min 05 s |
| `publish` | 12 s |

Le chemin critique est `sast` (51 s), `build-image`, `sbom` (le plus long, à cause du téléchargement de la base de Grype), `dast`, puis `publish`. Trois artefacts produits : `image` (59,2 Mo), `sbom` (235 Ko), `zap-report` (13,3 Ko).

![Package nexanotes publié sur GHCR](captures/40-tp7-package-ghcr.png)

#### Étape 2 · Branche piège (PR #12)

`piege.py` injecte six failles d'un coup :

| Faille | Job qui l'arrête | Preuve |
|---|---|---|
| 1. Route `/notes/by-title` avec injection SQL | `sast` | Semgrep `tainted-sql-string`, annotation dans la PR |
| 2. Clé `PAPERVAULT_API_KEY` en dur dans `app/partner.py` | `secrets` | Gitleaks |
| 3. `pyyaml==5.3.1` | `sca` | Trivy, CVE critique |
| 4. Suppression de `USER` dans le Dockerfile | `image-scan` | Trivy DS-0002 (après correction, voir étape 3) |
| 5. `infra/debug.tf` : SSH ouvert à `0.0.0.0/0` | `iac` | Checkov CKV_AWS_24 |
| 6. `k8s/debug-pod.yaml` privilégié | `iac` | Checkov CKV_K8S_16 |

Résultat : `sast`, `secrets`, `sca` et `iac` rouges ; `build-image`, `image-scan`, `sbom`, `dast` et `publish` **ignorés** ; fusion impossible.

![PR #12 : quatre jobs rouges](captures/41-tp7-piege-checks-rouges.png)

![PR #12 : vague 2 ignorée](captures/42-tp7-piege-vague2-ignoree.png)

![Annotation Semgrep sur l'injection SQL](captures/43-tp7-piege-sqli.png)

**Effet de masquage des vagues.** Comme la vague 1 échoue, la vague 2 ne tourne pas : cette PR ne prouve rien sur la faille 4. Pour la tester, il a fallu une seconde branche, `piege-image` (PR #13), avec **uniquement** la suppression de `USER`.

#### Étape 3 · Faille découverte : l'image root passait (PR #13 et #14)

Sur la PR #13, **tous les checks étaient verts** et la fusion était possible : l'image tournait en root sans aucune alerte.

![PR #13 : tout est vert malgré l'image root](captures/44-tp7-piege-image-vert.png)

**Cause :** en `scan-type: image`, Trivy analyse par défaut les fichiers de l'image, pas sa configuration. Au TP 3, DS-0002 était détecté parce que le `Dockerfile` était copié dans l'image ; depuis que `.dockerignore` l'exclut (à juste titre), le contrôle avait disparu **sans aucun message**. Le durcissement du TP 3 avait ainsi désactivé l'un de nos propres contrôles.

**Correction (PR #14) :** variable `TRIVY_IMAGE_CONFIG_SCANNERS: misconfig` sur le job `image-scan`, qui fait analyser la configuration de l'image elle-même (utilisateur, ports, commandes). Le log l'indique : `Container image config scanners scanners=[misconfig]`, cible `image.tar (dockerfile)`.

Après correction, la PR #13 mise à jour échoue sur `image-scan` avec **DS-0002 (HIGH)**, et `dast` et `publish` sont ignorés.

![PR #13 : image-scan rouge (DS-0002)](captures/45-tp7-piege-image-rouge.png)

![PR #14 fusionnée](captures/46-tp7-pr14-fusionnee.png)

Les PR #12 et #13 ont été fermées sans fusion et les branches supprimées. Autre effet de bord : `secrets` scanne tout l'historique (`fetch-depth: 0`), donc **toutes les branches** du dépôt. Tant que la branche `piege` existait, son secret faisait échouer les autres PR. Sa suppression (`git push origin --delete piege`) a réglé le problème.

![Historique des runs Actions](captures/47-tp7-actions-liste.png)

### Mini-audit · Workflow `legacy.yml`

Fichiers : `audit/legacy.yml` (fourni) et `audit/legacy_corrige.yml` (bonus, chaque correction annotée de [1] à [10]).

#### Grille d'audit

| # | Point de contrôle | Constat dans `legacy.yml` | Conforme | Correction |
|---|---|---|---|---|
| 1 | Permissions minimales | `permissions: write-all` | Non | `contents: read` global ; `packages: write` seulement sur le job de publication |
| 2 | Actions épinglées | `actions/checkout@master`, `gitleaks-action@master` | Non | Épinglage par SHA complet, version en commentaire |
| 3 | Secrets protégés | `echo "token=${{ secrets.REGISTRY_TOKEN }}"` (ligne 12) | Non | Supprimer la ligne ; jeton passé par `env:` puis `--password-stdin` |
| 4 | Déclencheur sûr | `pull_request_target` + checkout de `head.sha` : le code d'un fork s'exécute avec les secrets et un jeton en écriture (« pwn request ») | Non | `pull_request` pour les contrôles ; publication sur `push` vers `main` uniquement |
| 5 | Scan de secrets complet | Gitleaks après un checkout superficiel (profondeur 1) | Non | `fetch-depth: 0` pour analyser tout l'historique |
| 6 | SAST bloquant | `semgrep --config auto` sans `--error`, versions non figées | Non | Règles explicites (`p/python` + règles maison), `--error`, version figée |
| 7 | Dépendances et image analysées | Aucun SCA, aucun scan d'image | Non | Trivy `fs` et Trivy `image` bloquants sur CRITICAL et HIGH |
| 8 | IaC analysée | Aucun scan IaC | Non (ou N/A si le dépôt n'a pas d'IaC) | Checkov figé sur les dossiers concernés |
| 9 | Tests dynamiques | Aucun DAST | Non | ZAP baseline sur l'image démarrée, avant publication |
| 10 | Pas de contournement des contrôles | `continue-on-error: true` sur Semgrep | Non | Supprimé : un contrôle qui ne bloque jamais ne contrôle rien |

Défauts hors grille : un job unique sans `needs` (la publication ne dépend d'aucun contrôle), un tag `latest` non traçable, aucun SBOM, et une image poussée depuis n'importe quelle PR.

#### Trois corrections prioritaires

1. **Le `pull_request_target` avec checkout du code de la PR (point 4).** C'est la faille la plus grave : n'importe qui peut ouvrir une PR depuis un fork, modifier le `Dockerfile` ou un test, et exécuter son code avec `write-all` et `REGISTRY_TOKEN`. Correction : `pull_request`, sans secret, pour tous les contrôles.
2. **L'affichage du jeton (point 3).** GitHub masque les secrets dans les logs, mais une simple transformation (encodage, découpage) contourne ce masquage, et la ligne n'a aucune utilité. Correction : suppression, et rotation du jeton par précaution.
3. **Les actions sur `@master` (point 2).** Une compromission du dépôt de l'action s'exécuterait aussitôt dans notre pipeline, avec nos secrets. Correction : épinglage par SHA, mises à jour par PR.

Si une seule barrière devait être ajoutée : **un scan d'image bloquant avant le `docker push`**. Aujourd'hui, rien n'empêche de publier une image vulnérable, et c'est elle qui part en production.

### Limites et suites

- **Couverture du DAST :** la baseline ne voit que des 404 (voir TP 5). Prochaine étape : `zap-api-scan.py` avec `openapi.yaml`.
- **Images d'outils épinglées par tag :** Semgrep, Gitleaks, Syft, Grype et ZAP (`:stable`) sont appelés par tag Docker, modifiable. Il faudrait les épingler par digest `sha256`, comme les actions.
- **Avertissements Node.js 20 :** `trivy-action` utilise en interne `actions/cache` sur Node.js 20, désormais forcé en Node.js 24 par GitHub. Sans effet aujourd'hui ; à suivre lors de la prochaine mise à jour de `trivy-action`.
- **Dépendance inutile :** retirer `requests` de `requirements.txt` et `pip` de l'image finale (constats du SBOM).
- **Contrôles qui disparaissent en silence :** l'épisode de DS-0002 montre qu'un changement légitime (le `.dockerignore`) peut désactiver un contrôle sans erreur. La branche piège est utile à rejouer après chaque modification importante du pipeline, en testant **chaque vague séparément** pour éviter l'effet de masquage.
