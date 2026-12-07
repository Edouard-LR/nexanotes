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
- Nombre de CVE HIGH/CRITICAL avant / après (trivy fs, trivy image) :
- Exceptions déclarées (.trivyignore) et justification :
- Contrôles Checkov en échec avant / après, suppressions justifiées :

## Jour 3 · DAST, SBOM et pipeline complet
- Alertes ZAP avant / après :
- SBOM : nombre de composants, dont transitifs ; composant le plus surprenant :
- Branche piège : quel job a arrêté chaque faille ?
- Mini-audit : non-conformités trouvées et corrections proposées :
