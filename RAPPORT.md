# RAPPORT DevSecOps · NexaNotes

Nom(s) : Rémi La Roze
Dépôt GitHub : https://github.com/Edouard-LR/nexanotes

## Jour 1 · Pipeline CI, SAST et secrets
- Lien de la première exécution verte : https://github.com/Edouard-LR/nexanotes/actions/runs/47824725579 (CI #1, pull request #1, job `build-test` réussi en 34 s)
- Capture de la protection de branche : voir [TP 1 · Étape 5](#étape-5--protection-de-main) ci-dessous
- Findings Semgrep (règle, fichier:ligne, décision, justification) :
- Findings Gitleaks (règle, fichier, décision, justification) :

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

## Jour 2 · Dépendances, image et IaC
- Nombre de CVE HIGH/CRITICAL avant / après (trivy fs, trivy image) :
- Exceptions déclarées (.trivyignore) et justification :
- Contrôles Checkov en échec avant / après, suppressions justifiées :

## Jour 3 · DAST, SBOM et pipeline complet
- Alertes ZAP avant / après :
- SBOM : nombre de composants, dont transitifs ; composant le plus surprenant :
- Branche piège : quel job a arrêté chaque faille ?
- Mini-audit : non-conformités trouvées et corrections proposées :
