# Politique de gestion des vulnérabilités · NexaNotes

| | |
|---|---|
| Version | 1.1 · 9 décembre 2026 (épinglage de toutes les actions) |
| Référent sécurité | Rémi La Roze |
| Périmètre | Dépôt `Edouard-LR/nexanotes` : code, dépendances, image Docker, infrastructure as code |
| Révision | À chaque évolution du pipeline, et au moins une fois par semestre |

Cette politique décide de ce que le pipeline CI accepte ou refuse. Elle est versionnée dans le dépôt : toute modification passe par une pull request, comme le code.

## 1. Ce qui bloque (quality gates)

Une pull request ne peut pas être fusionnée dans `main` si l'un de ces contrôles échoue. Chaque job renvoie un code de sortie non nul en cas de finding au-dessus du seuil.

| Job | Outil | Ce qui est analysé | Seuil de blocage |
|---|---|---|---|
| `build-test` | pytest | Tests de l'application | Tout test en échec |
| `sast` | Semgrep (`p/python` + `rules/`) | Code source | Tout finding de sévérité `ERROR` |
| `secrets` | Gitleaks | Tout l'historique Git (`fetch-depth: 0`) | Tout secret détecté hors exception déclarée |
| `sca` | Trivy `fs` | Dépendances déclarées dans `requirements.txt` | CVE `CRITICAL` ou `HIGH` **avec correctif disponible** |
| `image-scan` | Trivy `image` | Image construite : paquets OS, bibliothèques, configuration, secrets | CVE ou erreur de configuration `CRITICAL` ou `HIGH` **avec correctif disponible** |
| `iac` (TP 4) | Checkov | `infra/` (Terraform) et `k8s/` (Kubernetes) | Tout contrôle en échec hors exception déclarée |

Ces jobs sont déclarés comme status checks obligatoires dans le ruleset `protect-main`. La bypass list est vide : la règle s'applique aussi aux administrateurs.

### Vulnérabilités exploitées (KEV) ou à forte probabilité d'exploitation (EPSS)

Une CVE présente dans le catalogue CISA KEV, ou dont le score EPSS est élevé (supérieur à 0,1), est traitée comme bloquante **quelle que soit sa gravité CVSS**, et sa correction est immédiate. Trivy ne filtre pas sur ces critères : le contrôle est fait lors du tri des résultats par le référent sécurité.

### Vulnérabilités sans correctif

Les jobs Trivy utilisent `ignore-unfixed: true` : une CVE sans version corrigée ne bloque pas, car l'équipe ne peut pas la corriger. Elle n'est pas oubliée pour autant :

- elle est revue chaque mois, avec une mesure de contournement si elle est exploitable dans notre contexte ;
- dès qu'un correctif est publié, le pipeline la détecte et devient bloquant automatiquement.

## 2. Délais de correction

Le blocage en CI empêche d'**introduire** une vulnérabilité corrigeable. Les délais ci-dessous s'appliquent aux vulnérabilités **découvertes après coup** dans du code déjà présent sur `main` (nouvelle CVE publiée sur une dépendance existante, par exemple). Ils courent à partir de la détection.

| Gravité | Dans le pipeline | Délai de correction | Exception possible |
|---|---|---|---|
| KEV ou EPSS élevé | Bloquant | Immédiat | Non |
| CRITICAL | Bloquant | 7 jours | Oui, validée par le RSSI, 7 jours maximum |
| HIGH | Bloquant si correctif disponible | 30 jours | Oui, justifiée et datée, 30 jours maximum |
| MEDIUM | Non bloquant | 90 jours | Inscription au backlog de l'équipe |
| LOW | Non bloquant | Au fil de l'eau | Non nécessaire |

**Limite actuelle :** les jobs filtrent sur `CRITICAL,HIGH`. Les vulnérabilités MEDIUM et LOW n'apparaissent donc pas dans le pipeline. Elles sont relevées lors d'un scan local mensuel sans filtre de gravité (`trivy fs .` et `trivy image`).

## 3. Exceptions

Une exception est accordée seulement si aucun correctif compatible n'est disponible, ou si le contrôle ne s'applique pas à notre contexte. Une exception se trace, elle ne se masque pas.

### Contenu obligatoire

Chaque exception, quel que soit l'outil, comporte :

1. l'identifiant exact (CVE, empreinte Gitleaks ou identifiant de contrôle Checkov) ;
2. la justification technique ;
3. le responsable ;
4. le numéro de ticket ;
5. la date d'expiration (sauf pour Gitleaks, voir ci-dessous).

### Format par outil

| Outil | Fichier | Format |
|---|---|---|
| Trivy | `.trivyignore` | Commentaire (justification, responsable, ticket), puis `CVE-AAAA-NNNNN exp:AAAA-MM-JJ` |
| Gitleaks | `.gitleaksignore` | Commentaire (date de révocation), puis l'empreinte exacte copiée depuis le log. Autorisé **uniquement après révocation** du secret chez le fournisseur. Pas d'expiration : le secret révoqué reste dans l'historique |
| Checkov | `.checkov.yaml` | Une ligne par contrôle dans `skip-check`, chacune commentée avec la justification et le ticket |

Exemple pour Trivy :

```
# CVE-2024-34069 : Werkzeug, débogueur interactif
# Jamais activé en production (application servie par gunicorn)
# Resp. : Rémi La Roze · Ticket : SEC-42 · Posée le 2026-12-08 (HIGH : 30 jours maximum)
CVE-2024-34069 exp:2027-01-07
```

### Validation

- Une exception CRITICAL est validée par le RSSI ; une exception HIGH par le référent sécurité.
- Toute modification de `.trivyignore`, `.gitleaksignore`, `.checkov.yaml` ou de ce document passe par une pull request.
- **Limite actuelle :** le projet est maintenu par une seule personne et le ruleset n'exige aucune approbation. Dans une équipe, la revue serait imposée par une approbation obligatoire et un fichier `CODEOWNERS` désignant l'équipe sécurité sur ces fichiers.
- Après chaque ajout d'exception, on vérifie dans le log du pipeline qu'elle s'applique exactement au finding visé : une exception mal écrite ne produit aucune erreur, elle échoue en silence.

## 4. Ce qui est interdit

- Commiter un secret (clé d'API, jeton, mot de passe) dans le code ou la configuration. Les secrets sont fournis par l'environnement ou un coffre.
- Désactiver ou affaiblir un contrôle pour faire passer le pipeline : `continue-on-error: true` sur un job de sécurité, seuil abaissé pour tous, option `--error` ou `exit-code` retirée.
- Poser une exception sans date d'expiration (hors Gitleaks), sans justification ou sans ticket.
- Fusionner sans passer par une pull request, contourner les status checks obligatoires ou forcer un push sur `main`.
- Utiliser `pull_request_target` avec un checkout du code d'une fork.
- Livrer une image ou un manifest avec un tag flottant (`latest`).
- Exécuter un conteneur en `root` ou en mode `privileged: true`. Écarts connus à la date de cette version : le `Dockerfile` (corrigé au TP 3, étape 6) et `k8s/deployment.yaml` (corrigé au TP 4).

### Actions GitHub

- **Toutes** les actions, officielles (`actions/`, `github/`) comme tierces, sont épinglées par SHA complet de commit, version en commentaire (exemple : `aquasecurity/trivy-action@57a97c7e… # v0.35.0`). Un tag peut être déplacé vers un autre code ; un SHA est immuable. C'est ce qui a protégé les workflows épinglés lors de la compromission de Trivy en mars 2026.
- Les mises à jour des SHA sont faites de façon contrôlée, par pull request (Dependabot à mettre en place).

## 5. Limites connues du dispositif

- **Dépendances transitives :** `sca` ne lit que `requirements.txt`, qui déclare les dépendances directes. Une dépendance transitive (par exemple urllib3, installée par requests) n'y est pas visible. Elle est couverte par `image-scan`, qui analyse ce qui est réellement installé. Amélioration prévue : versionner un lockfile qui fige toutes les dépendances.
- **KEV et EPSS :** pas de contrôle automatique dans le pipeline, tri manuel (section 1).
- **MEDIUM et LOW :** non visibles dans le pipeline, scan local mensuel (section 2).
- **Revue des exceptions :** non imposée techniquement tant que le projet est maintenu par une seule personne (section 3).
