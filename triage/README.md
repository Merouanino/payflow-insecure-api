# Moteur de triage des vulnérabilités (`prioritize.py`)

Ce document explique ce que fait `prioritize.py`, ce qui a été ajouté au squelette
fourni, et la pertinence de chaque choix.

## 1. Pourquoi un moteur de triage

Un scanner SCA (Trivy) classe par **CVSS** et **sévérité**. Deux CVE « HIGH »
sont alors indifférenciées, alors que leur risque réel peut être opposé : une
faille CVSS 10.0 dans une bibliothèque jamais exécutée est inoffensive, tandis
qu'une faille CVSS 7.0 activement exploitée sur un service exposé est une
urgence. Le triage réintroduit ce que le scanner ignore : **exposition de
l'actif, exploitation réelle, atteignabilité du code**.

## 2. Le modèle de score

```
Score = Contexte_Actif (1..3) × Sévérité_CVSS (1..3) × Exploitabilité_Réelle (0..3)
```

| Dimension | Valeurs | Source |
| --- | --- | --- |
| Contexte d'actif | INTERNET_FACING_CRITICAL 3, INTERNAL_SENSITIVE 2, INTERNAL_BATCH 1 | `triage_context.json` / mock |
| Sévérité | CRITICAL 3, HIGH 2, MEDIUM/LOW 1 | Trivy / mock |
| Exploitabilité | CISA_KEV 3, PUBLIC_POC 2, NO_KNOWN_EXPLOIT 1, **UNREACHABLE 0** | contexte + live |

Matrice de priorité : P0 ≥ 18 (SLA < 24 h), P1 12–17 (7 j), P2 6–11 (30 j),
P3 2–5 (90 j), P4 0–1 (fermé). Le facteur exploitabilité pouvant valoir **0**,
une CVE non atteignable tombe mécaniquement en P4, quel que soit son CVSS.

## 3. Ce qui a été implémenté (les 3 TODO du squelette)

- **`parse_trivy_report()`** : lit l'export Trivy JSON (`trivy_initial_report.json`),
  extrait CVE, paquet, version, sévérité et CVSS v3, et normalise au même schéma
  que le mock. Bascule sur le SARIF Trivy si le JSON est absent.
- **`evaluate_vulnerability()`** : applique le score C×S×E et attribue priorité,
  SLA et action.
- **`generate_markdown_report()`** : produit `report_p0_p4.md` avec la distribution
  comparée (mock vs Trivy réel) et les deux classements triés par score décroissant.

## 4. Les ajouts au-delà du squelette, et leur pertinence

- **`triage_context.json` (atteignabilité hors-ligne).** L'atteignabilité est la
  seule dimension qu'aucune API ne fournit : c'est de l'analyse de code. On la
  déclare donc dans un fichier versionné et auditable. Ici, les CVE `urllib3`
  sont marquées non atteignables car l'application ne réalise aucun appel HTTP
  sortant.
- **Mode `--live` (CISA KEV + EPSS + NVD).** Enrichit chaque CVE réelle :
  présente dans la liste CISA KEV → exploitée (3) ; sinon EPSS ≥ 0.10 → PoC
  probable (2). La clé NVD (variable `NVD_API_KEY`) fiabilise le CVSS et relève
  les limites de débit. **L'atteignabilité prime** : une CVE déclarée non
  atteignable reste à 0 même si elle est dans KEV — on ne perd pas de temps sur
  du code mort.
- **Mode `--sarif` (vue unifiée multi-outils).** Agrège les SARIF Semgrep, Checkov
  et Trivy image dans le même classement. Limite assumée et documentée dans le
  rapport : ces findings n'ont ni statut KEV ni atteignabilité, donc leur
  exploitabilité est neutre et le tri se fait par contexte × sévérité. Le SARIF
  ne remplace pas l'export Trivy JSON pour la SCA, plus riche.
- **`https_only_opener()`.** Les appels réseau passent par un opener limité à
  HTTPS (pas de `file://` ni `ftp://`) au lieu de `urllib.request.urlopen`. C'est
  à la fois plus sûr et conforme au gate Semgrep (`dynamic-urllib-use`).

## 5. Sécurité des secrets

La clé NVD n'est **jamais** écrite dans le code ni dans un fichier commité : elle
est lue dans `NVD_API_KEY`. Le gate Gitleaks la bloquerait de toute façon. C'est
cohérent avec l'externalisation des secrets du module 1.

## 6. Utilisation

```bash
# Hors-ligne (déterministe, pour la correction)
python triage/prioritize.py

# Live : enrichissement KEV + EPSS (+ NVD si la clé est présente)
export NVD_API_KEY="..."        # PowerShell : $env:NVD_API_KEY = "..."
python triage/prioritize.py --live

# Vue unifiée multi-outils
python triage/prioritize.py --live --sarif triage/trivy_initial_report.json
```

## 7. Limites

- L'atteignabilité est déclarative : elle reflète une analyse humaine, à tenir à
  jour quand le code évolue.
- EPSS et KEV évoluent dans le temps ; un rapport `--live` est daté du jour de
  son exécution.
