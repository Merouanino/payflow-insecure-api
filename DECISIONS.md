# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *Merouane / Romi*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** `.env` (commit `2a17b1d`) supprimé de tout l'historique. Dans `app/config.py` (commits `5ec73e6`, `4459a2a`, `04250af`), 4 secrets remplacés : clé JWT, webhook Stripe, webhook Discord, token GitHub. Gitleaks : 6 secrets avant, **0 après**.
* **TruffleHog :** token GitHub temporaire sans permission, détecté `Verified` en local (`verified_secrets: 1`), puis révoqué. Nouveau scan le 16/12/2026 : `0 verified`. La révocation passe avant la purge, car le secret a pu être copié (clone, fork, cache GitHub) : seule la révocation le rend inutilisable.
* **`.gitleaks.toml` allowlist rationale:** exception limitée à la fausse clé de `tests/test_api.py` : il faut la bonne règle, le bon fichier **et** la bonne valeur. Une autre clé dans ce fichier, ou la même clé ailleurs, reste bloquée.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** `GET /invoices/{invoice_id}/etag`, `app/main.py`, règle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (CWE-327). Les 3 autres findings de `main.py` étaient de vraies failles, corrigées : injection SQL (requête paramétrée), injection de commande (`subprocess` supprimé, hôte validé en liste blanche), désérialisation YAML (`yaml.safe_load`). Gate Semgrep : 8 findings avant (dont `missing-user` sur le Dockerfile, traité au module 4), **0 après** sur son périmètre ; 3 tests de non-régression dans `security_tests/`, `tests/` inchangé. `tests.yml` (fourni par le lab, non modifiable) est exclu de la gate : ses actions non épinglées par SHA sont un risque supply chain accepté et visible dans Code scanning.
* **Source → Sink Analysis & Business Rationale:** la source `invoice_id` ne sert qu'à une requête paramétrée ; le MD5 hache `invoice_id:amount:currency`, des données publiques de la facture, sans secret ni signature. L'ETag sert au cache HTTP et le CDN attend **32 caractères hexadécimaux** (test de contrat) : passer à SHA-256 casserait ce contrat sans gain, une collision ne coûtant qu'un cache invalide. Annotation : `# nosemgrep` avec l'identifiant exact de la règle (jamais nu, il masquerait toutes les règles de la ligne) et un commentaire qui renvoie ici. Alternative écartée : `hashlib.md5(..., usedforsecurity=False)`, que la règle exclut déjà par un `pattern-not`.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** `fastapi` → `starlette`. starlette n'est pas listée dans `requirements.txt` mais installée comme dépendance transitive. Le scan Trivy `fs` ne la voyait pas (0.35.1, 3 HIGH) ; le scan de l'image (module 4) oui. Elle est corrigée en contraignant fastapi dans `requirements.in`, jamais en éditant le lock. Le lockfile hashé épingle désormais toutes les transitives. Bilan : 12 HIGH avant, 0 HIGH corrigeable après.
* **Reachability assessment methodology:** une CVE n'est un risque réel que si le code appelle la fonction vulnérable. Méthode : localiser le point vulnérable dans la dépendance, puis vérifier s'il est atteint depuis un endpoint. Exemple : la CVE `python-multipart` ne concerne que le parsing de formulaires multipart, que PayFlow n'expose pas directement — impact réel faible malgré un HIGH. On corrige par hygiène, mais la priorisation (module 6) en tient compte.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1240 | ~155 |
| **Runtime User (`UID`)** | `root (0)` | `appuser (10001)` |
| **Shell / `curl` / `nc` Present** | Yes | `/bin/sh` oui (slim) ; curl / wget / nc / vim **non** |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 480 H / 6 C (OS) + 15 H (Python) | **0 / 0** |

Image finale `python:3.12-slim` (parité Python 3.12 avec les tests) plutôt que distroless. Multi-stage avec venv runtime épinglé par hash (`--require-hashes`), utilisateur non-root dédié, `apt-get upgrade` pour purger les CVE de la base Debian, et `.dockerignore` qui sort `.git` de l'image (l'historique des secrets n'est donc plus distribué avec l'image). Limite assumée de slim : un shell `/bin/sh` subsiste.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*

---

## 6. IaC — Checkov (`infra/`)
* **Terraform & Kubernetes:** 42 échecs avant (23 + 19), **0 après**. Corrigé : bucket privé et versionné, base en IP privée avec SSL et sauvegardes, SSH limité à IAP, conteneur non-root en lecture seule. Deux exceptions justifiées dans le code : `CKV_GCP_62` (le bucket de logs ne peut pas se journaliser lui-même) et `CKV_K8S_43` (image pas encore publiée, donc pas de digest).
