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
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** *(e.g. `fastapi` → `starlette`, `requests` → `urllib3`)*
* **Reachability assessment methodology:** *(how to verify whether a vulnerable function is actually reachable at runtime)*

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
