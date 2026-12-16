# PayFlow — Rapport de priorisation des vulnérabilités (P0–P4)

Score = Contexte d'actif × Sévérité × Exploitabilité réelle. Une CVE non atteignable tombe en P4 quel que soit son CVSS ; une CVE activement exploitée (CISA KEV) monte en P0.

## 1. Distribution comparée

| Priorité | Mock enrichi | Trivy SCA réel |
| --- | --- | --- |
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 5 |
| P3 | 3 | 16 |
| P4 | 3 | 7 |

## 2. Classement — jeu mock enrichi (`vuln_export.json`)

| Priorité | Score | CVE | Paquet | Sévérité | CVSS | Exploitabilité | Contexte | SLA |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P0 | 27 | CVE-2024-24762 | python-multipart | CRITICAL | 9.1 | CISA_KEV_EXPLOITED | INTERNET_FACING_CRITICAL | < 24 h |
| P0 | 18 | CVE-2024-47874 | starlette | HIGH | 8.7 | CISA_KEV_EXPLOITED | INTERNET_FACING_CRITICAL | < 24 h |
| P1 | 12 | CVE-2024-37891 | urllib3 | CRITICAL | 9.0 | PUBLIC_POC | INTERNAL_SENSITIVE | 7 jours |
| P1 | 12 | CVE-2024-34064 | jinja2 | HIGH | 7.5 | PUBLIC_POC | INTERNET_FACING_CRITICAL | 7 jours |
| P2 | 8 | CVE-2023-45803 | urllib3 | HIGH | 7.1 | PUBLIC_POC | INTERNAL_SENSITIVE | 30 jours |
| P2 | 6 | CVE-2024-35195 | requests | HIGH | 7.4 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 30 jours |
| P3 | 4 | CVE-2024-22195 | jinja2 | HIGH | 7.2 | PUBLIC_POC | INTERNAL_BATCH | 90 jours |
| P3 | 4 | CVE-2024-53981 | python-multipart | MEDIUM | 5.3 | PUBLIC_POC | INTERNAL_SENSITIVE | 90 jours |
| P3 | 2 | CVE-2023-43804 | urllib3 | HIGH | 7.5 | NO_KNOWN_EXPLOIT | INTERNAL_BATCH | 90 jours |
| P4 | 1 | CVE-2024-47081 | requests | LOW | 3.7 | NO_KNOWN_EXPLOIT | INTERNAL_BATCH | Fermé |
| P4 | 0 | CVE-2024-3094 | xz-utils | CRITICAL | 10.0 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2023-35116 | jackson-databind | CRITICAL | 9.8 | UNREACHABLE | INTERNAL_SENSITIVE | Fermé |

## 3. Classement — export Trivy SCA réel (`payflow-insecure-api`)

| Priorité | Score | CVE | Paquet | Sévérité | CVSS | Exploitabilité | Contexte | SLA |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P2 | 6 | CVE-2024-24762 | python-multipart | HIGH | 7.5 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 30 jours |
| P2 | 6 | CVE-2024-53981 | python-multipart | HIGH | 7.5 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 30 jours |
| P2 | 6 | CVE-2026-24486 | python-multipart | HIGH | 7.5 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 30 jours |
| P2 | 6 | CVE-2026-42561 | python-multipart | HIGH | 7.5 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 30 jours |
| P2 | 6 | CVE-2026-53539 | python-multipart | HIGH | 5.9 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 30 jours |
| P3 | 3 | CVE-2024-56201 | jinja2 | MEDIUM | 8.8 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2025-27516 | jinja2 | MEDIUM | 8.8 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2025-71176 | pytest | MEDIUM | 6.8 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2024-37891 | urllib3 | MEDIUM | 6.5 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2024-56326 | jinja2 | MEDIUM | 6.3 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2024-22195 | jinja2 | MEDIUM | 6.1 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2025-50181 | urllib3 | MEDIUM | 6.1 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2026-40347 | python-multipart | MEDIUM | 5.9 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2024-35195 | requests | MEDIUM | 5.6 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2026-25645 | requests | MEDIUM | 5.5 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2024-34064 | jinja2 | MEDIUM | 5.4 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2026-53537 | python-multipart | LOW | 5.3 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2024-47081 | requests | MEDIUM | 5.3 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2026-53538 | python-multipart | LOW | 4.8 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2023-45803 | urllib3 | MEDIUM | 4.2 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P3 | 3 | CVE-2026-53540 | python-multipart | LOW | 3.7 | NO_KNOWN_EXPLOIT | INTERNET_FACING_CRITICAL | 90 jours |
| P4 | 0 | CVE-2023-43804 | urllib3 | HIGH | 8.1 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2026-97687 | urllib3 | HIGH | 8.1 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2025-66418 | urllib3 | HIGH | 7.5 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2025-66471 | urllib3 | HIGH | 7.5 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2026-21441 | urllib3 | HIGH | 7.5 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2026-97689 | urllib3 | HIGH | 7.5 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
| P4 | 0 | CVE-2026-44431 | urllib3 | HIGH | 5.3 | UNREACHABLE | INTERNET_FACING_CRITICAL | Fermé |
