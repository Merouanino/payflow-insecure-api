#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparaison : jeu mock enrichi vs. export Trivy SCA réel.

Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
  P0 >= 18  -> SLA < 24 h
  P1 12..17 -> SLA 7 j
  P2 6..11  -> SLA 30 j
  P3 2..5   -> SLA 90 j
  P4 0..1   -> Fermé (faux positif / non atteignable)

Deux modes :
  - hors-ligne (défaut) : exploitabilité lue dans triage_context.json ;
  - --live : enrichit chaque CVE réelle via CISA KEV + EPSS (et NVD pour le CVSS,
    clé lue dans la variable d'environnement NVD_API_KEY — jamais en dur).
Entrées SARIF multi-outils en option (--sarif), pour une vue unifiée triée.
"""

import argparse
import json
import urllib.request
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

PRIORITY_MATRIX = [
    (18, "P0", "< 24 h", "Remédiation immédiate"),
    (12, "P1", "7 jours", "Correctif planifié en urgence"),
    (6, "P2", "30 jours", "Correctif au prochain cycle"),
    (2, "P3", "90 jours", "Backlog suivi"),
    (0, "P4", "Fermé", "Faux positif / non atteignable"),
]

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
CONTEXT_FILE = BASE_DIR / "triage_context.json"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"

EPSS_POC_THRESHOLD = 0.10
KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


# --------------------------------------------------------------------------- #
# Réseau : opener restreint à HTTPS (pas de file://, ftp://), pour rester sûr
# --------------------------------------------------------------------------- #
def _https_only_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    return opener


def _get_json(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 20) -> Any:
    if not url.lower().startswith("https://"):
        raise ValueError("Seules les URL HTTPS sont autorisées")
    request = urllib.request.Request(url, headers=headers or {})
    opener = _https_only_opener()
    with opener.open(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


# --------------------------------------------------------------------------- #
# Chargement du contexte (atteignabilité + contexte d'actif, hors-ligne)
# --------------------------------------------------------------------------- #
def load_context(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"default_context": "INTERNET_FACING_CRITICAL", "default_asset": "payflow-insecure-api", "overrides": {}}
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


# --------------------------------------------------------------------------- #
# Enrichissement live : CISA KEV + EPSS
# --------------------------------------------------------------------------- #
def load_kev() -> set:
    try:
        data = _get_json(KEV_FEED_URL)
        return {item["cveID"] for item in data.get("vulnerabilities", [])}
    except Exception as exc:  # noqa: BLE001 — dégradation volontaire si réseau indisponible
        print(f"[live] KEV indisponible ({exc}); exploitabilité non enrichie par KEV.")
        return set()


def load_epss(cve_ids: List[str]) -> Dict[str, float]:
    scores: Dict[str, float] = {}
    unique = sorted({c for c in cve_ids if c.upper().startswith("CVE-")})
    for start in range(0, len(unique), 100):
        batch = unique[start:start + 100]
        query = urllib.parse.urlencode({"cve": ",".join(batch)})
        try:
            data = _get_json(f"{EPSS_API_URL}?{query}")
            for row in data.get("data", []):
                scores[row["cve"]] = float(row.get("epss", 0.0))
        except Exception as exc:  # noqa: BLE001
            print(f"[live] EPSS indisponible pour un lot ({exc}).")
    return scores


def nvd_cvss(cve_id: str, api_key: Optional[str]) -> Optional[float]:
    headers = {"apiKey": api_key} if api_key else {}
    try:
        data = _get_json(f"{NVD_API_URL}?cveId={urllib.parse.quote(cve_id)}", headers=headers)
        for vuln in data.get("vulnerabilities", []):
            metrics = vuln.get("cve", {}).get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30"):
                if metrics.get(key):
                    return float(metrics[key][0]["cvssData"]["baseScore"])
    except Exception as exc:  # noqa: BLE001
        print(f"[live] NVD indisponible pour {cve_id} ({exc}).")
    return None


def decide_exploitability(cve_id: str, reachable: bool, kev: set, epss: Dict[str, float]) -> str:
    # L'atteignabilité prime : une CVE non atteignable est fermée quel que soit le CVSS.
    if not reachable:
        return "UNREACHABLE"
    if cve_id in kev:
        return "CISA_KEV_EXPLOITED"
    if epss.get(cve_id, 0.0) >= EPSS_POC_THRESHOLD:
        return "PUBLIC_POC"
    return "NO_KNOWN_EXPLOIT"


# --------------------------------------------------------------------------- #
# Parsing de l'export Trivy (JSON préféré, SARIF en secours)
# --------------------------------------------------------------------------- #
def _cvss_from_trivy(vuln: Dict[str, Any]) -> float:
    cvss = vuln.get("CVSS") or {}
    for vendor in ("nvd", "redhat", "ghsa"):
        score = cvss.get(vendor, {}).get("V3Score")
        if isinstance(score, (int, float)):
            return float(score)
    for vendor_data in cvss.values():
        score = vendor_data.get("V3Score")
        if isinstance(score, (int, float)):
            return float(score)
    return {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}.get(vuln.get("Severity", "").upper(), 0.0)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if trivy_json_path.exists():
        with trivy_json_path.open("r", encoding="utf-8") as handle:
            report = json.load(handle)
        for result in report.get("Results", []) or []:
            for vuln in result.get("Vulnerabilities", []) or []:
                findings.append({
                    "cve_id": vuln.get("VulnerabilityID", "UNKNOWN"),
                    "package": vuln.get("PkgName", "-"),
                    "installed_version": vuln.get("InstalledVersion", "-"),
                    "fixed_version": vuln.get("FixedVersion", ""),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": (vuln.get("Severity") or "UNKNOWN").upper(),
                    "cvss_score": _cvss_from_trivy(vuln),
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": (vuln.get("Title") or vuln.get("Description") or "")[:120],
                })
    elif trivy_sarif_path.exists():
        findings = _parse_sarif(trivy_sarif_path, source="trivy", default_context=default_context)
    else:
        print("[trivy] Aucun export trouvé (ni JSON ni SARIF).")
    return findings


# --------------------------------------------------------------------------- #
# Chargement SARIF générique (Trivy image, Semgrep, Checkov)
# --------------------------------------------------------------------------- #
def _severity_from_sarif(level: str, security_severity: Optional[str]) -> str:
    if security_severity:
        try:
            score = float(security_severity)
        except ValueError:
            score = 0.0
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"
    return {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}.get(level, "MEDIUM")


def _parse_sarif(path: Path, source: str, default_context: str) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        document = json.load(handle)
    findings: List[Dict[str, Any]] = []
    for run in document.get("runs", []):
        rules = {}
        for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
            rules[rule.get("id")] = rule.get("properties", {}) or {}
        tool_name = run.get("tool", {}).get("driver", {}).get("name", source)
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "UNKNOWN")
            props = rules.get(rule_id, {})
            sec_sev = props.get("security-severity")
            locations = result.get("locations", [])
            uri = ""
            if locations:
                uri = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
            is_cve = rule_id.upper().startswith("CVE-")
            findings.append({
                "cve_id": rule_id,
                "package": uri or "-",
                "installed_version": "-",
                "fixed_version": "",
                "asset_name": tool_name,
                "asset_context": default_context,
                "severity": _severity_from_sarif(result.get("level", "warning"), sec_sev),
                "cvss_score": float(sec_sev) if sec_sev else 0.0,
                "exploitability": "NO_KNOWN_EXPLOIT",
                "notes": f"[{tool_name}] " + (result.get("message", {}).get("text", "") or "")[:110],
                "source": tool_name,
                "is_cve": is_cve,
            })
    return findings


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES.get(vuln.get("asset_context", ""), 1)
    sev_score = SEVERITY_SCORES.get(vuln.get("severity", "").upper(), 1)
    exp_score = EXPLOITABILITY_SCORES.get(vuln.get("exploitability", "NO_KNOWN_EXPLOIT"), 1)
    score = ctx_score * sev_score * exp_score
    priority, sla, action = "P4", "Fermé", "Faux positif / non atteignable"
    for threshold, prio, sla_value, action_value in PRIORITY_MATRIX:
        if score >= threshold:
            priority, sla, action = prio, sla_value, action_value
            break
    enriched = dict(vuln)
    enriched.update({
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": score,
        "priority": priority,
        "sla": sla,
        "action": action,
    })
    return enriched


def apply_context_and_live(
    findings: List[Dict[str, Any]],
    context: Dict[str, Any],
    live: bool,
    api_key: Optional[str],
) -> List[Dict[str, Any]]:
    overrides = context.get("overrides", {})
    kev: set = set()
    epss: Dict[str, float] = {}
    if live:
        kev = load_kev()
        epss = load_epss([f["cve_id"] for f in findings])
    for finding in findings:
        override = overrides.get(finding["cve_id"], {})
        if "asset_context" in override:
            finding["asset_context"] = override["asset_context"]
        reachable = override.get("reachable", True)
        if live:
            if finding["cvss_score"] in (0.0, None):
                nvd_score = nvd_cvss(finding["cve_id"], api_key)
                if nvd_score is not None:
                    finding["cvss_score"] = nvd_score
            finding["exploitability"] = decide_exploitability(finding["cve_id"], reachable, kev, epss)
        elif not reachable:
            finding["exploitability"] = "UNREACHABLE"
        elif "exploitability" in override:
            finding["exploitability"] = override["exploitability"]
    return findings


# --------------------------------------------------------------------------- #
# Rapport Markdown
# --------------------------------------------------------------------------- #
def _distribution(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {p: 0 for p in ("P0", "P1", "P2", "P3", "P4")}
    for row in results:
        counts[row["priority"]] += 1
    return counts


def _ranking_table(results: List[Dict[str, Any]]) -> str:
    lines = [
        "| Priorité | Score | CVE | Paquet | Sévérité | CVSS | Exploitabilité | Contexte | SLA |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in results:
        lines.append(
            f"| {row['priority']} | {row['score']} | {row['cve_id']} | {row['package']} | "
            f"{row['severity']} | {row.get('cvss_score', 0)} | {row['exploitability']} | "
            f"{row['asset_context']} | {row['sla']} |"
        )
    return "\n".join(lines)


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
    sarif_results: Optional[List[Dict[str, Any]]] = None,
) -> None:
    mock_dist = _distribution(mock_results)
    trivy_dist = _distribution(trivy_results)
    parts = [
        "# PayFlow — Rapport de priorisation des vulnérabilités (P0–P4)",
        "",
        "Score = Contexte d'actif × Sévérité × Exploitabilité réelle. "
        "Une CVE non atteignable tombe en P4 quel que soit son CVSS ; "
        "une CVE activement exploitée (CISA KEV) monte en P0.",
        "",
        "## 1. Distribution comparée",
        "",
        "| Priorité | Mock enrichi | Trivy SCA réel |",
        "| --- | --- | --- |",
    ]
    for prio in ("P0", "P1", "P2", "P3", "P4"):
        parts.append(f"| {prio} | {mock_dist[prio]} | {trivy_dist[prio]} |")
    parts += [
        "",
        "## 2. Classement — jeu mock enrichi (`vuln_export.json`)",
        "",
        _ranking_table(mock_results),
        "",
        "## 3. Classement — export Trivy SCA réel (`payflow-insecure-api`)",
        "",
        _ranking_table(trivy_results),
        "",
    ]
    if sarif_results:
        parts += [
            "## 4. Vue unifiée multi-outils (SARIF)",
            "",
            "Findings SAST/IaC/image agrégés depuis les SARIF. Note : ces findings "
            "ne portent pas de statut KEV ni d'atteignabilité ; l'exploitabilité y est "
            "neutre, le tri se fait par contexte × sévérité.",
            "",
            _ranking_table(sarif_results),
            "",
        ]
    output_path.write_text("\n".join(parts), encoding="utf-8")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _sort(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(results, key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)


def main() -> None:
    import os

    parser = argparse.ArgumentParser(description="PayFlow — moteur de triage P0–P4")
    parser.add_argument("--live", action="store_true", help="Enrichir via CISA KEV + EPSS (+ NVD si NVD_API_KEY)")
    parser.add_argument("--sarif", nargs="*", default=[], help="Fichiers SARIF supplémentaires (semgrep, checkov, trivy image)")
    parser.add_argument("-o", "--output", default=str(OUTPUT_REPORT), help="Chemin du rapport Markdown")
    args = parser.parse_args()

    context = load_context(CONTEXT_FILE)
    default_asset = context.get("default_asset", "payflow-insecure-api")
    default_context = context.get("default_context", "INTERNET_FACING_CRITICAL")
    api_key = os.environ.get("NVD_API_KEY")
    if args.live and not api_key:
        print("[live] NVD_API_KEY absente : enrichissement KEV/EPSS seul (CVSS depuis Trivy).")

    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = _sort([evaluate_vulnerability(v) for v in mock_raw])

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE, default_asset, default_context)
    trivy_raw = apply_context_and_live(trivy_raw, context, args.live, api_key)
    trivy_results = _sort([evaluate_vulnerability(v) for v in trivy_raw])

    sarif_results = None
    if args.sarif:
        aggregated: List[Dict[str, Any]] = []
        for sarif_path in args.sarif:
            aggregated += _parse_sarif(Path(sarif_path), source=Path(sarif_path).stem, default_context=default_context)
        aggregated = apply_context_and_live(aggregated, context, args.live, api_key)
        sarif_results = _sort([evaluate_vulnerability(v) for v in aggregated])

    print(f"[mock]  {len(mock_results)} vulnérabilités triées.")
    print(f"[trivy] {len(trivy_results)} vulnérabilités réelles triées.")
    if sarif_results is not None:
        print(f"[sarif] {len(sarif_results)} findings multi-outils triés.")

    generate_markdown_report(mock_results, trivy_results, Path(args.output), sarif_results)
    print(f"Rapport généré : {args.output}")


if __name__ == "__main__":
    main()
