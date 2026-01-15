#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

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

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """
    TODO:
    Parse the real Trivy SCA report generated in Track 3:
    - If `trivy_json_path` exists (`trivy fs --format json`), extract for each CVE:
      `VulnerabilityID`, `PkgName`, `InstalledVersion`, `Severity`, and CVSS v3 score (if available).
    - Otherwise, if `trivy_sarif_path` exists (SARIF format), extract `ruleId` and severity
      from `runs[].results[]` and `runs[].tool.driver.rules[]`.
    - Attach `asset_name = default_asset`, `asset_context = default_context`, and
      `exploitability = "NO_KNOWN_EXPLOIT"` (or enrich with CISA KEV / reachability metadata).
    - Return a normalized list matching the schema of `vuln_export.json`.
    """
    raise NotImplementedError("Implement parse_trivy_report() to ingest your real Trivy SCA output!")


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """
    TODO:
    1. Look up ctx_score, sev_score, and exp_score from the lookup tables above.
    2. Calculate total_score = ctx_score * sev_score * exp_score.
    3. Assign `priority` (P0..P4), `sla`, and `action` according to the risk matrix.
    4. Return an enriched dictionary ready for sorting and Markdown reporting.
    """
    raise NotImplementedError("Implement evaluate_vulnerability() for Track 6!")


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    """
    TODO:
    Generate `triage/report_p0_p4.md` containing 3 sections:
    1. Comparative Summary (P0, P1, P2, P3, P4 counts: Enriched Mock vs. Real Trivy SCA).
    2. Detailed Ranking — Enriched Mock Dataset (`vuln_export.json`) sorted by descending score.
    3. Detailed Ranking — Real Trivy SCA Output (`payflow-insecure-api`) sorted by descending score.
    """
    raise NotImplementedError("Implement generate_markdown_report() for Track 6!")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
