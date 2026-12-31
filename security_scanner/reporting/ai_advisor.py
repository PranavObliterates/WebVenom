"""Optional Gemini advice based on classification metadata and local fallback text."""
import ast
import math
from itertools import islice
import textwrap
import os
import re
import sys
import json
from collections import Counter
from typing import Optional, Dict, List
from ..models.scan_result import ScanResult
from ..verification.evidence import control_overview
from ..models.finding import Finding, Severity
from .privacy import redact_text
from ..models.owasp import category_for, DEFAULT_EDITION

_SEV_SORT = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def get_session_api_key(api_key: Optional[str] = None, prompt_if_missing: bool = True) -> Optional[str]:
    """Retrieve the Gemini API key for this session only.

    The key is stored only in memory for the life of the process.
    It is never written to disk, config files, or git.
    """
    if api_key and api_key.strip():
        return api_key.strip()

    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key

    if prompt_if_missing and sys.stdin.isatty():
        import getpass
        try:
            print("\n[AI Security Advisor] Gemini API key required for AI-generated PDF report.")
            print("(The key is kept in process memory for this session only — never saved to disk.)")
            entered = getpass.getpass("Enter Gemini API Key (press Enter to skip): ").strip()
            if entered:
                return entered
        except (KeyboardInterrupt, EOFError):
            return None

    return None


def _call_gemini(prompt: str, key: str, timeout: int = 30) -> str:
    """Send a prompt to Gemini and return the response text.

    Uses the google-genai SDK when available, falling back to direct REST.
    """
    try:
        from google import genai
    except ImportError:
        genai = None

    if genai is not None:
        # An SDK error can happen after dispatch. Never resend that prompt via REST.
        client = genai.Client(api_key=key)
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
        )
        return response.text or ""

    # REST fallback (lazy import avoids pulling http/email/ssl on non-AI runs)
    import urllib.request

    url = (
        "https://generativelanguage.googleapis.com/v1beta/"
        "models/gemini-2.5-flash:generateContent"
    )
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data["candidates"][0]["content"]["parts"][0]["text"]


def _strip_code_fences(text: str) -> str:
    """Remove optional outer markdown triple-backtick fences from code blocks."""
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    lines = stripped.splitlines()
    if len(lines) >= 2 and lines[-1].strip() == "```":
        return "\n".join(lines[1:-1]).strip()
    return "\n".join(lines[1:]).strip()


# ─────────────────────────────────────────────────────────────────────────────
# HIGH-LEVEL SUMMARY  (executive + risk + roadmap)
# ─────────────────────────────────────────────────────────────────────────────

def _safe_metadata(finding: Finding):
    cwe = finding.cwe if re.fullmatch(r"CWE-[0-9]{1,6}", finding.cwe or "") else "unspecified"
    status = finding.status if finding.status in ("potential", "confirmed", "informational") else "unspecified"
    source = finding.source if finding.source in ("SAST", "DAST", "CONTROL") else "unspecified"
    return cwe, status, source


# Choose the subject using the current taxonomy, even for a legacy report.
# Only these fixed strings may supply review context to an external model.
_REVIEW_FOCUS = {
    "A04": (
        "Check the approved provider and operation. For writes, verify that errors and "
        "timeouts cause rollback. For signed records, check signer and version before "
        "admission. Never request keys or secret values."
    ),
    "A06": (
        "State the business invariant. Compare allowed and denied transitions "
        "with persisted state after rollback or retry."
    ),
    "A08": (
        "Check the trusted manifest, exact artifact version and verification order "
        "before activation. A digest alone cannot authenticate its source."
    ),
    "A02": (
        "Compare effective production settings against the approved configuration. "
        "Separate observed settings from deployment assumptions."
    ),
    "A05": (
        "Identify the interpreter context if known. Verify separation of data and "
        "instructions with parameter binding or context-specific encoding."
    ),
    "A03": (
        "Reconcile direct and transitive versions with approved repositories, "
        "support dates and tested update paths. Never invent advisories."
    ),
}


def _review_focus(finding):
    category = category_for(finding, DEFAULT_EDITION).split(":", 1)[0]
    return _REVIEW_FOCUS.get(category, "Verify the intended policy with a local regression test.")


def generate_ai_security_summary(result: ScanResult, api_key: Optional[str] = None) -> Dict[str, str]:
    """Generate a high-level AI security assessment: executive summary,
    attack-surface analysis, and prioritised remediation roadmap.

    Returns a dict with keys:
        executive_summary, risk_assessment, remediation_plan, full_text
    """
    # Missing evidence and local policy decisions need exact counts, even
    # if a caller has opted into optional advice for individual findings.
    if (
        result.control_results
        or result.incomplete
        or not result.findings
        or any(f.source == "CONTROL" for f in result.findings)
        or any(type(n) is not int or n < 0 for n in (result.routes_scanned, result.routes_tested))
        or type(result.scan_duration_seconds) not in (int, float)
        or not 0 <= result.scan_duration_seconds < math.inf
    ):
        return _generate_fallback_summary(result)
    key = get_session_api_key(api_key, prompt_if_missing=False)
    if not key:
        return _generate_fallback_summary(result)

    # Build a tightly structured finding digest (capped at 30 findings)
    finding_lines = []
    for i, f in enumerate(result.findings[:30], 1):
        cwe, status, _ = _safe_metadata(f)
        finding_lines.append(
            f"{i}. [{f.severity.value}] {f.vuln_type.value}  "
            f"OWASP: {category_for(f, result.owasp_edition)}; CWE: {cwe}; status: {status}"
        )
    finding_digest = "\n\n".join(finding_lines)
    focus = "\n".join(dict.fromkeys(_review_focus(f) for f in result.findings[:30]))

    prompt = f"""You are a Principal Application Security Architect producing a formal security audit report.

SCAN COVERAGE: {result.routes_scanned} routes  |  {result.routes_tested} dynamically tested
FINDINGS: {len(result.findings)} total — CRITICAL: {result.critical_count}  HIGH: {result.high_count}  MEDIUM: {result.medium_count}  LOW: {result.low_count}
SCAN DURATION: {result.scan_duration_seconds:.2f}s

FINDING DIGEST (first {len(finding_lines)} of {len(result.findings)}):
{finding_digest}

REVIEW QUESTIONS FOR THE REPORTED CLASSES:
{focus}
Treat these as checks to perform, never evidence of an observed failure.
Preserve potential versus confirmed status. Do not infer exploitability,
compliance or successful remediation. Do not supply attack instructions.

Write a professional security audit report with EXACTLY these three sections.
Ground every statement in the actual findings above. Do not invent issues not listed.

### 1. Executive Summary
Two to three paragraphs for a non-technical audience. State the overall security
scope, the most severe reported categories, and possible consequences if confirmed.
Reference vulnerability types and counts only.

### 2. Attack Surface & Risk Analysis
For each CRITICAL and HIGH finding: explain typical risks of the class. No actual source-to-sink flow, code or affected resource has been supplied; do not infer them.

### 3. Prioritised Remediation Roadmap
A numbered, sprint-ready action plan. Order items by reported severity and identify evidence needed for verification.
For each action, state a generic remediation option and verification steps. Reference specific findings by their number above.

Write in clear, formal prose. Do not add sections, preamble, or commentary outside
these three headings.
"""

    try:
        text = redact_text(_call_gemini(prompt, key))
        if not text.strip():
            return _generate_fallback_summary(result)
        return _parse_ai_sections(text, result)
    except Exception as exc:
        return _generate_fallback_summary(result, error_msg=type(exc).__name__)


# ─────────────────────────────────────────────────────────────────────────────
# PER-FINDING DEEP ANALYSIS  (code-specific remediation layer)
# ─────────────────────────────────────────────────────────────────────────────

def generate_per_finding_analysis(
    findings: List[Finding],
    app_name: str,
    api_key: Optional[str] = None,
    max_findings: int = 20,
    owasp_edition: str = DEFAULT_EDITION,
) -> Dict[int, Dict[str, str]]:
    """Request generic, unverified advisory text; withhold generated code.

    Only bounded classification metadata is sent. The selected OWASP edition
    and evidence status remain deterministic, including on provider failure.
    """
    if type(max_findings) is not int or max_findings < 0:
        raise ValueError("Expected a nonnegative integer advice limit")
    if not max_findings:
        return {}
    key = get_session_api_key(api_key, prompt_if_missing=False)
    if not key:
        return {}

    results: Dict[int, Dict[str, str]] = {}
    targets = (
        (idx, f)
        for idx, f in enumerate(findings)
        if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
    )

    for original_idx, finding in islice(targets, min(max_findings, sys.maxsize)):
        cwe, status, source = _safe_metadata(finding)
        prompt = f"""You are a senior application security engineer writing a security advisory for a developer.

VULNERABILITY CLASS: {finding.vuln_type.value}  ({category_for(finding, owasp_edition)})
SEVERITY: {finding.severity.value}
DETECTION METHOD: {source}

CWE: {cwe}
STATUS: {status}
REVIEW FOCUS: {_review_focus(finding)}
If the method is CONTROL, this is a supplied policy comparison. Treat any mismatch
as a reason to inspect the fixture and decision. No application scan is implied.
Keep the recorded status. Do not claim exploitability, compliance or a verified fix.
Give one local regression check and its expected safe outcome. Avoid attack instructions.
No source code, endpoint, or credential data is transmitted. Give generic examples only; do not claim a verified fix.

Write a concise, technically accurate developer advisory in EXACTLY these three sections.
Use prose only and omit code.
Ground claims only in the vulnerability classification and evidence status above.

### Technical Detail
In 3–5 sentences: explain typical vulnerabilities of this class, without claiming a specific source line is vulnerable.
Explain the vulnerability class without inventing a code path.

### Why This Fix Works
Describe a defensive change, the property it should preserve and one local test
the application owner could use to verify it. Keep suggestions conditional.

### OWASP & CWE Mapping
Use only the supplied OWASP Top 10 ({owasp_edition}) category and CWE. Leave missing identifiers unspecified.

Respond only with these four sections. No preamble or closing remarks.
"""

        try:
            text = redact_text(_call_gemini(prompt, key, timeout=25))
            if not text.strip():
                raise ValueError("Empty advice")
            parsed = _parse_finding_sections(text)
            parsed["origin"] = "gemini"
            parsed["validation"] = qualify_remediation(parsed.get("fixed_code", ""))
            if parsed["validation"] == "syntax-valid; not security-verified":
                parsed["validation"] = "withheld: syntax valid, application-specific security not verified"
            parsed["fixed_code"] = ""
            parsed["owasp_context"] = f"Deterministic classification: {category_for(finding, owasp_edition)}; CWE: {cwe}."
            results[original_idx] = parsed
        except Exception as exc:
            results[original_idx] = _fallback_finding_analysis(finding, type(exc).__name__, owasp_edition=owasp_edition)

    return results


def qualify_remediation(code: str) -> str:
    """Only parse a bounded suggestion; never execute AI-generated code."""
    if not code.strip():
        return "no code supplied"
    if len(code) > 32768:
        return "withheld: code exceeds inspection limit"
    try:
        ast.parse(textwrap.dedent(code))
    except (SyntaxError, ValueError, RecursionError):
        return "withheld: invalid Python syntax"
    return "syntax-valid; not security-verified"


def _parse_finding_sections(text: str) -> Dict[str, str]:
    """Parse a per-finding Gemini response into structured fields."""
    sections: Dict[str, str] = {
        "technical_detail": "",
        "fixed_code": "",
        "why_fix_works": "",
        "owasp_context": "",
    }

    key_map = {
        "technical detail": "technical_detail",
        "corrected implementation": "fixed_code",
        "why this fix works": "why_fix_works",
        "owasp": "owasp_context",
        "cwe": "owasp_context",
    }

    current = "technical_detail"
    buffer: List[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        is_heading = stripped.startswith("#") or (
            stripped.startswith("**") and stripped.endswith("**") and len(stripped) < 80
        )
        lower = stripped.lstrip("#* ").rstrip("*").strip().lower()
        matched = False
        if is_heading:
            for keyword, field in key_map.items():
                if keyword in lower:
                    if buffer:
                        sections[current] = "\n".join(buffer).strip()
                        buffer = []
                    current = field
                    matched = True
                    break
        if not matched:
            buffer.append(line)

    if buffer:
        sections[current] = "\n".join(buffer).strip()

    if sections["fixed_code"]:
        sections["fixed_code"] = _strip_code_fences(sections["fixed_code"])

    if not sections["technical_detail"]:
        sections["technical_detail"] = text[:600]

    return sections


def _fallback_finding_analysis(finding: Finding, error: str = "", *, owasp_edition: str = DEFAULT_EDITION) -> Dict[str, str]:
    """Deterministic fallback grounded in the finding fields when Gemini is unavailable."""
    loc = f"{finding.file}:{finding.line}" if finding.line > 0 else finding.file
    explanation = finding.explanation or f"Detected {finding.vuln_type.value} at {finding.endpoint}."
    detail = f"Location: {loc} (endpoint {finding.endpoint}). {explanation}"
    fixed = ""
    why = (
        finding.fix_recommendation
        or f"Mitigates {finding.vuln_type.value} at {finding.endpoint}."
    )
    owasp_parts = [f"OWASP classification: {category_for(finding, owasp_edition)}."]
    if finding.cwe:
        owasp_parts.append(f"CWE: {finding.cwe}.")
    if finding.reference:
        owasp_parts.append(f"Reference: {finding.reference}")
    if error:
        owasp_parts.append(f"[AI analysis unavailable: {error[:120]}]")
    return {
        "origin": "fallback",
        "technical_detail": detail,
        "fixed_code": fixed,
        "validation": "withheld: application-specific security not verified",
        "why_fix_works": why,
        "owasp_context": " ".join(owasp_parts),
    }


# ─────────────────────────────────────────────────────────────────────────────
# INTERNAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _parse_ai_sections(text: str, result: ScanResult) -> Dict[str, str]:
    """Parse a high-level Gemini response into the three report sections."""
    sections: Dict[str, str] = {
        "executive_summary": "",
        "risk_assessment": "",
        "remediation_plan": "",
        "full_text": text,
    }

    key_map = {
        "executive summary": "executive_summary",
        "attack surface": "risk_assessment",
        "risk analysis": "risk_assessment",
        "threat": "risk_assessment",
        "remediation": "remediation_plan",
        "roadmap": "remediation_plan",
    }

    current = "executive_summary"
    buffer: List[str] = []

    for line in text.splitlines():
        lower = line.lower()
        matched = False
        for keyword, field in key_map.items():
            if keyword in lower and (line.startswith("#") or line.startswith("**")):
                if buffer:
                    sections[current] = "\n".join(buffer).strip()
                    buffer = []
                current = field
                matched = True
                break
        if not matched:
            buffer.append(line)

    if buffer:
        sections[current] = "\n".join(buffer).strip()

    if not sections["executive_summary"]:
        sections["executive_summary"] = text[:600]
    if not sections["risk_assessment"]:
        sections["risk_assessment"] = "Review all critical and high severity findings listed in the detailed section."
    if not sections["remediation_plan"]:
        sections["remediation_plan"] = _build_remediation_plan(result)

    return sections


def _build_remediation_plan(result: ScanResult) -> str:
    """Build a deterministic, numbered remediation plan from actual findings."""
    if not result.findings:
        return "No finding-specific remediation actions identified; review untested scope and incomplete checks."

    ordered = sorted(result.findings, key=lambda f: (_SEV_SORT.get(f.severity, 99), f.vuln_type.value))
    seen_types = set()
    steps: List[str] = []
    for f in ordered:
        key = (f.severity, f.vuln_type)
        if key in seen_types:
            continue
        seen_types.add(key)
        fix_text = (f.fix_recommendation or "Review and remediate the affected code path.").rstrip(".")
        steps.append(
            f"{len(steps) + 1}. [{f.severity.value}] {f.vuln_type.value} ({f.endpoint}): {fix_text}."
        )
        if len(steps) >= 8:
            break
    return "\n".join(steps)


def _generate_fallback_summary(result: ScanResult, error_msg: str = "") -> Dict[str, str]:
    """Deterministic summary grounded in actual findings when no API key is used."""
    if result.control_results:
        overview = control_overview(result)
        plan = []
        if result.incomplete:
            plan.append("Collect missing evidence and resolve invalid or duplicate rows before repeating the review.")
        plan.extend(f"{f.rule_id} - {f.fix_recommendation}" for f in result.findings[:8])
        if len(result.findings) > 8:
            plan.append("Review the remaining mismatches in the detailed findings.")
        return {
            "executive_summary": overview,
            "risk_assessment": (
                "Only supplied observations were compared. A mismatch requires review of "
                "the fixture and application decision. No application scan was performed."
            ),
            "remediation_plan": "\n".join(plan) or "Review remaining exclusions and untested cases.",
            "full_text": overview,
        }

    total = len(result.findings)
    posture = (
        "CRITICAL RISK" if result.critical_count > 0
        else "HIGH RISK" if result.high_count > 0
        else "MODERATE RISK" if result.medium_count > 0
        else "NO MEDIUM-OR-HIGHER FINDINGS IN ANALYZED SCOPE"
    )

    if result.incomplete:
        posture = "INCOMPLETE; SECURITY POSTURE NOT ESTABLISHED"
    exec_summary = (
        f"WebVenom scanned '{result.app_name}' across {result.routes_scanned} route(s) "
        f"({result.routes_tested} tested dynamically) and recorded {total} finding(s). "
        f"Overall posture: {posture}."
    )

    if total > 0:
        type_counts = Counter(f.vuln_type.value for f in result.findings)
        top_classes = ", ".join(f"{name} ({cnt})" for name, cnt in type_counts.most_common(5))
        exec_summary += f" Severity breakdown: {result.summary()}. Detected categories: {top_classes}."
    else:
        exec_summary += " No findings were recorded. This does not establish security."

    if error_msg:
        exec_summary += f"\n\n[Note: Gemini AI analysis unavailable — {error_msg[:200]}]"

    if total == 0:
        risk_assessment = "No findings in analyzed inputs. Review scan limitations; absence of findings is not proof of security."
    else:
        endpoints = []
        seen_ep = set()
        for f in sorted(result.findings, key=lambda x: _SEV_SORT.get(x.severity, 99)):
            if f.endpoint and f.endpoint not in seen_ep:
                seen_ep.add(f.endpoint)
                if len(endpoints) < 6:
                    endpoints.append(f.endpoint)

        risk_assessment = (
            f"Distinct reported endpoints: {len(seen_ep)}. Highest priority examples: {', '.join(endpoints)}. "
            if endpoints else "No endpoint names were recorded. "
        )
        risk_assessment += "Review the available evidence and remediation for each finding."

    remediation_plan = _build_remediation_plan(result)

    return {
        "executive_summary": exec_summary,
        "risk_assessment": risk_assessment,
        "remediation_plan": remediation_plan,
        "full_text": exec_summary,
    }
