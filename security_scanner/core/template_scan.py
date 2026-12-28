"""Conservative template escape-bypass checks, not a complete template parser."""
import re
from ..models.finding import Finding, Severity, VulnerabilityType

_COMMENT = re.compile(r"\{#.*?#\}|\{%\s*(?:comment|raw|verbatim)\b.*?\{%\s*end(?:comment|raw|verbatim)\s*%\}", re.S | re.I)
_ESCAPE = re.compile(r"\{\{[^{}]*\|\s*safe\b[^{}]*\}\}|\{%\s*autoescape\s+(?:false|off)\s*%\}", re.I)


def analyze_template(source, path):
    # Preserve offsets while excluding recognized comment/raw blocks.
    clean = _COMMENT.sub(lambda m: "".join("\n" if c == "\n" else " " for c in m.group()), source)
    findings = []
    for match in _ESCAPE.finditer(clean):
        findings.append(Finding(
            VulnerabilityType.XSS, Severity.MEDIUM, "(template)", str(path),
            source.count("\n", 0, match.start()) + 1, "explicit template escape bypass",
            "A template explicitly bypasses or disables escaping. Verify the trust and output context of the rendered data.",
            "Keep autoescaping enabled; remove unsafe filters or prove context-specific sanitization.",
            confidence="MEDIUM", status="potential", rule_id="WV-XSS-TEMPLATE-001", cwe="CWE-79",
            subtype="explicit-template-escape-bypass",
        ))
    return findings
