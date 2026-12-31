"""Container for all scan findings."""
from dataclasses import dataclass, field
from typing import List
from .finding import Finding, Severity
from .owasp import DEFAULT_EDITION


@dataclass(frozen=True)
class StorageEvidence:
    """Aggregate readback counts and positions in the declared attempt list."""
    stores: int
    required: int
    usable: int
    disagreed: tuple[int, ...]
    incomplete: tuple[int, ...]


@dataclass(frozen=True)
class ControlOutcome:
    """Only fixed check names, counts and one-based row numbers leave verification."""
    name: str
    evaluated: int
    failed: tuple[int, ...]
    invalid: tuple[int, ...]
    storage: StorageEvidence | None = None
    partial_failures: tuple[int, ...] = ()

    @property
    def state(self) -> str:
        if self.invalid or self.partial_failures or not self.evaluated or (self.storage and self.storage.incomplete):
            return "incomplete"
        return "mismatch" if self.failed else "matched"


@dataclass
class ScanResult:
    app_name: str
    findings: List[Finding] = field(default_factory=list)
    routes_scanned: int = 0
    scan_duration_seconds: float = 0.0
    routes_tested: int = 0
    warnings: List[str] = field(default_factory=list)
    forms_discovered: List[dict] = field(default_factory=list)
    browser_pages_tested: int = 0
    requests_attempted: int = 0
    files_scanned: int = 0
    incomplete: bool = False
    dependency_inventory: dict = field(default_factory=dict)
    owasp_edition: str = DEFAULT_EDITION
    scan_modes: List[str] = field(default_factory=list)
    control_results: tuple[ControlOutcome, ...] = ()
    specialist_reviews: tuple[tuple[str, str], ...] = ()
    release_sha256: str = ""
    review_documents_required: bool = False
    observation_signature: str | None = None

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def has_critical(self) -> bool:
        return self.critical_count > 0

    def summary(self) -> str:
        # Use a fixed order for summary display
        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        parts = []
        for sev in severity_order:
            count = sum(1 for f in self.findings if f.severity == sev)
            if count > 0:
                parts.append(f"{count} {sev.value}")
        return " | ".join(parts) if parts else "No issues found"
