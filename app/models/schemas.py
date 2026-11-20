from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional

@dataclass
class RawAuthRecord:
    timestamp: str
    source_ip: str
    username: str
    status: str
    user_agent: Optional[str] = "Unknown"
    failure_reason: Optional[str] = None
    line_number: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class ValidationErrorDetail:
    line_number: int
    raw_content: Optional[str] = None
    error_type: str = "VALIDATION_ERROR"
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class LogValidationResult:
    total_raw_rows: int = 0
    valid_rows: int = 0
    malformed_rows: int = 0
    duplicate_rows: int = 0
    missing_fields_count: int = 0
    validation_errors: List[ValidationErrorDetail] = field(default_factory=list)
    detected_headers: List[str] = field(default_factory=list)
    filename: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["validation_errors"] = [e.to_dict() if hasattr(e, "to_dict") else e for e in self.validation_errors]
        return d

@dataclass
class BaselineMetrics:
    total_attempts: int = 0
    successful_attempts: int = 0
    failed_attempts: int = 0
    failure_rate_percent: float = 0.0
    unique_source_ips: int = 0
    unique_targeted_users: int = 0
    normal_hours_attempts: int = 0
    off_hours_attempts: int = 0
    peak_activity_hour: int = 0
    average_attempts_per_hour: float = 0.0
    normal_user_baseline_failure_rate: float = 0.0
    suspicious_indicator_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class AttackCluster:
    id: str
    cluster_type: str  # TARGETED_BRUTE_FORCE, PASSWORD_SPRAY, CREDENTIAL_STUFFING, BURST_ATTACK, OFF_HOURS_ANOMALY
    source_ip: str
    target_users: List[str]
    attempt_count: int
    failure_count: int
    success_count: int
    start_time: str
    end_time: str
    duration_seconds: float
    velocity_attempts_per_minute: float
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence: str  # HIGH, MEDIUM, LOW
    indicators: List[str]
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class MistakeClassification:
    username: str
    source_ip: str
    failure_count: int
    resolved_by_success: bool
    time_span_seconds: float
    classification: str  # LIKELY_USER_MISTAKE, SUSPICIOUS_ATTACK, INDETERMINATE
    reasoning: str
    confidence: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class IncidentTimelineItem:
    id: str
    timestamp: str
    source_ip: str
    username: str
    event_type: str
    auth_result: str
    repeated_attempts: int
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    investigation_notes: str
    correlation_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class ThreatModelItem:
    id: str
    asset_and_owner: str
    trust_boundary_and_entry_point: str
    threat_scenario_and_precondition: str
    existing_control_and_evidence: str
    risk_rating_with_rationale: str
    recommended_mitigation_and_verification_step: str
    category: str
    cvss_score: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class SecurityRecommendation:
    id: str
    category: str  # RATE_LIMITING, ACCOUNT_LOCKOUT, LOGGING_ENRICHMENT, SIEM_ALERTING, MFA, CREDENTIAL_HYGIENE
    title: str
    observed_evidence: str
    inferred_risk: str
    recommended_action: str
    implementation_priority: str  # CRITICAL, HIGH, MEDIUM, LOW
    technical_specification: str
    verification_step: str = ""
    verification_method: str = ""

    def __post_init__(self):
        if not self.verification_step and self.verification_method:
            self.verification_step = self.verification_method
        elif not self.verification_method and self.verification_step:
            self.verification_method = self.verification_step

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class FindingDetail:
    finding_id: str
    title: str
    severity: str
    affected_component: str
    evidence: str
    impact: str
    reproducible_verification_steps: str
    recommended_remediation: str
    retest_result: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class IncidentReport:
    report_id: str
    title: str
    generated_at: str
    authorization_statement: str
    scope: str
    methodology: str
    findings: List[FindingDetail]
    executive_summary: str
    threat_summary: Dict[str, Any]
    metrics_summary: BaselineMetrics
    analyst_name: str
    status: str

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() if hasattr(f, "to_dict") else f for f in self.findings]
        d["metrics_summary"] = self.metrics_summary.to_dict() if hasattr(self.metrics_summary, "to_dict") else self.metrics_summary
        return d

@dataclass
class TimeSeriesPoint:
    time_bucket: str
    total: int
    success: int
    failure: int
    suspicious: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class AnalysisResponse:
    dataset_name: str
    validation: LogValidationResult
    baseline: BaselineMetrics
    attack_clusters: List[AttackCluster]
    mistake_evaluations: List[MistakeClassification]
    timeline: List[IncidentTimelineItem]
    threat_models: List[ThreatModelItem]
    recommendations: List[SecurityRecommendation]
    time_series: List[TimeSeriesPoint]
    top_source_ips: List[Dict[str, Any]]
    top_targeted_users: List[Dict[str, Any]]
    severity_breakdown: Dict[str, int]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dataset_name": self.dataset_name,
            "validation": self.validation.to_dict(),
            "baseline": self.baseline.to_dict(),
            "attack_clusters": [c.to_dict() for c in self.attack_clusters],
            "mistake_evaluations": [m.to_dict() for m in self.mistake_evaluations],
            "timeline": [t.to_dict() for t in self.timeline],
            "threat_models": [tm.to_dict() for tm in self.threat_models],
            "recommendations": [r.to_dict() for r in self.recommendations],
            "time_series": [ts.to_dict() for ts in self.time_series],
            "top_source_ips": self.top_source_ips,
            "top_targeted_users": self.top_targeted_users,
            "severity_breakdown": self.severity_breakdown,
        }
