"""Plain data models shared by the collector, detection and storage layers."""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Event:
    """One normalized Windows Security event."""
    record_number: int          # unique per event log; our dedupe + resume key
    event_id: int               # e.g. 4625
    time_created: datetime      # timezone-aware, UTC
    user: str | None = None     # account the event is about
    source_ip: str | None = None
    logon_type: int | None = None
    workstation: str | None = None
    host: str | None = None
    raw: dict = field(default_factory=dict)


@dataclass
class Finding:
    """Output of the detection layer: one suspicious pattern found in events."""
    rule: str                   # machine name, e.g. "brute_force"
    subject: str                # what it is about: source IP or user
    threat_type: str
    severity: str               # Critical | High | Medium | Low
    confidence: float           # 0..1, how sure the rule is
    mitre: str                  # ATT&CK technique id
    first_seen: datetime
    last_seen: datetime
    record_numbers: list[int]
    user: str | None = None
    source_ip: str | None = None
    primary_event_id: int = 0
    evidence: dict = field(default_factory=dict)   # facts for the LLM / UI
    explanation: str = ""
    recommended_action: str = ""
