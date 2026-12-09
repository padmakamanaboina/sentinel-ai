"""Rule-based detection. Turns raw events into Findings (grouped incidents).

Why rules first: they are deterministic, testable and cheap. The LLM is used
later to explain and triage findings, not to decide from a single raw event.
"""
import ipaddress
import os
from collections import defaultdict
from datetime import timedelta

from .models import Event, Finding

WINDOW = timedelta(minutes=5)     # events closer than this belong to one burst
BRUTE_THRESHOLD = int(os.getenv("SENTINEL_BRUTE_THRESHOLD", "5"))   # failed logons in one burst
SPRAY_USERS = 3                   # distinct accounts tried from one source = spraying
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

FAILED_LOGON, SUCCESS_LOGON = 4625, 4624
LOCKOUT, USER_CREATED, USER_DELETED, LOG_CLEARED = 4740, 4720, 4726, 1102


def is_local_ip(ip) -> bool:
    """True for missing, loopback and link-local addresses.

    Local logons show up as ::1, 127.0.0.1 or fe80::... for the same attempt
    stream, so grouping by IP would split one attack. Group those by user.
    """
    if ip in (None, "", "-"):
        return True
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return True
    return addr.is_loopback or addr.is_link_local or addr.is_unspecified


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


def _clusters(events, window):
    current = []
    for e in sorted(events, key=lambda e: e.time_created):
        if current and e.time_created - current[-1].time_created > window:
            yield current
            current = []
        current.append(e)
    if current:
        yield current


def _brute_force(events: list[Event]) -> list[Finding]:
    failed_by_source = defaultdict(list)
    for e in events:
        if e.event_id == FAILED_LOGON:
            key = f"user:{e.user}" if is_local_ip(e.source_ip) else e.source_ip
            failed_by_source[key].append(e)
    successes = [e for e in events if e.event_id == SUCCESS_LOGON]

    findings = []
    for subject, failed in failed_by_source.items():
        for cluster in _clusters(failed, WINDOW):
            if len(cluster) < BRUTE_THRESHOLD:
                continue
            n = len(cluster)
            users = sorted({e.user for e in cluster if e.user})
            first, last = cluster[0].time_created, cluster[-1].time_created
            ip = None if subject.startswith("user:") else subject

            # A successful logon from the same source right after the burst
            # means the attacker may have guessed a password: escalate.
            compromised = [
                s for s in successes
                if ip and s.source_ip == ip and first <= s.time_created <= last + WINDOW
            ]
            spraying = len(users) >= SPRAY_USERS
            severity = "Critical" if n >= 50 else "High" if n >= 10 else "Medium"
            if compromised:
                severity = "Critical"
            threat = "Password Spraying" if spraying else "Brute Force"
            if compromised:
                threat += " with Successful Login"

            where = f"from {ip}" if ip else f"against {users[0] if users else 'an account'}"
            explanation = (
                f"{n} failed logons (4625) {where} within "
                f"{int((last - first).total_seconds())}s targeting "
                f"{len(users)} account(s): {', '.join(users[:5]) or 'unknown'}."
            )
            if compromised:
                explanation += (
                    f" A successful logon (4624) as {compromised[0].user} followed "
                    f"from the same source, so the account may be compromised."
                )
            action = (
                "Treat as possible account compromise: reset the password for "
                f"{compromised[0].user}, revoke sessions, and block {ip}."
                if compromised else
                (f"Block or rate-limit {ip}, " if ip else "")
                + "enforce account lockout and MFA, and review the targeted accounts."
            )
            records = [e.record_number for e in cluster] + [s.record_number for s in compromised]
            findings.append(Finding(
                rule="brute_force", subject=subject, threat_type=threat,
                severity=severity,
                confidence=0.95 if compromised else min(0.6 + n / 100, 0.9),
                mitre="T1110.003" if spraying else "T1110.001",
                first_seen=first, last_seen=last, record_numbers=records,
                user=users[0] if len(users) == 1 else None, source_ip=ip,
                primary_event_id=FAILED_LOGON,
                evidence={"failed_count": n, "users": users, "source_ip": ip,
                          "successful_logon_after": bool(compromised),
                          "duration_seconds": int((last - first).total_seconds())},
                explanation=explanation, recommended_action=action,
            ))
    return findings


# Single-event rules: (threat, severity, mitre, explanation template, action)
SINGLE_EVENT_RULES = {
    LOCKOUT: ("Account Lockout", "Medium", "T1110", "Account {user} was locked out after repeated failed logons.",
              "Check the source of the failed logons and confirm the user is not under attack."),
    USER_CREATED: ("New User Account Created", "Medium", "T1136.001", "A new local account {user} was created.",
                   "Verify the account creation was authorized; disable it if not."),
    USER_DELETED: ("User Account Deleted", "Low", "T1531", "Account {user} was deleted.",
                   "Confirm the deletion was part of normal administration."),
    LOG_CLEARED: ("Audit Log Cleared", "High", "T1070.001", "The Security event log was cleared by {user}.",
                  "Investigate immediately: clearing logs is a common attacker cover-up step."),
}


def _single_events(events: list[Event]) -> list[Finding]:
    findings = []
    for e in events:
        rule = SINGLE_EVENT_RULES.get(e.event_id)
        if not rule:
            continue
        threat, severity, mitre, template, action = rule
        who = e.user or "unknown"
        findings.append(Finding(
            rule=f"event_{e.event_id}", subject=f"{e.event_id}:{who}:{e.record_number}",
            threat_type=threat, severity=severity, confidence=0.8, mitre=mitre,
            first_seen=e.time_created, last_seen=e.time_created,
            record_numbers=[e.record_number], user=e.user, source_ip=e.source_ip,
            primary_event_id=e.event_id, evidence={"user": e.user, "host": e.host},
            explanation=template.format(user=who), recommended_action=action,
        ))
    return findings


def detect(events: list[Event]) -> list[Finding]:
    return _brute_force(events) + _single_events(events)
