from collections import defaultdict
from datetime import datetime
from typing import List, Dict, Any

from app.models.schemas import RawAuthRecord, MistakeClassification

def parse_iso(ts_str: str) -> datetime:
    try:
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return datetime.fromisoformat(ts_str)

def classify_mistakes_vs_attacks(records: List[RawAuthRecord]) -> List[MistakeClassification]:
    if not records:
        return []

    # Group by (username, source_ip) pairs to evaluate localized behavior
    pair_events = defaultdict(list)
    for r in sorted(records, key=lambda x: parse_iso(x.timestamp)):
        pair_events[(r.username, r.source_ip)].append(r)

    evaluations: List[MistakeClassification] = []

    for (user, ip), events in pair_events.items():
        failures = [e for e in events if e.status in ("FAILURE", "LOCKED")]
        successes = [e for e in events if e.status == "SUCCESS"]

        # If no failures at all, it's a completely clean session (no classification needed)
        if not failures:
            continue

        fail_count = len(failures)
        start_ts = parse_iso(events[0].timestamp)
        end_ts = parse_iso(events[-1].timestamp)
        span_seconds = (end_ts - start_ts).total_seconds()

        # Measure inter-arrival intervals between failures
        intervals = []
        for k in range(1, len(failures)):
            delta = (parse_iso(failures[k].timestamp) - parse_iso(failures[k-1].timestamp)).total_seconds()
            intervals.append(delta)

        avg_interval = (sum(intervals) / len(intervals)) if intervals else 15.0
        has_subsecond_velocity = any(dt < 1.5 for dt in intervals)

        # Check if final outcome was a successful login
        resolved = (events[-1].status == "SUCCESS")

        # Heuristic 1: 1-3 failures resolved by SUCCESS with human intervals (> 2s)
        if 1 <= fail_count <= 3 and resolved and not has_subsecond_velocity:
            evaluations.append(
                MistakeClassification(
                    username=user,
                    source_ip=ip,
                    failure_count=fail_count,
                    resolved_by_success=True,
                    time_span_seconds=round(span_seconds, 1),
                    classification="LIKELY_USER_MISTAKE",
                    reasoning=f"User experienced {fail_count} initial failed attempts (average delay {avg_interval:.1f}s) followed by successful login. Consistent with password typo or Caps Lock error.",
                    confidence="HIGH"
                )
            )

        # Heuristic 2: Single isolated failure with no follow-up
        elif fail_count == 1 and not resolved:
            evaluations.append(
                MistakeClassification(
                    username=user,
                    source_ip=ip,
                    failure_count=1,
                    resolved_by_success=False,
                    time_span_seconds=round(span_seconds, 1),
                    classification="LIKELY_USER_MISTAKE",
                    reasoning="Single isolated failure without repeated attempts. Characteristic of an abandoned session or inadvertent keystroke.",
                    confidence="MEDIUM"
                )
            )

        # Heuristic 3: High failure count (>= 4) without success, or high velocity
        elif fail_count >= 4 and not resolved:
            automated_tag = "Automated high-velocity tool suspected." if has_subsecond_velocity else "Manual or scripted brute-force pattern."
            evaluations.append(
                MistakeClassification(
                    username=user,
                    source_ip=ip,
                    failure_count=fail_count,
                    resolved_by_success=False,
                    time_span_seconds=round(span_seconds, 1),
                    classification="SUSPICIOUS_ATTACK",
                    reasoning=f"Sustained failure stream ({fail_count} attempts) without resolution. {automated_tag} Exceeds normal user human error bounds.",
                    confidence="HIGH"
                )
            )

        # Heuristic 4: High failure count followed by success (suspicious compromise)
        elif fail_count >= 4 and resolved:
            evaluations.append(
                MistakeClassification(
                    username=user,
                    source_ip=ip,
                    failure_count=fail_count,
                    resolved_by_success=True,
                    time_span_seconds=round(span_seconds, 1),
                    classification="SUSPICIOUS_ATTACK",
                    reasoning=f"High failure count ({fail_count} fails) preceded eventual login. Warning: High risk of dictionary guessing compromise or credential exhaustion.",
                    confidence="HIGH"
                )
            )

        else:
            evaluations.append(
                MistakeClassification(
                    username=user,
                    source_ip=ip,
                    failure_count=fail_count,
                    resolved_by_success=resolved,
                    time_span_seconds=round(span_seconds, 1),
                    classification="INDETERMINATE",
                    reasoning=f"{fail_count} failed attempts observed with mixed timing characteristics.",
                    confidence="LOW"
                )
            )

    return evaluations
