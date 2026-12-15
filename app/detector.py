from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from .parser import ParsedEvent

FAILED_EVENTS = frozenset({"failed_password", "invalid_user"})

@dataclass(frozen=True)
class AlertHit:
    rule: str
    source_ip: str
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    severity: str
    title: str
    description: str
    mitre_technique: str


def detect_brute_force(
        events: Iterable[ParsedEvent], *, threshold: int = 5, window_seconds: int = 300
) -> list[AlertHit]:
    """Cari >= threshold event gagal dari satu ip dalam jendela waktu tertentu. """
    by_ip = defaultdict(list)
    for event in events:
        if event.event_type in FAILED_EVENTS:
            by_ip[event.source_ip].append(event)

    window = timedelta(seconds=window_seconds)
    hits: list[AlertHit] = []

    for source_ip, group in by_ip.items():
        group.sort(key=lambda event: event.event_time)

        left = 0
        for right in range(len(group)):
            while group[right].event_time - group[left].event_time > window:
                left += 1

            count = right - left + 1
            if count < threshold:
                continue

            chunk = group[left : right + 1]
            usernames = Counter(e.username for e in chunk if e.username)
            hits.append(
                AlertHit(
                    rule="ssh_bruteforce",
                    source_ip=source_ip,
                    username=usernames.most_common(1)[0][0] if usernames else None,
                    first_seen=chunk[0].event_time,
                    last_seen=chunk[-1].event_time,
                    event_count = count,
                    severity="high",
                    title="SSH brute force",
                    description=f"{count} gagal login dari {source_ip} dalam {window_seconds} detik",
                    mitre_technique="T1110",
                )
            )
            left = right + 1

    return hits