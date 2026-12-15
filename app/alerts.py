from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from .detector import AlertHit
from .models import Alert

def _as_utc(value: datetime) -> datetime:
    """SQLite nyimpen datetime tanpa info timezone; kita anggap itu UTC."""
    return value if value.tzinfo is not None else value.replace(
        tzinfo=UTC
    )

def save_hits(hits: list[AlertHit], session: Session) -> list[Alert]:
    saved: list[Alert] = []
    for hit in hits:
        alert = session.scalar(
            select(Alert).where(
                Alert.rule == hit.rule,
                Alert.source_ip == hit.source_ip,
                Alert.status == "open",
            )
        )

        if alert is None:
            alert = Alert(
                rule = hit.rule,
                severity=hit.severity,
                title = hit.title,
                description = hit.description,
                source_ip = hit.source_ip,
                username = hit.username,
                first_seen = hit.first_seen,
                last_seen = hit.last_seen,
                event_count = hit.event_count,
                mitre_technique = hit.mitre_technique,
                status = "open",
            )
            session.add(alert)
        else:
            alert.first_seen = min(_as_utc(alert.first_seen), hit.first_seen)
            alert.last_seen = max(_as_utc(alert.last_seen), hit.last_seen)
            alert.event_count = max(alert.event_count, hit.event_count)

        saved.append(alert)
    return saved