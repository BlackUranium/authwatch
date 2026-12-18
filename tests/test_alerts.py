from datetime import UTC, datetime

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.alerts import save_hits
from app.database import Base
from app.detector import AlertHit
from app.models import Alert


def _hit(event_count: int = 5) -> AlertHit:
    return AlertHit(
        rule="ssh_bruteforce",
        source_ip="203.0.113.7",
        username="root",
        first_seen=datetime(2026, 1, 5, 12, 34, 56, tzinfo=UTC),
        last_seen=datetime(2026, 1, 5, 12, 36, 56, tzinfo=UTC),

        event_count=event_count,
        severity="high",
        title="SSH brute force",
        description="5 gagal login dari 203.0.113.7 dalam 300 detik",
        mitre_technique="T1110",
    )

def test_save_hits_updates_existing_open_alert():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        session.add(
            Alert(
                rule="ssh_bruteforce",
                severity="high",
                title="SSH brute force",
                description="old",
                source_ip="203.0.113.7",
                username=None,
                first_seen=datetime(2025,1,1),
                last_seen=datetime(2025,1,1),
                event_count=1,
                mitre_technique="T1110",
                status="open",   
            )
        )
        session.commit()

        save_hits([_hit()], session)
        session.commit()

        rows = session.scalars(select(Alert)).all()
        assert len(rows) == 1
        alert = rows[0]
        assert alert.event_count == 5
        assert alert.first_seen.replace(tzinfo=None) == datetime(2025, 1,1)
        assert alert.last_seen.replace(tzinfo=None) == datetime(2026,1,5,12,36,56)


def test_save_hits_does_not_duplicate_open_alert():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        save_hits([_hit()], session)
        session.commit()
        save_hits([_hit()], session)
        session.commit()

        rows = session.scalars(select(Alert)).all()
        assert len(rows) == 1
