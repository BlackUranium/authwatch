from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Form
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .alerts import save_hits
from .config import get_settings
from .database import Base, engine, get_db
from .detector import detect_brute_force
from .models import Alert, LogEvent
from .parser import parse_text

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return """<!doctype html>
    <html>
      <head><meta charset="utf-8"><title>AuthWatch</title></head>
      <body>
        <h1>AuthWatch</h1>
        <form action="/ingest" method="post">
          <p><textarea name="payload" rows="12" cols="100" placeholder="Paste auth.log lines here"></textarea></p>
          <button type="submit">Ingest</button>
        </form>
          <p><a href="/alerts"> Lihat Alerts (JSON)</a> | <a href="/events">Lihat events (JSON)</a></p>
      </body>
    </html>"""


@app.post("/ingest")
def ingest_logs(payload: str = Form(...), db: Session = Depends(get_db)) -> dict:
    events, skipped = parse_text(payload)

    for event in events:
        db.add(
            LogEvent(
                raw=event.raw,
                event_time=event.event_time,
                hostname=event.hostname,
                pid=event.pid,
                event_type=event.event_type,
                username=event.username,
                source_ip=event.source_ip,
                port=event.port,
                source="manual",
            )
        )

    hits = detect_brute_force(
        events,
        threshold=settings.brute_force_threshold,
        window_seconds=settings.brute_force_window_seconds,
    )

    alerts = save_hits(hits, db)

    db.commit()

    return {"parsed": len(events), "skipped": skipped, "alerts": len(alerts)}


@app.get("/alerts")
def list_alerts(db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(select(Alert).order_by(Alert.last_seen.desc())).all()
    return [
        {
            "id": alert.id,
            "rule": alert.rule,
            "severity": alert.severity,
            "source_ip": alert.source_ip,
            "username": alert.username,
            "event_count": alert.event_count,
            "first_seen": alert.first_seen,
            "last_seen": alert.last_seen,
            "status": alert.status,
            "mitre_technique": alert.mitre_technique,
        }
        for alert in rows
    ]


@app.get("/events")
def list_events(db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(select(LogEvent).order_by(LogEvent.event_time.desc()).limit(100)).all()
    return [
        {
            "id": event.id,
            "event_time": event.event_time,
            "event_type": event.event_type,
            "username": event.username,
            "source_ip": event.source_ip,
            "port": event.port,
            "hostname": event.hostname,
        }
        for event in rows
    ]
