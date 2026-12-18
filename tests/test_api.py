from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app


def make_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(engine)

    def override_get_db():
        with TestingSession() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    return client, app

def test_ingest_creates_alert():
    client, app = make_client()
    payload =(
            "Jan  5 12:34:56 web01 sshd[1001]: Failed password for root from 203.0.113.7 port 50001 ssh2\n"
            "Jan  5 12:35:26 web01 sshd[1002]: Failed password for root from 203.0.113.7 port 50002 ssh2\n"
            "Jan  5 12:35:56 web01 sshd[1003]: Failed password for root from 203.0.113.7 port 50003 ssh2\n"
            "Jan  5 12:36:26 web01 sshd[1004]: Failed password for root from 203.0.113.7 port 50004 ssh2\n"
            "Jan  5 12:36:56 web01 sshd[1005]: Failed password for root from 203.0.113.7 port 50005 ssh2"
    )
    res = client.post("/ingest", data={"payload": payload})
    assert res.status_code == 200
    body = res.json()
    assert body["parsed"] == 5
    assert body["skipped"] == 0
    assert body["alerts"] == 1

    alerts = client.get("/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "203.0.113.7"
    assert alerts[0]["event_count"] == 5

    app.dependency_overrides.clear()
    
