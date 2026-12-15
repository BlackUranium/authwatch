from app.parser import parse_line, parse_text

SAMPLE = """\
Jan  5 12:34:56 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 54321 ssh2
Jan  5 12:35:10 web01 sshd[1235]: Failed password for root from 203.0.113.7 port 54322 ssh2
Jan  5 12:35:40 web01 sshd[1236]: Invalid user test from 203.0.113.7 port 54323
Jan  5 12:36:02 web01 sshd[1237]: Accepted password for lihh from 192.0.2.10 port 51000 ssh2
Jan  5 12:37:00 web01 sshd[1238]: Connection closed by authenticating user root 203.0.113.7 port 54324 [preauth]
Jan  5 12:37:30 web01 sshd[1239]: Failed password for root from 2001:db8::1 port 54325 ssh2
ini bukan log sama sekali
"""


def test_failed_password():
    ev = parse_line(
        "Jan  5 12:34:56 web01 sshd[1234]: "
        "Failed password for root from 203.0.113.7 port 54322 ssh2"
    )
    assert ev is not None
    assert ev.event_type == "failed_password"
    assert ev.username == "root"
    assert ev.port == 54322
    assert ev.pid == 1234


def test_invalid_user():
    ev = parse_line(
        "Jan  5 12:35:40 web01 sshd[1236]: Invalid user test from 203.0.113.7 port 54323"
    )
    assert ev is not None
    assert ev.event_type == "invalid_user"
    assert ev.username == "test"


def test_sampah():
    assert parse_line("ini bukan log sama sekali") is None


def test_ipv6():
    ev = parse_line(
        "Jan  5 12:37:30 web01 sshd[1239]: "
        "Failed password for root from 2001:db8::1 port 54325 ssh2"
    )
    assert ev is not None
    assert ev.source_ip == "2001:db8::1"


def test_parse_text():
    events, skipped = parse_text(SAMPLE)
    assert len(events) == 6
    assert skipped == 1


def test_accepted_publickey():
    ev = parse_line(
        "Jan  5 12:36:02 web01 sshd[1237]: "
        "Accepted publickey for lihh from 192.0.2.10 port 51000 ssh2"
    )
    assert ev is not None
    assert ev.event_type == "accepted_password"
    assert ev.username == "lihh"


def test_connection_closed():
    ev = parse_line(
        "Jan  5 12:37:00 web01 sshd[1238]: "
        "Connection closed by authenticating user root 203.0.113.7 port 54324 [preauth]"
    )
    assert ev is not None
    assert ev.event_type == "connection_closed"
    assert ev.username == "root"
    assert ev.source_ip == "203.0.113.7"


def test_port_boleh_kosong():
    ev = parse_line("Jan  5 12:38:00 web01 sshd[1240]: Failed password for root from 203.0.113.7")
    assert ev is not None
    assert ev.port is None
