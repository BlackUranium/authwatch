from datetime import datetime, timedelta

from app.detector import detect_brute_force
from app.parser import parse_text

BASE = datetime(2026, 1, 5, 12, 34, 56)


def failed_lines(ip: str, count: int, step_seconds: int = 30) -> str:
    lines = []
    for i in range(count):
        t = BASE + timedelta(seconds=i * step_seconds)
        lines.append(
            f"Jan  5 {t:%H:%M:%S} web01 sshd[{1000 + i}]: "
            f"Failed password for root from {ip} port {5000 + i} ssh2"
        )
    return "\n".join(lines)


def accepted_lines(ip: str, count: int) -> str:
    lines = []
    for i in range(count):
        t = BASE + timedelta(seconds=i * 30)
        lines.append(
            f"Jan  5 {t:%H:%M:%S} web01 sshd[{3000 + i}]: "
            f"Accepted password for lihh from {ip} port {51000 + i} ssh2"
        )
    return "\n".join(lines)


def test_lima_gagal_jadi_satu_alert():
    events, skipped = parse_text(failed_lines("203.0.113.7", 5))
    assert skipped == 0
    hits = detect_brute_force(events)
    assert len(hits) == 1
    assert hits[0].source_ip == "203.0.113.7"
    assert hits[0].username == "root"
    assert hits[0].event_count == 5
    assert hits[0].mitre_technique == "T1110"


def test_empat_gagal_belum_cukup():
    events, _ = parse_text(failed_lines("203.0.113.7", 4))
    assert detect_brute_force(events) == []


def test_login_sukses_diabaikan():
    events, _ = parse_text(accepted_lines("192.0.2.10", 6))
    assert detect_brute_force(events) == []


def test_jarak_lebih_dari_window_tidak_alert():
    events, _ = parse_text(failed_lines("5.6.7.8", 5, step_seconds=120))
    assert detect_brute_force(events) == []


def test_delapan_gagal_tetap_satu_alert():
    events, _ = parse_text(failed_lines("203.0.113.7", 8))
    hits = detect_brute_force(events)
    assert len(hits) == 1
    assert hits[0].event_count == 5


def test_dua_ip_dua_alert():
    text = failed_lines("203.0.113.7", 5) + "\n" + failed_lines("198.51.100.9", 5)
    events, _ = parse_text(text)
    hits = detect_brute_force(events)
    assert {hit.source_ip for hit in hits} == {"203.0.113.7", "198.51.100.9"}
