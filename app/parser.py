import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


@dataclass(frozen=True)
class ParsedEvent:
    event_time: datetime
    hostname: str
    pid: int | None
    event_type: str
    username: str | None
    source_ip: str
    port: int | None
    raw: str


# Baris syslog: "Jan  5 12:34:56 web01 sshd[1234]: <isi pesan>"
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<msg>.*)$"
)

# Aturan isi pesan. Urutan penting: yang paling spesifik dicek lebih dulu.
MESSAGE_RULES = (
    (
        "failed_password",
        re.compile(
            r"Failed password for (?:invalid user )?(?P<user>\S+) "
            r"from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
        ),
    ),
    (
        "invalid_user",
        re.compile(
            r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
        ),
    ),
    (
        "accepted_password",
        re.compile(
            r"Accepted (?:password|publickey) for (?P<user>\S+) "
            r"from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
        ),
    ),
    (
        "connection_closed",
        re.compile(
            r"Connection closed by (?:authenticating user (?P<user>\S+) )?"
            r"(?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
        ),
    ),
)

TIMESTAMP_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)
MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


def _event_time(raw_ts: str, now: datetime) -> datetime | None:
    """Ubah 'Jan  5 12:34:56' jadi datetime. Syslog nggak bawa tahun."""
    ts = TIMESTAMP_RE.match(raw_ts)
    if ts is None or ts.group("month") not in MONTHS:
        return None

    try:
        event_time = datetime(
            now.year,
            MONTHS[ts.group("month")],
            int(ts.group("day")),
            int(ts.group("hour")),
            int(ts.group("minute")),
            int(ts.group("second")),
            tzinfo=UTC,
        )
    except ValueError:  # tanggal ngarang, misal 30 Feb
        return None

    # Kalau hasilnya masih di masa depan, berarti baris itu dari tahun lalu.
    if event_time > now + timedelta(days=1):
        event_time = event_time.replace(year=event_time.year - 1)
    return event_time


def parse_line(line: str) -> ParsedEvent | None:
    line = line.strip()
    if not line:
        return None

    header = SYSLOG_RE.match(line)
    if header is None:
        return None

    now = datetime.now(UTC)
    event_time = _event_time(header.group("ts"), now)
    if event_time is None:
        return None

    msg = header.group("msg")
    for event_type, pattern in MESSAGE_RULES:
        m = pattern.search(msg)
        if m is None:
            continue

        port_raw = m.group("port")
        return ParsedEvent(
            event_time=event_time,
            hostname=header.group("host"),
            pid=int(header.group("pid")),
            event_type=event_type,
            username=m.group("user"),  # None kalau pesannya nggak menyebut user
            source_ip=m.group("ip"),
            port=int(port_raw) if port_raw else None,
            raw=line,
        )

    return None  # baris syslog, tapi bukan pola sshd yang kita dukung


def parse_text(text: str) -> tuple[list[ParsedEvent], int]:
    events: list[ParsedEvent] = []
    skipped = 0
    for line in text.splitlines():
        event = parse_line(line)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return events, skipped
