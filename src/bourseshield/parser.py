"""Parse Cisco IOS / ASA syslog lines into a structured :class:`pandas.DataFrame`.

Supported line layouts (as stored by a syslog server such as SRV-SYSLOG)::

    2026-12-21 09:30:12 SW-CORE 192.168.99.3 %SEC-6-IPACCESSLOGP: list 110 ...
    <189>Dec 21 09:30:12 192.168.99.3 000123: %SEC-6-IPACCESSLOGP: list 110 ...
    Dec 21 2026 09:30:12 ASA-FW %ASA-4-106023: Deny tcp src outside:...

Lines that cannot be parsed are kept (``event_type == "unparsed"``) so that no
evidence is silently dropped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

import pandas as pd

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"

LINE_RE = re.compile(
    rf"""^
    (?:<(?P<pri>\d{{1,3}})>)?\s*
    (?P<ts>
        \d{{4}}-\d{{2}}-\d{{2}}[T\s]\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d+)?
      | [A-Z][a-z]{{2}}\s+\d{{1,2}}(?:\s+\d{{4}})?\s+\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d+)?
    )\s+
    (?:(?P<host>[A-Za-z0-9_.\-]+?):?\s+)?
    (?:(?P<host_ip>{_IP}):?\s+)?
    (?:\d+:\s+)?
    (?:\*?[A-Z][a-z]{{2}}\s+\d{{1,2}}\s+[\d:.]+(?:\s+UTC)?:\s+)?
    %(?P<facility>[A-Z0-9_]+)-(?P<severity>[0-7])-(?P<mnemonic>[A-Z0-9_]+):\s*
    (?P<message>.*)
    $""",
    re.VERBOSE,
)

# --- message-level patterns -------------------------------------------------
IOS_ACL_RE = re.compile(
    rf"list (?P<acl>\S+) (?P<action>permitted|denied) (?P<proto>\w+) "
    rf"(?P<src>{_IP})(?:\((?P<sport>\d+)\))? -> (?P<dst>{_IP})(?:\((?P<dport>\d+)\))?"
    rf"(?: \((?P<icmp>\d+/\d+)\))?"
)
ASA_DENY_RE = re.compile(
    rf"Deny (?P<proto>\w+) src \w+:(?P<src>{_IP})(?:/(?P<sport>\d+))? "
    rf"dst \w+:(?P<dst>{_IP})(?:/(?P<dport>\d+))?"
)
ASA_CONN_RE = re.compile(
    rf"(?P<verb>Built|Teardown) (?:inbound |outbound )?(?P<proto>\w+) connection \d+ "
    rf"for \w+:(?P<src>{_IP})/(?P<sport>\d+).*? to \w+:(?P<dst>{_IP})/(?P<dport>\d+)"
)
LOGIN_RE = re.compile(
    rf"\[user: (?P<user>[^\]]*)\] \[Source: (?P<src>{_IP})\] \[localport: (?P<dport>\d+)\]"
)
PSECURE_RE = re.compile(r"MAC address (?P<mac>[0-9a-fA-F.:\-]+) on port (?P<iface>[\w/.]+)")
CONFIG_RE = re.compile(rf"Configured from (?P<via>\S+) by (?P<user>\S+)(?:.*?\((?P<src>{_IP})\))?")
IFACE_RE = re.compile(r"Interface (?P<iface>[\w/.]+), changed state to (?P<state>[\w\-]+)")
ERRDIS_RE = re.compile(r"on (?P<iface>[\w/.]+), putting")

COLUMNS = [
    "line_no",
    "timestamp",
    "device",
    "device_ip",
    "facility",
    "severity",
    "mnemonic",
    "event_type",
    "action",
    "protocol",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "user",
    "mac",
    "interface",
    "message",
    "raw",
]

_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
    )
}


def _parse_timestamp(ts: str, default_year: int) -> datetime | None:
    ts = " ".join(ts.split()).split(".")[0]
    if ts[0].isdigit():
        return datetime.fromisoformat(ts.replace("T", " "))
    parts = ts.split(" ")
    month = _MONTHS.get(parts[0])
    if month is None:
        return None
    day = int(parts[1])
    year = int(parts[2]) if len(parts) == 4 else default_year
    hh, mm, ss = (int(x) for x in parts[-1].split(":"))
    return datetime(year, month, day, hh, mm, ss)


def _classify(facility: str, mnemonic: str, message: str) -> dict:
    """Return the event type and the message-level fields of one log entry."""
    out: dict = {"event_type": "other"}
    tag = f"{facility}-{mnemonic}"

    if facility == "SEC" and mnemonic.startswith("IPACCESSLOG"):
        m = IOS_ACL_RE.search(message)
        if m:
            denied = m["action"] == "denied"
            out.update(
                event_type="acl_deny" if denied else "acl_permit",
                action="deny" if denied else "permit",
                protocol=m["proto"].lower(),
                src_ip=m["src"],
                src_port=m["sport"],
                dst_ip=m["dst"],
                dst_port=m["dport"],
            )
    elif facility == "ASA":
        if (m := ASA_DENY_RE.search(message)) is not None:
            out.update(
                event_type="acl_deny",
                action="deny",
                protocol=m["proto"].lower(),
                src_ip=m["src"],
                src_port=m["sport"],
                dst_ip=m["dst"],
                dst_port=m["dport"],
            )
        elif (m := ASA_CONN_RE.search(message)) is not None:
            out.update(
                event_type="conn_built" if m["verb"] == "Built" else "conn_teardown",
                action="permit",
                protocol=m["proto"].lower(),
                src_ip=m["src"],
                src_port=m["sport"],
                dst_ip=m["dst"],
                dst_port=m["dport"],
            )
    elif tag in {"SEC_LOGIN-LOGIN_FAILED", "SEC_LOGIN-LOGIN_SUCCESS"}:
        m = LOGIN_RE.search(message)
        out["event_type"] = "login_failed" if mnemonic.endswith("FAILED") else "login_success"
        out["action"] = "deny" if mnemonic.endswith("FAILED") else "permit"
        if m:
            out.update(user=m["user"], src_ip=m["src"], dst_port=m["dport"], protocol="tcp")
    elif mnemonic.startswith("PSECURE_VIOLATION") or tag == "PM-ERR_DISABLE":
        out["event_type"] = "port_security"
        out["action"] = "deny"
        if (m := PSECURE_RE.search(message)) is not None:
            out.update(mac=m["mac"].lower(), interface=m["iface"])
        elif (m := ERRDIS_RE.search(message)) is not None:
            out["interface"] = m["iface"]
    elif tag == "SYS-CONFIG_I":
        out["event_type"] = "config_change"
        if (m := CONFIG_RE.search(message)) is not None:
            out.update(user=m["user"], src_ip=m["src"])
    elif facility in {"LINK", "LINEPROTO"}:
        out["event_type"] = "link_change"
        if (m := IFACE_RE.search(message)) is not None:
            out["interface"] = m["iface"]
    elif facility == "OSPF":
        out["event_type"] = "routing"
    return out


def parse_line(line: str, line_no: int = 0, default_year: int | None = None) -> dict:
    """Parse one syslog line. Never raises: unknown lines become ``unparsed``."""
    raw = line.rstrip("\r\n")
    record: dict = {c: None for c in COLUMNS}
    record.update(line_no=line_no, raw=raw, event_type="unparsed", message=raw)
    m = LINE_RE.match(raw.strip())
    if not m:
        return record
    try:
        ts = _parse_timestamp(m["ts"], default_year or datetime.now().year)
    except ValueError:
        ts = None
    host = m["host"]
    host_ip = m["host_ip"]
    if host and re.fullmatch(_IP, host):
        host_ip, host = host, host
    record.update(
        timestamp=ts,
        device=host or host_ip,
        device_ip=host_ip,
        facility=m["facility"],
        severity=int(m["severity"]),
        mnemonic=m["mnemonic"],
        message=m["message"],
    )
    record.update(_classify(m["facility"], m["mnemonic"], m["message"]))
    return record


def parse_lines(lines: Iterable[str], default_year: int | None = None) -> pd.DataFrame:
    """Parse an iterable of raw syslog lines (blank lines are ignored)."""
    records = [
        parse_line(line, i, default_year) for i, line in enumerate(lines, start=1) if line.strip()
    ]
    df = pd.DataFrame.from_records(records, columns=COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    for col in ("src_port", "dst_port", "severity"):
        df[col] = pd.to_numeric(df[col], errors="coerce").astype("Int64")
    return df


def parse_file(path: str | Path, default_year: int | None = None) -> pd.DataFrame:
    """Parse a syslog file from disk."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh, default_year)
