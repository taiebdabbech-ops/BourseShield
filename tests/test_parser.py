from datetime import datetime

import pytest

from bourseshield.parser import parse_line, parse_lines

ACL = (
    "2026-12-21 09:30:12 SW-CORE 192.168.99.3 %SEC-6-IPACCESSLOGP: list 110 denied tcp "
    "192.168.10.15(51234) -> 192.168.30.10(22), 1 packet"
)


def test_ios_acl_line():
    r = parse_line(ACL, 1)
    assert r["timestamp"] == datetime(2026, 12, 21, 9, 30, 12)
    assert r["device"] == "SW-CORE"
    assert r["device_ip"] == "192.168.99.3"
    assert (r["facility"], r["severity"], r["mnemonic"]) == ("SEC", 6, "IPACCESSLOGP")
    assert r["event_type"] == "acl_deny"
    assert (r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"]) == (
        "192.168.10.15",
        "51234",
        "192.168.30.10",
        "22",
    )


def test_icmp_acl_line():
    r = parse_line(
        "2026-12-21 09:30:12 SW-CORE 192.168.99.3 %SEC-6-IPACCESSLOGDP: list 120 denied icmp "
        "192.168.10.5 -> 192.168.30.7 (8/0), 1 packet"
    )
    assert r["event_type"] == "acl_deny"
    assert r["protocol"] == "icmp"
    assert r["dst_ip"] == "192.168.30.7"


def test_rfc3164_with_priority_and_sequence_number():
    r = parse_line(
        "<189>Dec 21 09:30:12 192.168.99.3 000123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed "
        "[user: admin] [Source: 203.0.113.9] [localport: 22] [Reason: Login Authentication "
        "Failed] at 09:30:12 UTC Mon Dec 21 2026",
        default_year=2026,
    )
    assert r["timestamp"] == datetime(2026, 12, 21, 9, 30, 12)
    assert r["device"] == "192.168.99.3"
    assert r["event_type"] == "login_failed"
    assert (r["user"], r["src_ip"], r["dst_port"]) == ("admin", "203.0.113.9", "22")


@pytest.mark.parametrize(
    ("message", "event_type", "field", "value"),
    [
        (
            "%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC "
            "address 0050.7966.6801 on port FastEthernet0/5.",
            "port_security",
            "mac",
            "0050.7966.6801",
        ),
        (
            "%ASA-4-106023: Deny tcp src outside:198.51.100.7/4444 dst dmz:192.168.100.10/445 "
            'by access-group "OUTSIDE_IN" [0x0, 0x0]',
            "acl_deny",
            "src_ip",
            "198.51.100.7",
        ),
        (
            "%ASA-6-302013: Built inbound TCP connection 1 for outside:198.51.100.7/5000 "
            "(198.51.100.7/5000) to dmz:192.168.100.10/443 (192.168.100.10/443)",
            "conn_built",
            "dst_port",
            "443",
        ),
        (
            "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.168.20.10)",
            "config_change",
            "src_ip",
            "192.168.20.10",
        ),
        (
            "%LINK-3-UPDOWN: Interface FastEthernet0/3, changed state to down",
            "link_change",
            "interface",
            "FastEthernet0/3",
        ),
    ],
)
def test_message_types(message, event_type, field, value):
    r = parse_line(f"2026-12-21 10:00:00 DEV 192.168.99.9 {message}")
    assert r["event_type"] == event_type
    assert r[field] == value


def test_unparsable_line_is_kept():
    r = parse_line("garbage that is not syslog", 7)
    assert r["event_type"] == "unparsed"
    assert r["line_no"] == 7
    assert r["raw"] == "garbage that is not syslog"


def test_parse_lines_types_and_blank_lines():
    df = parse_lines([ACL, "", "nonsense", ACL])
    assert len(df) == 3
    assert df["line_no"].tolist() == [1, 3, 4]
    assert str(df["timestamp"].dtype).startswith("datetime64")
    assert df["dst_port"].dtype.name == "Int64"
