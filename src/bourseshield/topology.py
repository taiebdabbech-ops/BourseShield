"""Static description of the BourseShield network (mirrors the Packet Tracer lab).

The values here are shared by the log simulator, the feature extractor and the
dashboard so that every component agrees on what each subnet means.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Network, ip_address


@dataclass(frozen=True)
class Zone:
    name: str
    vlan: int
    network: IPv4Network
    security: str


ZONES: tuple[Zone, ...] = (
    Zone("Trading", 10, IPv4Network("192.168.10.0/24"), "Port-Security + ACL"),
    Zone("Administration", 20, IPv4Network("192.168.20.0/24"), "SSH only"),
    Zone("Servers", 30, IPv4Network("192.168.30.0/24"), "Strict ACL"),
    Zone("Management", 99, IPv4Network("192.168.99.0/24"), "Native VLAN"),
    Zone("DMZ", 100, IPv4Network("192.168.100.0/24"), "ASA firewall"),
)

#: Network devices that forward their logs to SRV-SYSLOG (hostname -> management IP).
DEVICES: dict[str, str] = {
    "R1-EDGE": "192.168.99.1",
    "R2-INTERNE": "192.168.99.2",
    "SW-CORE": "192.168.99.3",
    "SW-TRADING": "192.168.99.11",
    "SW-ADMIN": "192.168.99.12",
    "SW-SERVERS": "192.168.99.13",
    "ASA-FW": "192.168.99.254",
}

#: Well-known servers of the Servers and DMZ zones.
SERVERS: dict[str, str] = {
    "SRV-TRADING-ENGINE": "192.168.30.10",
    "SRV-MARKET-DATA": "192.168.30.11",
    "SRV-AAA-RADIUS": "192.168.30.15",
    "SRV-SYSLOG": "192.168.30.20",
    "DMZ-WEB": "192.168.100.10",
    "DMZ-API": "192.168.100.11",
}


@lru_cache(maxsize=4096)
def zone_of(ip: str | None) -> str:
    """Return the zone name of an IP address ("External" if outside the lab)."""
    if not ip:
        return "Unknown"
    try:
        addr: IPv4Address = ip_address(ip)  # type: ignore[assignment]
    except ValueError:
        return "Unknown"
    for zone in ZONES:
        if addr in zone.network:
            return zone.name
    return "External"
