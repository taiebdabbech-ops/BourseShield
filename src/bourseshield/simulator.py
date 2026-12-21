"""Synthetic Syslog generator for the BourseShield exchange network.

Packet Tracer can only export a handful of logs, so to train and evaluate the
detector we simulate a full trading session of the same topology: the devices,
VLANs, ACL numbers and message formats are those configured in
``network/BOURSE_DE_TIBO.pkt``.

Every generated line carries a ground-truth label (``normal`` or the attack
type), written to a companion ``*.labels.csv`` file used for evaluation.
"""

from __future__ import annotations

import csv
import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .topology import DEVICES, SERVERS

ATTACK_TYPES = (
    "port_security",
    "ssh_bruteforce",
    "icmp_scan",
    "acl_flood",
    "intervlan_violation",
)

TRADING_HOSTS = [f"192.168.10.{i}" for i in range(11, 41)]
ADMIN_HOSTS = [f"192.168.20.{i}" for i in range(10, 15)]
NMS_HOST = "192.168.20.10"  # monitoring station that pings the devices
ADMIN_USERS = ["admin", "netops", "tdabbech", "secops"]
EXTERNAL_NETS = ["198.51.100", "203.0.113", "192.0.2"]


@dataclass
class LogEvent:
    timestamp: datetime
    device: str
    tag: str  # e.g. "SEC-6-IPACCESSLOGP"
    message: str
    label: str = "normal"

    def render(self) -> str:
        ts = self.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        return f"{ts} {self.device} {DEVICES[self.device]} %{self.tag}: {self.message}"


class SyslogSimulator:
    """Generate a realistic session of Cisco IOS/ASA logs, with optional attacks."""

    def __init__(self, start: datetime, minutes: int, seed: int = 0) -> None:
        self.start = start
        self.minutes = minutes
        self.rng = random.Random(seed)
        self.events: list[LogEvent] = []
        self._conn_id = 40000

    # ----------------------------------------------------------- helpers
    def _at(self, minute: int, second: float | None = None) -> datetime:
        s = self.rng.uniform(0, 59.9) if second is None else second
        return self.start + timedelta(minutes=minute, seconds=s)

    def _emit(self, ts: datetime, device: str, tag: str, msg: str, label: str = "normal") -> None:
        self.events.append(LogEvent(ts, device, tag, msg, label))

    def _acl(self, ts, device, acl, action, proto, src, dst, dport=None, label="normal"):
        if proto == "icmp":
            msg = f"list {acl} {action} icmp {src} -> {dst} (8/0), 1 packet"
            tag = "SEC-6-IPACCESSLOGDP"
        else:
            sport = self.rng.randint(49152, 65535)
            msg = f"list {acl} {action} {proto} {src}({sport}) -> {dst}({dport}), 1 packet"
            tag = "SEC-6-IPACCESSLOGP"
        self._emit(ts, device, tag, msg, label)

    def _login(self, ts, device, user, src, ok: bool, label="normal"):
        when = ts.strftime("%H:%M:%S UTC %a %b %d %Y")
        if ok:
            tag, msg = (
                "SEC_LOGIN-5-LOGIN_SUCCESS",
                (f"Login Success [user: {user}] [Source: {src}] [localport: 22] at {when}"),
            )
        else:
            tag, msg = (
                "SEC_LOGIN-4-LOGIN_FAILED",
                (
                    f"Login failed [user: {user}] [Source: {src}] [localport: 22] "
                    f"[Reason: Login Authentication Failed] at {when}"
                ),
            )
        self._emit(ts, device, tag, msg, label)

    def _external_ip(self) -> str:
        return f"{self.rng.choice(EXTERNAL_NETS)}.{self.rng.randint(2, 254)}"

    # ----------------------------------------------------- normal traffic
    def generate_normal(self) -> SyslogSimulator:
        rng = self.rng
        for router, nbr in (("R1-EDGE", "10.0.0.2"), ("R2-INTERNE", "10.0.0.1")):
            self._emit(
                self._at(0, 1 + rng.random()),
                router,
                "OSPF-5-ADJCHG",
                f"Process 1, Nbr {nbr} on GigabitEthernet0/1 from LOADING to FULL, Loading Done",
            )
        engine, market = SERVERS["SRV-TRADING-ENGINE"], SERVERS["SRV-MARKET-DATA"]

        for m in range(self.minutes):
            # Traders: orders to the matching engine, quotes from market data.
            for host in TRADING_HOSTS:
                if rng.random() < 0.45:
                    for _ in range(rng.randint(1, 3)):
                        dst, port = rng.choice([(engine, 443), (engine, 8443), (market, 9000)])
                        self._acl(self._at(m), "SW-CORE", 110, "permitted", "tcp", host, dst, port)
                if rng.random() < 0.006:  # an occasional mis-click / misconfigured app
                    admin_pc = f"192.168.20.{rng.randint(10, 14)}"
                    dst = rng.choice([SERVERS["SRV-AAA-RADIUS"], admin_pc])
                    port = rng.choice([22, 445, 3389, 1812])
                    self._acl(self._at(m), "SW-CORE", 110, "denied", "tcp", host, dst, port)

            # Administrators: SSH to devices, HTTPS to servers.
            for host in ADMIN_HOSTS:
                if rng.random() < 0.25:
                    dst = rng.choice(list(SERVERS.values())[:4])
                    self._acl(
                        self._at(m),
                        "SW-CORE",
                        120,
                        "permitted",
                        "tcp",
                        host,
                        dst,
                        rng.choice([22, 443]),
                    )
                if rng.random() < 0.04:
                    device = rng.choice(list(DEVICES))
                    user = rng.choice(ADMIN_USERS)
                    ts = self._at(m, rng.uniform(0, 50))
                    if rng.random() < 0.15:  # typo, then success
                        self._login(ts, device, user, host, ok=False)
                        ts += timedelta(seconds=rng.uniform(3, 8))
                    self._login(ts, device, user, host, ok=True)
                    if rng.random() < 0.2:
                        self._emit(
                            ts + timedelta(seconds=rng.uniform(5, 9)),
                            device,
                            "SYS-5-CONFIG_I",
                            f"Configured from console by {user} on vty0 ({host})",
                        )

            # NMS reachability checks every 5 minutes.
            if m % 5 == 0:
                for dev_ip in DEVICES.values():
                    self._acl(
                        self._at(m, rng.uniform(0, 5)),
                        "SW-CORE",
                        120,
                        "permitted",
                        "icmp",
                        NMS_HOST,
                        dev_ip,
                    )

            # Internet clients reaching the DMZ through the ASA.
            for _ in range(rng.randint(4, 12)):
                src, dst = self._external_ip(), rng.choice([SERVERS["DMZ-WEB"], SERVERS["DMZ-API"]])
                sport, ts = rng.randint(1024, 65535), self._at(m)
                self._conn_id += 1
                self._emit(
                    ts,
                    "ASA-FW",
                    "ASA-6-302013",
                    f"Built inbound TCP connection {self._conn_id} for outside:{src}/{sport} "
                    f"({src}/{sport}) to dmz:{dst}/443 ({dst}/443)",
                )
                if rng.random() < 0.7:
                    self._emit(
                        ts + timedelta(seconds=rng.uniform(1, 30)),
                        "ASA-FW",
                        "ASA-6-302014",
                        f"Teardown TCP connection {self._conn_id} for outside:{src}/{sport} "
                        f"to dmz:{dst}/443 duration 0:00:{rng.randint(1, 30):02d} bytes "
                        f"{rng.randint(800, 90000)} TCP FINs",
                    )
            if rng.random() < 0.35:  # background internet noise
                src = self._external_ip()
                self._emit(
                    self._at(m),
                    "ASA-FW",
                    "ASA-4-106023",
                    f"Deny tcp src outside:{src}/{rng.randint(1024, 65535)} dst "
                    f"dmz:{SERVERS['DMZ-WEB']}/{rng.choice([23, 445, 3389, 8080])} "
                    'by access-group "OUTSIDE_IN" [0x0, 0x0]',
                )

            # Rare link flap on an access switch.
            if rng.random() < 0.004:
                sw = rng.choice(["SW-TRADING", "SW-ADMIN", "SW-SERVERS"])
                iface = f"FastEthernet0/{rng.randint(1, 24)}"
                ts = self._at(m, rng.uniform(0, 40))
                for state, delay in (("down", 0), ("up", rng.uniform(5, 15))):
                    t = ts + timedelta(seconds=delay)
                    sev = 3
                    self._emit(
                        t, sw, f"LINK-{sev}-UPDOWN", f"Interface {iface}, changed state to {state}"
                    )
                    self._emit(
                        t + timedelta(seconds=1),
                        sw,
                        "LINEPROTO-5-UPDOWN",
                        f"Line protocol on Interface {iface}, changed state to {state}",
                    )
        return self

    # ------------------------------------------------------------ attacks
    def inject(self, attack: str, minute: int) -> None:
        """Inject one attack incident starting at ``minute``."""
        rng = self.rng
        label = attack
        if attack == "port_security":
            port = rng.randint(1, 24)
            mac = ":".join(f"{rng.randint(0, 255):02x}" for _ in range(6)).replace(":", "")
            mac = f"{mac[:4]}.{mac[4:8]}.{mac[8:]}"
            ts = self._at(minute, rng.uniform(0, 40))
            self._emit(
                ts,
                "SW-TRADING",
                "PORT_SECURITY-2-PSECURE_VIOLATION",
                f"Security violation occurred, caused by MAC address {mac} "
                f"on port FastEthernet0/{port}.",
                label,
            )
            self._emit(
                ts,
                "SW-TRADING",
                "PM-4-ERR_DISABLE",
                f"psecure-violation error detected on Fa0/{port}, putting Fa0/{port} "
                "in err-disable state",
                label,
            )
            self._emit(
                ts + timedelta(seconds=1),
                "SW-TRADING",
                "LINK-3-UPDOWN",
                f"Interface FastEthernet0/{port}, changed state to down",
                label,
            )
            self._emit(
                ts + timedelta(seconds=2),
                "SW-TRADING",
                "LINEPROTO-5-UPDOWN",
                f"Line protocol on Interface FastEthernet0/{port}, changed state to down",
                label,
            )

        elif attack == "ssh_bruteforce":
            if rng.random() < 0.5:
                src, device = self._external_ip(), "R1-EDGE"
            else:
                src, device = rng.choice(TRADING_HOSTS), rng.choice(["SW-CORE", "R2-INTERNE"])
            duration = rng.randint(1, 4)
            attempts = rng.randint(8, 25) * duration
            t0 = self._at(minute, 0)
            for i in range(attempts):
                ts = t0 + timedelta(seconds=i * duration * 60 / attempts + rng.uniform(0, 1))
                user = rng.choice(["admin", "root", "cisco", "administrator", "trader"])
                self._login(ts, device, user, src, ok=False, label=label)

        elif attack == "icmp_scan":
            src = rng.choice(TRADING_HOSTS)
            subnet = rng.choice(["192.168.30", "192.168.20"])
            hosts = rng.sample(range(1, 255), rng.randint(40, 200))
            t0, span = self._at(minute, 0), rng.uniform(40, 150)
            for i, h in enumerate(sorted(hosts)):
                ts = t0 + timedelta(seconds=i * span / len(hosts))
                self._acl(ts, "SW-CORE", 110, "denied", "icmp", src, f"{subnet}.{h}", label=label)

        elif attack == "acl_flood":
            src = rng.choice(TRADING_HOSTS + [self._external_ip()])
            dst = rng.choice(
                [SERVERS["SRV-AAA-RADIUS"], SERVERS["SRV-SYSLOG"], SERVERS["SRV-TRADING-ENGINE"]]
            )
            t0 = self._at(minute, rng.uniform(0, 25))
            for _ in range(rng.randint(50, 160)):
                ts = t0 + timedelta(seconds=rng.uniform(0, 30))
                self._acl(
                    ts,
                    "SW-CORE",
                    110,
                    "denied",
                    "tcp",
                    src,
                    dst,
                    rng.randint(1, 10000),
                    label=label,
                )

        elif attack == "intervlan_violation":
            src = rng.choice(TRADING_HOSTS)
            t0 = self._at(minute, rng.uniform(0, 30))
            for _ in range(rng.randint(4, 10)):
                dst = f"192.168.20.{rng.randint(10, 14)}"
                ts = t0 + timedelta(seconds=rng.uniform(0, 25))
                self._acl(
                    ts,
                    "SW-CORE",
                    110,
                    "denied",
                    "tcp",
                    src,
                    dst,
                    rng.choice([22, 23, 445, 3389]),
                    label=label,
                )
        else:
            raise ValueError(f"Unknown attack type: {attack!r}")

    def inject_campaign(self, per_type: int = 3) -> list[tuple[str, int]]:
        """Inject ``per_type`` incidents of every attack type at spaced minutes."""
        n = per_type * len(ATTACK_TYPES)
        slots = self.rng.sample(range(5, self.minutes - 5, 5), n)
        plan = [
            (a, slots[i * len(ATTACK_TYPES) + j])
            for i in range(per_type)
            for j, a in enumerate(ATTACK_TYPES)
        ]
        for attack, minute in plan:
            self.inject(attack, minute)
        return sorted(plan, key=lambda p: p[1])

    # ------------------------------------------------------------- output
    def sorted_events(self) -> list[LogEvent]:
        return sorted(self.events, key=lambda e: e.timestamp)

    def write(self, log_path: str | Path, labels_path: str | Path | None = None) -> int:
        log_path = Path(log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        events = self.sorted_events()
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.writelines(e.render() + "\n" for e in events)
        if labels_path is not None:
            with open(labels_path, "w", encoding="utf-8", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerow(["line_no", "label"])
                writer.writerows((i, e.label) for i, e in enumerate(events, start=1))
        return len(events)


def labels_path_for(log_path: str | Path) -> Path:
    """Conventional location of the ground-truth file of a log file."""
    p = Path(log_path)
    return p.with_name(p.stem + ".labels.csv")
