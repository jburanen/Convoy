"""Pre-/post-flight health checks: what to compare in each command's output.

An install can be told to run a few read-only commands on its target
before and after the patch. This module is the pure half — which commands
exist, and how each output is reduced to the facts that must survive a patch
(leaving out route ages, BGP uptimes, policy install dates and the like). The
half that runs them inside a job is services/flight_ops.py.

Parsers return None for output they don't fully recognise; it is then compared
as whole text, so an unknown format can only ever produce a false warning,
never hide a real difference.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum

from .inventory import FIREWALL_ROLES, Role


class FlightCheck(StrEnum):
    """The commands on offer. Values are stored in job params and environment
    defaults, and used as the checkbox values in the install dialog."""

    FW_STAT = "fw_stat"
    BGP_PEERS = "bgp_peers"
    VPN_TUNNELS = "vpn_tunnels"
    ROUTES = "routes"
    MDSSTAT = "mdsstat"  # Multi-Domain (MDS/MLM) servers only
    CPSTAT_MG = "cpstat_mg"  # Security Management Servers only
    CPSTAT_CPSEMD = "cpstat_cpsemd"  # SmartEvent servers only

    @property
    def command(self) -> str:
        return _COMMANDS[self]

    @property
    def needs_expert(self) -> bool:
        """An expert-mode (bash) command rather than a clish one."""
        return self is FlightCheck.MDSSTAT

    @property
    def slow_to_settle(self) -> bool:
        """Reports on management processes, which take far longer to start after
        a reboot than a firewall's sessions and tunnels."""
        return self in (FlightCheck.MDSSTAT, FlightCheck.CPSTAT_MG, FlightCheck.CPSTAT_CPSEMD)


_COMMANDS = {
    FlightCheck.FW_STAT: "fw stat",
    FlightCheck.BGP_PEERS: "show bgp peers",
    FlightCheck.VPN_TUNNELS: "vpn tu tlist",
    FlightCheck.ROUTES: "show route",
    FlightCheck.MDSSTAT: "mdsstat",
    FlightCheck.CPSTAT_MG: "cpstat mg",
    FlightCheck.CPSTAT_CPSEMD: "cpstat cpsemd",
}


_SMS_ROLES = (Role.PRIMARY_SMS, Role.SECONDARY_SMS, Role.MANAGEMENT)
_MDS_ROLES = (Role.PRIMARY_MDS, Role.SECONDARY_MDS, Role.MLM, Role.MDS)

# Which hosts each check says something about; one not listed suits every host.
_CHECK_ROLES: dict[FlightCheck, tuple[Role, ...]] = {
    FlightCheck.FW_STAT: FIREWALL_ROLES,
    FlightCheck.BGP_PEERS: FIREWALL_ROLES,
    FlightCheck.VPN_TUNNELS: FIREWALL_ROLES,
    FlightCheck.MDSSTAT: _MDS_ROLES,
    FlightCheck.CPSTAT_MG: _SMS_ROLES,
    FlightCheck.CPSTAT_CPSEMD: (Role.SMARTEVENT,),
}


def checks_for_role(role: Role) -> list[FlightCheck]:
    """The checks an install on a host with this role offers and accepts."""
    return [c for c in FlightCheck if role in _CHECK_ROLES.get(c, (role,))]


@dataclass(frozen=True)
class Snapshot:
    """One command's output at one point in time."""

    check: FlightCheck
    output: str
    exit_status: int = 0
    # Comparable facts; None when the output wasn't recognised.
    facts: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Comparison:
    matches: bool
    missing: list[str] = field(default_factory=list)  # before the install only
    added: list[str] = field(default_factory=list)  # after the install only


# Printed ahead of the answer when someone else holds the config lock; says
# nothing about the host's health. Other CLINFR lines are real errors: keep them.
_LOCK_NOTICE_RE = re.compile(r"^CLINFR(?:0771|0519)\b.*(?:\n|$)", re.MULTILINE)


# Expert-mode commands run on a pty, where they may color their output.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def snapshot(check: FlightCheck, stdout: str, exit_status: int = 0) -> Snapshot:
    output = (
        _LOCK_NOTICE_RE.sub("", _ANSI_RE.sub("", stdout).replace("\r", "")).strip("\n").rstrip()
    )
    facts = _PARSERS[check](output) if exit_status == 0 else None
    return Snapshot(
        check=check,
        output=output,
        exit_status=exit_status,
        facts=None if facts is None else tuple(facts),
    )


def compare(before: Snapshot, after: Snapshot) -> Comparison:
    """Order never matters: peers, routes and interfaces are listed in whatever
    order the daemons came up."""
    if before.facts is None or after.facts is None:
        return Comparison(
            before.exit_status == after.exit_status
            and before.output.split() == after.output.split()
        )
    old, new = Counter(before.facts), Counter(after.facts)
    missing, added = sorted((old - new).elements()), sorted((new - old).elements())
    return Comparison(not missing and not added, missing, added)


# -- parsers ----------------------------------------------------------------------

_FW_STAT_HEADER_RE = re.compile(r"^\s*HOST\s+POLICY\s+DATE\b")
_FW_STAT_ROW_RE = re.compile(
    r"^\s*(?P<host>\S+)\s+(?P<policy>\S+)\s+"
    r"(?:\d{1,2}[A-Za-z]{3}\d{4}\s+\d{1,2}:\d{2}:\d{2}|-)\s*:(?P<interfaces>.*)$"
)
_FW_STAT_INTERFACE_RE = re.compile(r"([<>])\s*([^\s<>\[\]]+)")


def _parse_fw_stat(output: str) -> list[str] | None:
    """Everything but the DATE column."""
    facts: list[str] = []
    seen_header = False
    for line in output.splitlines():
        if not seen_header:
            seen_header = bool(_FW_STAT_HEADER_RE.match(line))
            continue
        if not line.strip():
            continue
        row = _FW_STAT_ROW_RE.match(line)
        if row is None:
            return None
        facts.append(f"{row['host']} policy {row['policy']}")
        facts += [
            f"{row['host']} interface {direction}{name}"
            for direction, name in _FW_STAT_INTERFACE_RE.findall(row["interfaces"])
        ]
    return facts if seen_header else None


_BGP_HEADER_RE = re.compile(r"^\s*PeerID\s+AS\s+Routes\s+ActRts\s+State\b")
_BGP_ROW_RE = re.compile(
    r"^\s*(?:[RW*]\s*)*(?P<peer>[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]+)\s+"
    r"(?P<asn>\S+)\s+(?P<routes>\S+)\s+(?P<active>\S+)\s+(?P<state>\S+)"
)


def _parse_bgp_peers(output: str) -> list[str] | None:
    """PeerID, AS, Routes, ActRts and State; not the update counts or uptime."""
    facts: list[str] = []
    seen_header = False
    for line in output.splitlines():
        if _BGP_HEADER_RE.match(line):
            seen_header = True
            continue
        if not seen_header or not line.strip():
            continue
        row = _BGP_ROW_RE.match(line)
        if row is None:
            return None
        facts.append(
            f"peer {row['peer']} AS {row['asn']} routes {row['routes']} "
            f"active {row['active']} {row['state']}"
        )
    return facts if seen_header else None


_VPN_GAIA_COUNT_RE = re.compile(r"^\s*Number of active tunnels\s*-\s*(\d+)\s*$")
_VPN_GAIA_ROW_RE = re.compile(r"^\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$")
_VPN_SPARK_COUNT_RE = re.compile(
    r"^\s*\((\d+)\)\s+Site-to-Site tunnels?\s+(?:is|are)\s+up\b", re.IGNORECASE
)
_VPN_SPARK_ROW_RE = re.compile(r"^\s*(\S+)\s+(\d+)\s*$")


def _parse_vpn_tunnels(output: str) -> list[str] | None:
    """Only the Site-to-Site tunnel count and its breakdown by type."""
    lines = output.splitlines()
    for i, line in enumerate(lines):
        if spark := _VPN_SPARK_COUNT_RE.match(line):
            facts = [f"active tunnels: {spark[1]}"]
            for row_line in lines[i + 1 :]:
                row = _VPN_SPARK_ROW_RE.match(row_line)
                if row is None:
                    break
                facts.append(f"{row[1]}: {row[2]}")
            return facts if len(facts) > 1 else None
        if line.strip() == "Site-to-Site":
            return _parse_vpn_gaia_section(lines[i + 1 :])
    return None


def _parse_vpn_gaia_section(lines: list[str]) -> list[str] | None:
    count: str | None = None
    rows: list[str] = []
    for line in lines:
        if line.strip().startswith("---"):
            break
        if m := _VPN_GAIA_COUNT_RE.match(line):
            count = m[1]
        elif m := _VPN_GAIA_ROW_RE.match(line):
            rows.append(f"{m[1]}: total {m[2]}, IKEv1 {m[3]}, IKEv2 {m[4]}")
    if count is None or not rows:
        return None
    return [f"active tunnels: {count}", *rows]


# Route rows start in the first column; a code may have a qualifier ("O IA").
_ROUTE_ROW_RE = re.compile(
    r"^(?P<code>[A-Z][A-Za-z*]*(?:\s+[A-Za-z*]+)*)\s+"
    r"(?P<dest>[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*/\d+)(?:\s+(?P<hop>\S.*))?$"
)
_ROUTE_LEGEND_RE = re.compile(r"^\s*(?:Codes:|[A-Za-z]{1,2} - )")


def _route_hop(text: str) -> str:
    """The third column without its cost and age ("active age" on some hosts)."""
    parts = [part.strip() for part in text.split(",")]
    volatile = re.compile(r"(?:cost|(?:active\s+)?age)\b")
    return ", ".join(p for p in parts if p and not volatile.match(p))


def _parse_routes(output: str) -> list[str] | None:
    """Code, destination and next hop/interface; not cost or age. The indented
    line under a route repeats the interface's name or comment, unless it is a
    further next hop of the same route (ECMP)."""
    facts: list[str] = []
    recognised = False
    route = ""
    for line in output.splitlines():
        if not line.strip():
            continue
        if _ROUTE_LEGEND_RE.match(line):
            recognised = True
            continue
        if row := _ROUTE_ROW_RE.match(line):
            recognised = True
            route = f"{' '.join(row['code'].split())} {row['dest']}"
            facts.append(f"{route} {_route_hop(row['hop'] or '')}".rstrip())
        elif not line[0].isspace():
            return None
        elif route and line.lstrip().startswith("via "):
            facts.append(f"{route} {_route_hop(line)}")
    return facts if recognised else None


_MDSSTAT_PID_RE = re.compile(r"\s+\d+$")


def _parse_mdsstat(output: str) -> list[str] | None:
    """Each process's state on the MDS and every domain server, without its PID
    (a restart always changes that). Processes needn't be up, only unchanged.
    Lines outside the table (CPM's state, the totals) are compared as they are."""
    facts: list[str] = []
    header: list[str] = []
    for line in output.splitlines():
        text = " ".join(line.split())
        if not text or text.startswith(("+--", "Tip:")):
            continue
        if not text.startswith("|"):
            facts.append(text)
            continue
        cells = [" ".join(cell.split()) for cell in text.strip("|").split("|")]
        if cells[0] == "Type":
            header = cells
            continue
        if len(cells) < 4 or len(cells) != len(header):
            return None
        server = " ".join(cells[:3])
        facts += [
            f"{server} {process}: {_MDSSTAT_PID_RE.sub('', state)}"
            for process, state in zip(header[3:], cells[3:], strict=True)
        ]
    return facts if header else None


def _cpstat_parser(*labels: str) -> Callable[[str], list[str] | None]:
    """Compares only the ``Label: value`` lines named; a value may be empty.
    Output lacking any of them isn't recognised."""

    def parse(output: str) -> list[str] | None:
        facts: list[str] = []
        seen: set[str] = set()
        for line in output.splitlines():
            label, colon, value = line.partition(":")
            if colon and label.strip() in labels:
                seen.add(label.strip())
                facts.append(f"{label.strip()}: {' '.join(value.split())}".rstrip())
        return facts if len(seen) == len(labels) else None

    return parse


_PARSERS: dict[FlightCheck, Callable[[str], list[str] | None]] = {
    FlightCheck.FW_STAT: _parse_fw_stat,
    FlightCheck.BGP_PEERS: _parse_bgp_peers,
    FlightCheck.VPN_TUNNELS: _parse_vpn_tunnels,
    FlightCheck.ROUTES: _parse_routes,
    FlightCheck.MDSSTAT: _parse_mdsstat,
    FlightCheck.CPSTAT_MG: _cpstat_parser("Is started", "Active status", "ICA status"),
    FlightCheck.CPSTAT_CPSEMD: _cpstat_parser(
        "Process is alive", "Process Status", "Short Description", "Long Description"
    ),
}
