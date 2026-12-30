"""Parsing and comparing pre-/post-flight command output (flightcheck.py)."""

from __future__ import annotations

import pytest

from convoy.flightcheck import FlightCheck, checks_for_role, compare, snapshot
from convoy.inventory import FIREWALL_ROLES, Role

FW_STAT = """\
HOST      POLICY           DATE
localhost Example_Policy   27Oct2026 12:14:42 :  [>WAN ] [<WAN ] [>LAN1] [<LAN1] [<vpnt1] [<vpnt3]
"""

BGP = """\
Flags: R - Peer restarted, W - Waiting for End-Of-RIB from Peer, * - Dynamically created Peer

PeerID            AS           Routes  ActRts  State             InUpds  OutUpds  Uptime
192.0.2.1         64512        6       6       Established       9       2        1d16h
192.0.2.2         64512        6       0       Established       5       2        15:50:31
"""

VPN_GAIA = """\
some per-tunnel detail 12345
---------------------------------------------
Site-to-Site

Number of active tunnels - 4

                  Total      IKEv1      IKEv2
IPSEC                 2          0          2
NAT-T                 2          0          2
Total                 4          0          4
---------------------------------------------
trailing detail 999
"""

VPN_SPARK = """\
(5) Site-to-Site tunnels are up:
IPSEC           0
NAT-T           5
"""

ROUTES = """\
Codes: C - Connected, S - Static, R - RIP, B - BGP (D - Default),
       O - OSPF IntraArea (IA - InterArea, E - External, N - NSSA),
       A - Aggregate, K - Kernel Remnant, H - Hidden, P - Suppressed,
       NP - NAT Pool, U - Unreachable, i - Inactive

S               0.0.0.0/0           via 192.0.2.158, WAN, cost 0, age 1927488
B               10.10.0.0/24        via 198.51.100.240, LAN1, cost None, age 1145793
                                        uplink
O IA            10.20.0.0/24        via 198.51.100.1, LAN1, cost 5, age 10
                                    via 198.51.100.2, LAN2, cost 5, age 10
C               127.0.0.0/8         is directly connected, lo
                                        lo
"""

MDSSTAT = """\
CPM: Check Point Security Management Server is running and ready

+------+-------------------+--------------+-------------+-------------+-------------+
| Type | Name              | IP address   | FWM         | FWD         | CPCA        |
+------+-------------------+--------------+-------------+-------------+-------------+
| MDS  |         -         | 192.0.2.210  | up 42931    | up 42921    | up 49182    |
+------+-------------------+--------------+-------------+-------------+-------------+
| DMS  | Example_One       | 192.0.2.211  | up 40239    | up 40324    | down        |
| DMS  | Example_Two       | 192.0.2.212  | up 40550    | up 40319    | up 48065    |
+------+-------------------+--------------+-------------+-------------+-------------+
Total Domain Management Servers checked: 2     2 up   0 down
Tip: Run mdsstat -h for legend
"""

CPSTAT_MG = """\
Product Name:  Check Point Security Management Server
Is started:    1
Active status: standby
ICA status:    0

Connected clients
|admin|host|
"""

CPSTAT_CPSEMD = """\
Process is alive:              1
New events handled:            1234
Process Status:                0
Short Description:
Long Description:
"""


def _matches(check: FlightCheck, before: str, after: str) -> bool:
    return compare(snapshot(check, before), snapshot(check, after)).matches


@pytest.mark.parametrize(
    ("check", "output", "count"),
    [
        (FlightCheck.FW_STAT, FW_STAT, 7),
        (FlightCheck.BGP_PEERS, BGP, 2),
        (FlightCheck.VPN_TUNNELS, VPN_GAIA, 4),
        (FlightCheck.VPN_TUNNELS, VPN_SPARK, 3),
        (FlightCheck.ROUTES, ROUTES, 5),
        (FlightCheck.MDSSTAT, MDSSTAT, 11),
        (FlightCheck.CPSTAT_MG, CPSTAT_MG, 3),
        (FlightCheck.CPSTAT_CPSEMD, CPSTAT_CPSEMD, 4),
    ],
)
def test_sample_output_is_recognised(check: FlightCheck, output: str, count: int) -> None:
    facts = snapshot(check, output).facts
    assert facts is not None and len(facts) == count
    # clish over a pty-ish channel may send CRLF.
    assert snapshot(check, output.replace("\n", "\r\n")).facts == facts


@pytest.mark.parametrize(
    ("check", "output", "old", "new"),
    [
        (FlightCheck.FW_STAT, FW_STAT, "27Oct2026 12:14:42", " 1Nov2026  1:02:03"),
        (FlightCheck.BGP_PEERS, BGP, "9       2        1d16h", "1       1        00:01:10"),
        (FlightCheck.VPN_TUNNELS, VPN_GAIA, "12345", "67890"),
        (FlightCheck.VPN_TUNNELS, VPN_GAIA, "trailing detail 999", ""),
        (FlightCheck.ROUTES, ROUTES, "cost 0, age 1927488", "cost 1, age 12"),
        (FlightCheck.ROUTES, ROUTES, "uplink", "renamed"),
        (FlightCheck.CPSTAT_MG, CPSTAT_MG, "|admin|host|", ""),
        (FlightCheck.CPSTAT_CPSEMD, CPSTAT_CPSEMD, "1234", "5"),
        (FlightCheck.CPSTAT_CPSEMD, CPSTAT_CPSEMD, "Short Description:", "Short Description:   "),
        (FlightCheck.MDSSTAT, MDSSTAT, "up 40239 ", "up 7     "),
        (FlightCheck.MDSSTAT, MDSSTAT, "up 40550", "\x1b[32mup\x1b[0m 123"),
    ],
)
def test_expected_changes_are_ignored(check: FlightCheck, output: str, old: str, new: str) -> None:
    assert old in output
    assert _matches(check, output, output.replace(old, new, 1))


@pytest.mark.parametrize(
    ("check", "output", "old", "new"),
    [
        (FlightCheck.FW_STAT, FW_STAT, "Example_Policy", "InitialPolicy "),
        (FlightCheck.FW_STAT, FW_STAT, " [<vpnt3]", ""),
        (FlightCheck.BGP_PEERS, BGP, "6       0       Established", "6       0       Idle       "),
        (FlightCheck.BGP_PEERS, BGP, "6       6 ", "5       6 "),
        (FlightCheck.VPN_TUNNELS, VPN_GAIA, "tunnels - 4", "tunnels - 3"),
        (FlightCheck.VPN_TUNNELS, VPN_SPARK, "NAT-T           5", "NAT-T           4"),
        (FlightCheck.ROUTES, ROUTES, "198.51.100.240, LAN1", "198.51.100.240, LAN2"),
        (FlightCheck.ROUTES, ROUTES, "via 198.51.100.2, LAN2", "via 198.51.100.3, LAN2"),
        (FlightCheck.ROUTES, ROUTES, "S     ", "B     "),
        (FlightCheck.CPSTAT_MG, CPSTAT_MG, "standby", "active"),
        (FlightCheck.CPSTAT_MG, CPSTAT_MG, "ICA status:    0", "ICA status:    1"),
        (FlightCheck.CPSTAT_CPSEMD, CPSTAT_CPSEMD, "alive:              1", "alive: 0"),
        (FlightCheck.CPSTAT_CPSEMD, CPSTAT_CPSEMD, "Long Description:", "Long Description: x"),
        (FlightCheck.MDSSTAT, MDSSTAT, "up 40324", "down    "),
        (FlightCheck.MDSSTAT, MDSSTAT, "down     ", "up 48351 "),
        (FlightCheck.MDSSTAT, MDSSTAT, "is running and ready", "is initializing"),
    ],
)
def test_real_changes_are_reported(check: FlightCheck, output: str, old: str, new: str) -> None:
    assert old in output
    result = compare(snapshot(check, output), snapshot(check, output.replace(old, new, 1)))
    assert not result.matches
    assert result.missing or result.added


def test_route_active_age_is_ignored() -> None:
    before = """\
Codes: C - Connected, S - Static, R - RIP, B - BGP (D - Default),

S               0.0.0.0/0           via 192.0.2.158, WAN, cost 0, active age 727858
B               10.10.0.0/24        via 198.51.100.7, vpnt3, cost None, active age 177049
                                        example-peer
"""
    after = before.replace("active age 727858", "active age 465").replace(
        "active age 177049", "active age 336"
    )
    assert snapshot(FlightCheck.ROUTES, before).facts == (
        "S 0.0.0.0/0 via 192.0.2.158, WAN",
        "B 10.10.0.0/24 via 198.51.100.7, vpnt3",
    )
    assert _matches(FlightCheck.ROUTES, before, after)
    assert not _matches(FlightCheck.ROUTES, before, after.replace("vpnt3", "vpnt4"))


def test_bgp_peer_order_and_flags_are_ignored() -> None:
    lines = BGP.splitlines()
    swapped = "\n".join([*lines[:3], "R " + lines[4], "*" + lines[3]])
    assert _matches(FlightCheck.BGP_PEERS, BGP, swapped)


def test_lost_peer_is_named() -> None:
    after = "\n".join(BGP.splitlines()[:-1])
    result = compare(snapshot(FlightCheck.BGP_PEERS, BGP), snapshot(FlightCheck.BGP_PEERS, after))
    assert result.missing == ["peer 192.0.2.2 AS 64512 routes 6 active 0 Established"]
    assert result.added == []


@pytest.mark.parametrize(
    ("check", "output"),
    [
        (FlightCheck.BGP_PEERS, BGP + "something unexpected\n"),
        (FlightCheck.ROUTES, ROUTES + "X?  weird row\n"),
        (FlightCheck.FW_STAT, FW_STAT + "odd\n"),
        (FlightCheck.VPN_TUNNELS, "no tunnels here"),
        (FlightCheck.MDSSTAT, "mdsstat: command not found"),
        (FlightCheck.CPSTAT_MG, "Is started:    1\n"),
    ],
)
def test_unrecognised_output_is_compared_whole(check: FlightCheck, output: str) -> None:
    assert snapshot(check, output).facts is None
    assert _matches(check, output, output)
    assert not _matches(check, output, output + "more")


def test_failed_command_never_matches_a_working_one() -> None:
    ok = snapshot(FlightCheck.ROUTES, "")
    assert not compare(ok, snapshot(FlightCheck.ROUTES, "", 1)).matches


def test_config_lock_notice_is_not_a_difference() -> None:
    notice = "CLINFR0771  Config lock is owned by admin. Use the command 'lock database override'\n"
    assert _matches(FlightCheck.ROUTES, notice + ROUTES, ROUTES)
    # Other clish errors are kept, so they can't pass for "nothing listed".
    assert "CLINFR0329" in snapshot(FlightCheck.ROUTES, "CLINFR0329  Invalid command").output


def test_each_role_is_offered_only_the_checks_that_suit_it() -> None:
    management = {
        Role.PRIMARY_SMS: ["cpstat_mg"],
        Role.SECONDARY_SMS: ["cpstat_mg"],
        Role.MANAGEMENT: ["cpstat_mg"],
        Role.PRIMARY_MDS: ["mdsstat"],
        Role.SECONDARY_MDS: ["mdsstat"],
        Role.MDS: ["mdsstat"],
        Role.MLM: ["mdsstat"],
        Role.SMARTEVENT: ["cpstat_cpsemd"],
        Role.LOG_SERVER: [],
    }
    firewall = {role: ["fw_stat", "bgp_peers", "vpn_tunnels", "routes"] for role in FIREWALL_ROLES}
    expected = {role: ["routes", *extra] for role, extra in management.items()} | firewall
    assert {role: checks_for_role(role) for role in Role} == expected
