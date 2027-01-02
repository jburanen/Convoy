"""What the panels and drawers show. Nothing here asks Convoy anything."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from majakka.core.models import HealthStatus
from majakka.core.plugins import (
    Button,
    Cell,
    DrawerContent,
    DrawerGroup,
    Fields,
    FieldType,
    InputField,
    Stat,
    Stats,
    Table,
    Text,
)
from pydantic import BaseModel

from .api import ConvoyHost, Job, Package, Status

KINDS = {"management": "Management server", "firewall": "Firewall", "spark": "Spark firewall"}
# As Convoy's install dialog has them.
CHECKS = {
    "fw_stat": "fw stat",
    "bgp_peers": "show bgp peers",
    "vpn_tunnels": "vpn tu tlist",
    "routes": "show route",
    "mdsstat": "mdsstat",
    "cpstat_mg": "cpstat mg",
    "cpstat_cpsemd": "cpstat cpsemd",
}
CHECK = "check_"  # before the name of each, as a field
_JOBS = {
    "cpuse.import": "Import",
    "cpuse.cloudimport": "Import from the cloud",
    "cpuse.install": "Install",
    "cpuse.uninstall": "Uninstall",
    "cpuse.daupgrade": "Upgrade the Deployment Agent",
    "cpuse.dacloud": "Update the Deployment Agent",
    "spark.scp": "Copy firmware",
    "spark.install": "Install firmware",
    "pkgs.upload": "Upload to Convoy",
    "pkgs.keep": "Keep package",
    "pkgs.notkeep": "Stop keeping package",
    "pkgs.delete": "Delete package",
}
_STATUS = {
    "pending": ("Waiting", HealthStatus.UNKNOWN),
    "succeeded": ("Succeeded", HealthStatus.OK),
    "succeeded_warn": ("Succeeded, review it", HealthStatus.WARNING),
    "failed": ("Failed", HealthStatus.CRITICAL),
    "cancelled": ("Cancelled", HealthStatus.UNKNOWN),
    "interrupted": ("Interrupted", HealthStatus.CRITICAL),
    "timed_out": ("Timed out", HealthStatus.WARNING),
}


class State(BaseModel):
    url: str  # with another address, it is the state of another Convoy
    read_at: datetime
    status: Status
    hosts: list[ConvoyHost]
    packages: list[Package]

    def host(self, key: str) -> ConvoyHost | None:
        return next((h for h in self.hosts if h.key == key), None)


def job_name(job: Job) -> str:
    return _JOBS.get(job.kind, job.kind)


def overview(state: State) -> list[Stats | Text]:
    ready = sum(bool(h.ready) for h in state.hosts)
    unchecked = sum(h.checked_at is None for h in state.hosts)
    closed = sum(h.problem is not None for h in state.hosts)
    blocks: list[Stats | Text] = [
        Stats(
            items=[
                Stat(label="Hosts", value=len(state.hosts)),
                Stat(label="Ready to install", value=ready, note="hosts with a package imported"),
                Stat(label="Never checked", value=unchecked),
                Stat(label="Only from Convoy", value=closed, note="cannot be deployed to here"),
            ]
        )
    ]
    if not state.status.deploys:
        blocks.append(
            Text(text="The API token can only read, so nothing can be started.", hint=True)
        )
    return blocks


def hosts_table(state: State, refresh: Button) -> Table:
    return Table(
        columns=[
            *("Host", "Environment", "Kind", "Version", "JHF", "Cluster", "Ready", "Checked"),
            *("", "", ""),  # the buttons
        ],
        hidden=["Kind"],
        rows=[_host_row(h, state.status.deploys) for h in state.hosts],
        empty="Convoy has no hosts.",
        search=True,
        page_size=50,
        tools=[refresh],
    )


def _host_row(h: ConvoyHost, deploys: bool) -> list[Cell | Button | str | datetime | None]:
    cluster = f"{h.cluster or ''} {h.cluster_role or ''}".strip()
    buttons: list[Cell | Button | str | datetime | None] = ["", "", ""]
    if deploys and h.problem is None:
        at = {"host": h.key}
        buttons = [
            Button(action="check", label=f"Check {h.name} again", icon="refresh", params=at),
            Button(drawer="import", label=f"Import on {h.name}", icon="download", params=at),
            Button(drawer="install", label=f"Install on {h.name}", icon="upgrade", params=at),
        ]
    return [
        Cell(text=h.name, tooltip=h.address, info=(h.problem or "")[:200]),
        h.environment,
        KINDS.get(h.kind, h.kind),
        h.version or "",
        h.jhf or "",
        cluster,
        ", ".join(h.ready),
        h.checked_at or Cell(text="Never", muted=True),
        *buttons,
    ]


def jobs_table(jobs: Sequence[Job], deploys: bool) -> Table:
    return Table(
        columns=["Started", "Job", "Host", "Package", "Status", "By", ""],
        rows=[_job_row(j, deploys) for j in jobs],
        empty="No deployments yet.",
        search=True,
        page_size=25,
    )


def _job_row(j: Job, deploys: bool) -> list[Cell | Button | str | datetime | None]:
    text, health = _STATUS.get(j.status, (j.status, HealthStatus.UNKNOWN))
    if j.status == "running":
        status = Cell(text="Running", info=(j.status_text or "")[:200])
    else:
        status = Cell(text=text, status=health, tooltip=(j.error or "")[:500])
    cancel: Button | str = ""
    if deploys and not j.finished and not j.cancel_requested:
        cancel = Button(
            action="cancel",
            label="Cancel",
            icon="stop",
            params={"job": j.id},
            confirm=f"Cancel {job_name(j).lower()} on {j.host}? It stops at its next safe point: "
            "what the host itself has started runs on.",
        )
    return [
        j.created_at,
        job_name(j),
        f"{j.environment}/{j.host}" if j.host else "",
        j.package or "",
        status,
        j.username or "",
        cancel,
    ]


def import_drawer(state: State, host: ConvoyHost) -> DrawerContent:
    fit = [p.filename for p in state.packages if p.suits(host)]
    if not fit:
        return _nothing(host, "Convoy has no package for this host. Upload one in Convoy first.")
    group = DrawerGroup(
        title="Package",
        hint="Convoy copies it to the host, ready to install. Nothing restarts.",
        parts=[Fields(fields=[_choice(fit)])],
    )
    save = Button(action="import", label="Import", primary=True, params={"host": host.key})
    return DrawerContent(name=host.name, columns=[[group]], save=save)


def install_drawer(host: ConvoyHost) -> DrawerContent:
    if not host.ready:
        return _nothing(host, "No package is ready to install on this host. Import one first.")
    package = DrawerGroup(
        title="Package",
        parts=[
            Fields(
                fields=[
                    _choice(host.ready),
                    InputField(
                        name="verify_first",
                        label="Verify it first",
                        type=FieldType.BOOL,
                        default=True,
                        help="Not for Spark firewalls, which cannot do this.",
                    ),
                ]
            )
        ],
    )
    groups = [package]
    if host.flight_checks:
        checks = [
            InputField(name=CHECK + c, label=CHECKS.get(c, c), type=FieldType.BOOL, default=False)
            for c in host.flight_checks
        ]
        groups.append(
            DrawerGroup(
                title="Compare before and after",
                hint="Convoy runs these before and after the installation. If anything differs, "
                "the job asks for a review.",
                parts=[Fields(fields=checks)],
            )
        )
    save = Button(action="install", label="Install…", danger=True, params={"host": host.key})
    return DrawerContent(name=host.name, columns=[groups], save=save)


def _choice(names: Sequence[str]) -> InputField:
    return InputField(
        name="package",
        label="Package",
        type=FieldType.SELECT,
        choices={n: n for n in names},
        default=names[0],
        required=True,
    )


def _nothing(host: ConvoyHost, why: str) -> DrawerContent:
    return DrawerContent(
        name=host.name, columns=[[DrawerGroup(title="Package", parts=[Text(text=why)])]]
    )
