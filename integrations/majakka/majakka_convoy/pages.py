"""What the panels and drawers show. Nothing here asks Convoy anything."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from urllib.parse import urlencode

from majakka.core.models import HealthStatus, Host
from majakka.core.plugins import (
    Button,
    Cell,
    DrawerContent,
    DrawerGroup,
    Fields,
    FieldType,
    Form,
    InputField,
    Stat,
    Stats,
    Table,
    Text,
)
from pydantic import BaseModel

from .api import ConvoyHost, Job, Package, Status
from .setup_pages import SETUP_PAGE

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
Row = list[Cell | Button | str | datetime | None]
CHECK = "check_"  # before the name of each, as a field
CLOUD = "cloud"  # in the drawer for the Deployment Agent, in place of a package
_FILE = "file:"  # before the name of one
PACKAGES_PAGE = "/plugins/convoy/pages/packages"
NO_BROWSER = (
    "To upload packages here, an administrator first has to enter “Address for browsers” in the "
    "settings of this plugin."
)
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
    # These are only in the answers of Convoy with a token that has the scope Manage.
    "prov.add": "Add host to Convoy",
    "prov.edit": "Change host in Convoy",
    "prov.delete": "Remove host from Convoy",
    "prov.bootstrap": "Make account on server",
    "prov.connect": "Connect primary server",
    "prov.apirepair": "Open Management API",
    "prov.s1c": "Connect Smart-1 Cloud",
    "cred.add": "Add credential set",
    "cred.edit": "Change credential set",
    "cred.delete": "Delete credential set",
    "cred.bootstrap": "Make account on firewall",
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
                Stat(
                    label="Packages",
                    value=len(state.packages),
                    note="upload, keep and delete",
                    href=PACKAGES_PAGE,
                ),
            ]
        )
    ]
    if state.status.manages:
        setup = Stat(label="Setup", value="Open", note="for administrators", href=SETUP_PAGE)
        assert isinstance(blocks[0], Stats)
        blocks[0].items.append(setup)
    if not state.status.deploys:
        blocks.append(
            Text(text="The API token can only read, so nothing can be started.", hint=True)
        )
    return blocks


def hosts(
    state: State, known: Mapping[str, Host], missing: Sequence[str], refresh: Button
) -> list[Text | Table]:
    """``known``: those in Majakka, by their key. ``missing``: why others there have no match."""
    blocks: list[Text | Table] = [Text(text=m, status=HealthStatus.WARNING) for m in missing]
    if state.hosts and len(known) < len(state.hosts):
        blocks.append(
            Text(
                text="To deploy to a host from here, add it to Majakka with the OS type Check "
                "Point and the address that it has in Convoy.",
                hint=True,
            )
        )
    return [*blocks, _hosts_table(state, known, refresh)]


_BUTTONS = 5


def _hosts_table(state: State, known: Mapping[str, Host], refresh: Button) -> Table:
    return Table(
        columns=[
            *("Host", "Environment", "Kind", "Version", "JHF", "Deployment Agent", "Cluster"),
            *("Ready", "Checked"),
            *[""] * _BUTTONS,
        ],
        hidden=["Kind", "Deployment Agent"],
        rows=[_host_row(h, state.status.deploys, h.key in known) for h in state.hosts],
        empty="Convoy has no hosts.",
        search=True,
        page_size=50,
        tools=[refresh],
    )


def _host_row(h: ConvoyHost, deploys: bool, known: bool) -> Row:
    cluster = f"{h.cluster or ''} {h.cluster_role or ''}".strip()
    buttons: Row = [""] * _BUTTONS
    if deploys and known and h.problem is None:
        at = {"host": h.key}
        buttons = [
            Button(action="check", label=f"Check {h.name} again", icon="refresh", params=at),
            Button(drawer="import", label=f"Import on {h.name}", icon="download", params=at),
            Button(drawer="install", label=f"Install on {h.name}", icon="upgrade", params=at),
            *["", ""],
        ]
        if h.kind != "spark":  # these have neither
            uninstall, agent = (
                f"Uninstall from {h.name}",
                f"Update the Deployment Agent on {h.name}",
            )
            buttons[3:] = [
                Button(drawer="uninstall", label=uninstall, icon="undo", params=at),
                Button(drawer="agent", label=agent, icon="disc", params=at),
            ]
    return [
        Cell(
            text=h.name,
            tooltip=h.address,
            muted=not known,
            info=(h.problem or ("" if known else "Not a host in Majakka."))[:200],
        ),
        h.environment,
        KINDS.get(h.kind, h.kind),
        h.version or "",
        h.jhf or "",
        h.agent_build or "",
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


def _job_status(j: Job) -> Cell:
    text, health = _STATUS.get(j.status, (j.status, HealthStatus.UNKNOWN))
    if j.status == "running":
        return Cell(text="Running", info=(j.status_text or "")[:200])
    return Cell(text=text, status=health, tooltip=(j.error or "")[:500])


def _job_host(j: Job) -> str:
    return f"{j.environment}/{j.host}" if j.host else ""


def _cancel(j: Job) -> Button:
    on = f" on {j.host}" if j.host else ""
    return Button(
        action="cancel",
        label="Cancel",
        icon="stop",
        params={"job": j.id},
        confirm=f"Cancel {job_name(j).lower()}{on}? It stops at its next safe point: what the "
        "host itself has started runs on.",
    )


def _job_row(j: Job, deploys: bool) -> Row:
    return [
        j.created_at,
        Cell(text=job_name(j), href=f"/plugins/convoy/pages/job?{urlencode({'id': j.id})}"),
        _job_host(j),
        j.package or "",
        _job_status(j),
        j.username or "",
        _cancel(j) if deploys and not j.finished and not j.cancel_requested else "",
    ]


def job_blocks(j: Job, log: str) -> list[Text]:
    """One job, with its log."""
    text, health = _STATUS.get(j.status, (j.status, HealthStatus.UNKNOWN))
    if j.status == "running":
        text = "Running"
    if j.cancel_requested and not j.finished:
        text += ", and stops at its next safe point"
    facts = {"Host": _job_host(j), "Package": j.package, "By": j.username, "Now": j.status_text}
    if j.finished:
        del facts["Now"]
    return [
        Text(text=f"{text}. {j.error or ''}".strip(), status=health),
        *(Text(label=label, text=value) for label, value in facts.items() if value),
        Text(text=log or "Nothing was logged yet.", code=True),
    ]


def _size(size: int) -> str:
    return f"{size / 1024**3:.1f} GB" if size >= 1024**3 else f"{size / 1024**2:.1f} MB"


_KINDS = {
    "archive": "Hotfix or upgrade",
    "spark_image": "Spark firmware",
    "deployment_agent": "Deployment Agent",
}


def packages_table(packages: Sequence[Package], deploys: bool) -> Table:
    return Table(
        columns=["Package", "Kind", "Version", "Take", "Size", "Added", "Deleted on", "", ""],
        rows=[_package_row(p, deploys) for p in packages],
        empty="Convoy has no packages.",
        search=True,
        page_size=50,
    )


def _package_row(p: Package, deploys: bool) -> Row:
    buttons: Row = ["", ""]
    if deploys:
        buttons = [
            Button(
                action="keep",
                label=f"Let Convoy delete {p.filename} later" if p.kept else f"Keep {p.filename}",
                icon="shield",
                on=p.kept,
                params={"package": p.filename, "keep": "false" if p.kept else "true"},
            ),
            Button(
                action="delete",
                label=f"Delete {p.filename}",
                icon="delete",
                params={"package": p.filename},
                confirm=f"Delete {p.filename} from Convoy? Hosts that it was imported on keep it.",
            ),
        ]
    return [
        p.filename,
        _KINDS.get(p.kind, p.kind),
        p.version or "",
        "" if p.take is None else str(p.take),
        _size(p.size),
        p.created_at,
        Cell(text="Kept", muted=True) if p.kept else p.expires_at,
        *buttons,
    ]


def upload_form(browser: str, deploys: bool) -> Text | Form:
    if not browser:
        return Text(text=NO_BROWSER)
    if not deploys:
        return Text(text="The API token can only read, so nothing can be uploaded.")
    files = InputField(
        name="files",
        label="Packages",
        type=FieldType.FILES,
        direct=True,
        help="They go from your browser straight to Convoy.",
    )
    return Form(fields=[files], button=Button(action="upload", label="Upload", primary=True))


def import_drawer(state: State, host: ConvoyHost) -> DrawerContent:
    fit = [p.filename for p in state.packages if p.suits(host)]
    at = {"host": host.key}
    buttons: list[Button] = []
    if fit:
        buttons.append(Button(action="import", label="Import", primary=True, params=at))
        stored = DrawerGroup(
            title="Package",
            hint="Convoy copies it to the host, ready to install. Nothing restarts.",
            parts=[Fields(fields=[_choice(fit)])],
        )
    else:
        none = "Convoy has no package for this host. Upload one first."
        stored = DrawerGroup(title="Package", parts=[Text(text=none)])
    groups = [stored]
    if host.kind != "spark":
        buttons.append(Button(action="import_cloud", label="Import from the cloud", params=at))
        name = InputField(
            name="cloud_package",
            label="Name",
            max_length=300,
            help="As Check Point names it. The host gets it itself, so it needs internet access.",
        )
        groups.append(
            DrawerGroup(title="Or from Check Point's cloud", parts=[Fields(fields=[name])])
        )
    return DrawerContent(
        name=host.name,
        columns=[groups],
        save=buttons[0] if buttons else None,
        more=buttons[1:],
    )


def uninstall_drawer(host: ConvoyHost) -> DrawerContent:
    if not host.installed:
        return _nothing(host, "Convoy knows of no package to uninstall from this host.")
    name = InputField(
        name="host_name",
        label=f"Enter {host.name} to confirm",
        required=True,
        max_length=300,
    )
    group = DrawerGroup(
        title="Package",
        hint="This may take the host back to an earlier version, and restart it.",
        parts=[Fields(fields=[_choice(host.installed), name])],
    )
    save = Button(action="uninstall", label="Uninstall…", danger=True, params={"host": host.key})
    return DrawerContent(name=host.name, columns=[[group]], save=save)


def agent_drawer(state: State, host: ConvoyHost) -> DrawerContent:
    stored = [p.filename for p in state.packages if p.kind == "deployment_agent"]
    source = InputField(
        name="source",
        label="Update it with",
        type=FieldType.SELECT,
        choices={CLOUD: "The newest from Check Point's cloud"} | {_FILE + n: n for n in stored},
        default=CLOUD,
        required=True,
    )
    group = DrawerGroup(
        title="Deployment Agent",
        hint="The host does not restart.",
        parts=[
            Text(label="Now", text=host.agent_build or "not known"),
            Fields(fields=[source]),
        ],
    )
    save = Button(action="agent", label="Update", primary=True, params={"host": host.key})
    return DrawerContent(name=host.name, columns=[[group]], save=save)


def agent_package(source: str) -> str:
    """The package that was chosen in that drawer, or "" for the cloud. Raises ValueError."""
    if source == CLOUD:
        return ""
    if not source.startswith(_FILE) or source == _FILE:
        raise ValueError("Choose what to update the Deployment Agent with.")
    return source.removeprefix(_FILE)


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
    save = Button(action="apply", label="Install…", danger=True, params={"host": host.key})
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
