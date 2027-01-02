"""What the pages and drawers for setting up Convoy show. Nothing here asks Convoy anything.

Majakka shows the text of a panel to everyone who sees the plugin, and with PanelSpec.admin_only
its buttons to administrators alone. So whatever is about the setup, such as a name or an account,
is on a button or in a drawer, and the text says nothing about it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from urllib.parse import urlencode

from majakka.core.models import HealthStatus
from majakka.core.plugins import (
    Button,
    Buttons,
    DrawerContent,
    DrawerGroup,
    Fields,
    FieldType,
    Group,
    InputField,
    Text,
)
from pydantic import BaseModel

SETUP_PAGE = "/plugins/convoy/pages/setup"
TYPES = {
    "sms": "Security Management (SMS)",
    "mds": "Multi-Domain (MDS)",
    "smart1cloud": "Smart-1 Cloud",
}
_SMS = {
    "primary_sms": "Primary SMS",
    "secondary_sms": "Secondary SMS",
    "log_server": "Log server",
    "smartevent": "SmartEvent",
}
_MDS = {
    "primary_mds": "Primary MDS",
    "secondary_mds": "Secondary MDS",
    "mlm": "Multi-Domain log server",
    "log_server": "Log server",
    "smartevent": "SmartEvent",
}
FIREWALLS = {
    "firewall": "Firewall",
    "cluster_member": "Cluster member",
    "spark_firewall": "Spark firewall",
}
_ROLES = _SMS | _MDS | FIREWALLS
NO_SCOPE = (
    "Convoy can be set up here with an API token that has the scope Manage. The one in the "
    "settings of this plugin does not have it, and a token never gets another scope: make a new "
    "one."
)
ONLY_ADMINS = "Only administrators of Majakka can see and change the setup of Convoy."
MAX_KEY = 20_000
PICK = "pick_"  # before the number of each host that was found, as a field


class Environment(BaseModel):
    name: str
    type: str
    store_credentials: bool
    revision: str


class SetupHost(BaseModel):
    name: str
    address: str
    role: str
    ssh_user: str
    ssh_port: int
    notes: str | None = None
    credential_set: str | None = None
    revision: str
    # Only of a firewall.
    cluster_name: str | None = None
    mds_domain: str | None = None
    tags: list[str] = []


class CredentialSet(BaseModel):
    name: str
    ssh_username: str | None = None
    ssh_auth: str
    has_expert_password: bool
    has_api_key: bool
    default: bool
    used_by: list[str]
    revision: str


class Smart1Cloud(BaseModel):
    maas_host: str
    tenant_uuid: str
    has_api_key: bool
    server: str


class Setup(BaseModel):
    """All of one environment."""

    environment: Environment
    servers: list[SetupHost]
    firewalls: list[SetupHost]
    credential_sets: list[CredentialSet]
    smart1cloud: Smart1Cloud | None = None

    def hosts(self, kind: str) -> list[SetupHost]:
        return self.firewalls if kind == "firewalls" else self.servers

    def host(self, kind: str, name: str) -> SetupHost:
        found = next((h for h in self.hosts(kind) if h.name == name), None)
        if found is None:
            raise ValueError("Convoy has no such host any more. Reload the page.")
        return found

    def credentials(self, name: str) -> CredentialSet:
        found = next((c for c in self.credential_sets if c.name == name), None)
        if found is None:
            raise ValueError("Convoy has no such credential set any more. Reload the page.")
        return found

    def left(self, found: Sequence[Found]) -> dict[int, Found]:
        """Those that Convoy does not have yet, by their place in ``found``."""
        there = {h.name for h in [*self.servers, *self.firewalls]}
        return {n: f for n, f in enumerate(found) if f.name not in there}

    @property
    def primary(self) -> SetupHost | None:
        return next((h for h in self.servers if h.role in ("primary_sms", "primary_mds")), None)

    @property
    def connected(self) -> bool:
        """Whether Convoy has an API key for the primary."""
        login = self.primary and self.primary.credential_set
        return any(c.name == login and c.has_api_key for c in self.credential_sets)

    @property
    def inherited(self) -> str | None:
        """The credentials for what the primary knows: its own."""
        return (self.primary and self.primary.credential_set) or _default(self)

    @property
    def cloud(self) -> bool:
        return self.environment.type == "smart1cloud"

    @property
    def roles(self) -> dict[str, str]:
        return _MDS if self.environment.type == "mds" else _SMS


class Found(BaseModel):
    name: str
    address: str
    role: str
    already_there: bool
    needs_review: bool
    note: str | None = None
    cluster_name: str | None = None
    mds_domain: str | None = None


class Discovery(BaseModel):
    found: list[Found]
    warnings: list[str]


class Domains(BaseModel):
    domains: list[str]
    warnings: list[str]


class ApiAccess(BaseModel):
    started: bool | None = None
    only_local: bool | None = None
    error: str | None = None


def environment_href(name: str) -> str:
    return f"/plugins/convoy/pages/environment?{urlencode({'name': name})}"


def role_name(role: str) -> str:
    return _ROLES.get(role, role)


# ------------------------------------------------------------------ panels
def environments_panel(environments: Sequence[Environment]) -> list[Text | Buttons]:
    add = Button(drawer="environment", label="Add environment", icon="add", with_label=True)
    blocks: list[Text | Buttons] = [Text(text=ONLY_ADMINS, hint=True)]
    if environments:
        blocks.append(
            Buttons(
                items=[
                    Button(
                        action="open",
                        label=f"{e.name}: {TYPES.get(e.type, e.type)}",
                        outline=True,
                        params={"env": e.name},
                    )
                    for e in environments
                ]
            )
        )
    return [*blocks, Buttons(items=[add])]


def environment_panel(setup: Setup) -> list[Text | Buttons]:
    at = {"env": setup.environment.name}
    steps = [Button(drawer="environment", label="Name, type and credentials", params=at)]
    if setup.cloud:
        steps.append(Button(drawer="smart1cloud", label="Connect Smart-1 Cloud", params=at))
    else:
        steps += [
            Button(drawer="bootstrap", label="Bootstrap a management server", params=at),
            Button(drawer="primary", label="Connect to Primary", params=at),
            Button(action="api_access", label="Check its Management API", params=at),
        ]
    steps.append(Button(drawer="discover", label="Discover servers and firewalls", params=at))
    return [Text(text=ONLY_ADMINS, hint=True), Buttons(items=steps)]


def setup_panel(setup: Setup) -> list[Group]:
    at = {"env": setup.environment.name}
    groups = []
    for kind, title, one in (
        ("servers", "Management servers", "server"),
        ("firewalls", "Firewalls", "firewall"),
    ):
        items = [
            Button(
                drawer="host",
                label=_host_label(h, setup.environment.store_credentials),
                icon="pencil",
                with_label=True,
                params=at | {"kind": kind, "host": h.name},
            )
            for h in setup.hosts(kind)
        ]
        if not (kind == "servers" and setup.cloud):
            new = at | {"kind": kind}
            label = f"Add {one}"
            items.append(
                Button(drawer="host", label=label, icon="add", with_label=True, params=new)
            )
        groups.append(Group(title=title, blocks=[Buttons(items=items)] if items else []))
    if setup.environment.store_credentials:
        items = [
            Button(
                drawer="credentials",
                label=_set_label(c),
                icon="pencil",
                with_label=True,
                params=at | {"set": c.name},
            )
            for c in setup.credential_sets
        ]
        items.append(
            Button(
                drawer="credentials",
                label="Add credential set",
                icon="add",
                with_label=True,
                params=at,
            )
        )
        groups.append(Group(title="Credential sets", blocks=[Buttons(items=items)]))
    else:
        groups.append(
            Group(
                title="Credential sets",
                blocks=[
                    Text(
                        text="This environment does not store credentials, so its hosts can only "
                        "be deployed to from Convoy's own UI, which asks for them each time."
                    )
                ],
            )
        )
    return groups


def _host_label(h: SetupHost, stores: bool) -> str:
    login = (h.credential_set or "no credentials") if stores else ""
    return ", ".join(filter(None, (h.name, h.address, role_name(h.role), login)))


def _set_label(c: CredentialSet) -> str:
    used = len(c.used_by)
    return ", ".join(
        filter(
            None,
            (
                c.name,
                c.ssh_username,
                "default" if c.default else "",
                f"used by {used} host{'' if used == 1 else 's'}" if used else "not used",
            ),
        )
    )


# ------------------------------------------------------------------ drawers
def _text(name: str, label: str, value: object = None, **more: object) -> InputField:
    default = None if value is None else str(value)
    return InputField(name=name, label=label, default=default, **{"max_length": 255} | more)


def _port(value: int = 22) -> InputField:
    return InputField(
        name="ssh_port", label="SSH port", type=FieldType.NUMBER, default=value, min=1, max=65535
    )


def _secret(name: str, label: str, **more: object) -> InputField:
    return InputField(name=name, label=label, type=FieldType.SECRET, **{"max_length": 1000} | more)


def _select(
    name: str, label: str, choices: dict[str, str], value: str, **more: object
) -> InputField:
    return InputField(
        name=name, label=label, type=FieldType.SELECT, choices=choices, default=value, **more
    )


def environment_drawer(now: Environment | None) -> DrawerContent:
    fields = [
        _text("name", "Name", now.name if now else None, required=True, max_length=32),
        _select("type", "Management", TYPES, now.type if now else "sms"),
        InputField(
            name="store",
            label="Store credentials in Convoy",
            type=FieldType.BOOL,
            default=now.store_credentials if now else True,
            help="Encrypted. Without this, nothing can be deployed from Majakka, as Convoy then "
            "asks for them each time.",
        ),
    ]
    group = DrawerGroup(title="Environment", parts=[Fields(fields=fields)])
    if now is None:
        save = Button(action="save_environment", label="Add", primary=True)
        return DrawerContent(columns=[[group]], save=save)
    at = {"env": now.name, "revision": now.revision}
    return DrawerContent(
        name=now.name,
        columns=[[group]],
        save=Button(action="save_environment", label="Save", primary=True, params=at),
        delete=Button(
            action="delete_environment",
            label="Delete environment",
            danger=True,
            params=at,
            confirm=f"Delete {now.name} from Convoy, with all its servers, firewalls and "
            "credential sets? Nothing happens to the hosts themselves. This cannot be undone.",
        ),
    )


def host_drawer(setup: Setup, kind: str, now: SetupHost | None) -> DrawerContent:
    environment = setup.environment
    firewall = kind == "firewalls"
    if now and setup.smart1cloud and setup.smart1cloud.server == now.name:
        text = Text(text="This is the connection to Smart-1 Cloud. Change it by connecting again.")
        group = DrawerGroup(title="Server", parts=[text])
        return DrawerContent(name=now.name, columns=[[group]])
    roles = FIREWALLS if firewall else setup.roles
    if now and now.role not in roles:
        roles = roles | {now.role: role_name(now.role)}
    fields = [] if now else [_text("name", "Name", required=True, help=_NAME_HELP)]
    fields += [
        _text("address", "Address", now.address if now else None, required=True),
        _select("role", "Role", roles, now.role if now else next(iter(roles))),
        _port(now.ssh_port if now else 22),
    ]
    if environment.store_credentials:
        fields.append(_credentials(setup, now.credential_set if now else _default(setup)))
    else:
        fields.append(_text("ssh_user", "SSH user", now.ssh_user if now else "admin"))
    if firewall:
        if environment.type == "mds":
            fields.append(_text("mds_domain", "Domain", now.mds_domain if now else None))
        fields += [
            _text(
                "cluster_name",
                "Cluster",
                now.cluster_name if now else None,
                help="The name of the cluster object in SmartConsole. Convoy never installs on two "
                "members at once.",
            ),
            _text("tags", "Tags", ", ".join(now.tags) if now else None, help="With commas."),
        ]
    fields.append(_text("notes", "Notes", now.notes if now else None, lines=3, max_length=2000))
    title = "Firewall" if firewall else "Management server"
    group = DrawerGroup(title=title, parts=[Fields(fields=fields)])
    at = {"env": environment.name, "kind": kind}
    if now is None:
        save = Button(action="save_host", label="Add", primary=True, params=at)
        return DrawerContent(name="", columns=[[group]], save=save)
    at |= {"host": now.name, "revision": now.revision}
    more = [Button(action="host_key", label="Accept a new host key…", params=at)]
    if firewall and environment.store_credentials and now.role != "spark_firewall":
        more.append(Button(action="bootstrap_firewall", label="Bootstrap credentials…", params=at))
    return DrawerContent(
        name=now.name,
        columns=[[group]],
        save=Button(action="save_host", label="Save", primary=True, params=at),
        more=more,
        delete=Button(
            action="delete_host",
            label="Remove",
            danger=True,
            params=at,
            confirm=f"Remove {now.name} from Convoy? Nothing happens to the host itself.",
        ),
    )


_NAME_HELP = "For a firewall or server that the management knows, the name that it has there."


def _default(setup: Setup) -> str | None:
    return next((c.name for c in setup.credential_sets if c.default), None)


# No credential set is called this, as it has an empty name.
NONE = ""


def _credentials(setup: Setup, value: str | None) -> InputField:
    choices = {NONE: "None"} | {c.name: c.name for c in setup.credential_sets}
    return _select("credential_set", "Credentials", choices, value or NONE)


def credentials_drawer(setup: Setup, now: CredentialSet | None) -> DrawerContent:
    def has(there: bool) -> str:
        return "One is stored. Leave it empty to keep it." if there else ""

    auth = now.ssh_auth if now else "none"
    login = [] if now else [_text("name", "Name", required=True)]
    login += [
        _text("ssh_username", "SSH username", now.ssh_username if now else None),
        _secret("ssh_password", "SSH password", help=has(auth == "password")),
        InputField(
            name="ssh_private_key",
            label="Or an SSH private key",
            type=FieldType.SECRET_TEXT,
            max_length=MAX_KEY,
            help=has(auth == "key") or "In place of the password.",
        ),
        _secret(
            "expert_password",
            "Expert password",
            help=has(bool(now and now.has_expert_password)) or "Needed with an SSH login.",
        ),
    ]
    api = _secret(
        "api_key",
        "API key",
        help=has(bool(now and now.has_api_key))
        or "Of the Management API. Connecting to the primary server makes one.",
    )
    groups = [DrawerGroup(title="Login", parts=[Fields(fields=login)])]
    if not setup.cloud or (now and now.has_api_key):
        groups.append(DrawerGroup(title="Management API", parts=[Fields(fields=[api])]))
    at = {"env": setup.environment.name}
    if now is None:
        save = Button(action="save_credentials", label="Add", primary=True, params=at)
        return DrawerContent(columns=[groups], save=save)
    used = ", ".join(now.used_by) or "no host"
    groups.append(DrawerGroup(title="Used by", parts=[Text(text=used)]))
    at |= {"set": now.name, "revision": now.revision}
    more = []
    if not now.default:
        label = "Use for new hosts"
        more.append(Button(action="default_credentials", label=label, params=at))
    return DrawerContent(
        name=now.name,
        columns=[groups],
        save=Button(action="save_credentials", label="Save", primary=True, params=at),
        more=more,
        delete=Button(
            action="delete_credentials",
            label="Delete",
            danger=True,
            params=at,
            confirm=f"Delete {now.name} from Convoy? It is used by {used}. What used it cannot be "
            "deployed to until it has another.",
        ),
    )


def bootstrap_drawer(setup: Setup, *, old: bool) -> DrawerContent:
    """``old``: Convoy is too old to store the account."""
    stores = setup.environment.store_credentials
    if old and stores:
        why = "This needs Convoy 1.13.0 or later, which stores the account as a credential set."
        group = DrawerGroup(title="Server", parts=[Text(text=why)])
        return DrawerContent(name=setup.environment.name, columns=[[group]])
    primary = not setup.connected
    server = [_text("server", "Name", help="Of the primary server, as the management knows it.")]
    account = [
        _text("account_username", "Username", required=True),
        _secret(
            "account_password",
            "Password",
            required=not stores,
            placeholder="Generated" if stores else "",
            help="Leave it empty for a strong one that Convoy generates and stores. Otherwise at "
            "least 8 characters."
            if stores
            else "At least 8 characters.",
        ),
    ]
    if stores:
        help = "Of the credential set that Convoy stores this as. Empty: the username."
        account.insert(0, _text("credential_name", "Credential name", help=help))
        help = "The one that the server already has. Convoy stores it too."
        account.append(_secret("expert_password", "Expert password", required=True, help=help))
    there = DrawerGroup(
        title="Server",
        hint="Convoy signs in once with an account that the server already has. It does not keep "
        "that one.",
        parts=[
            Fields(
                fields=[
                    *(server if primary else []),
                    _text("address", "Address", required=True),
                    _port(),
                    _text("login_username", "Existing user", "admin", required=True),
                    _secret("login_password", "Its password", required=True),
                ]
            )
        ],
    )
    new = DrawerGroup(
        title="Account for Convoy",
        hint="Convoy makes this one on the server"
        + (", and stores it as a credential set." if stores else "."),
        parts=[Fields(fields=account)],
    )
    save = Button(
        action="bootstrap",
        label="Run and continue" if primary else "Run",
        primary=True,
        params={"env": setup.environment.name},
    )
    return DrawerContent(name=setup.environment.name, columns=[[there, new]], save=save)


def primary_drawer(
    setup: Setup, server: str, address: str, port: int, credential_set: str
) -> DrawerContent:
    """Those after ``setup`` are of the bootstrap before, if there was one, or empty."""
    name = setup.environment.name
    sets = [c.name for c in setup.credential_sets if c.ssh_auth != "none" and c.has_expert_password]
    if not sets:
        why = (
            "First add a credential set with an SSH login and an expert password."
            if setup.environment.store_credentials
            else "This environment does not store credentials, so connect it in Convoy's own UI."
        )
        group = DrawerGroup(title="Primary server", parts=[Text(text=why)])
        return DrawerContent(name=name, columns=[[group]])
    now = setup.primary
    login = credential_set or setup.inherited
    fields = [
        _text("name", "Name", now.name if now else server or None, required=True),
        _text("address", "Address", now.address if now else address or None, required=True),
        _port(now.ssh_port if now else port),
        _select(
            "credential_set",
            "Credentials",
            {s: s for s in sets},
            login if login in sets else sets[0],
        ),
    ]
    group = DrawerGroup(
        title="Primary server",
        hint="Convoy adds the server, makes an administrator for its Management API there, and "
        "stores the API key in these credentials. It publishes that change.",
        parts=[Fields(fields=fields)],
    )
    # Of every server, as the user can enter the name of any.
    at = {"env": name, "seen": now.name if now else "", "revision": now.revision if now else ""}
    save = Button(action="connect_primary", label="Connect…", primary=True, params=at)
    return DrawerContent(name=name, columns=[[group]], save=save)


def smart1cloud_drawer(setup: Setup) -> DrawerContent:
    name, now = setup.environment.name, setup.smart1cloud
    if not setup.environment.store_credentials:
        why = "Turn on storing credentials for this environment first."
        return DrawerContent(
            name=name, columns=[[DrawerGroup(title="Smart-1 Cloud", parts=[Text(text=why)])]]
        )
    fields = [
        _text(
            "maas_prefix",
            "Address",
            now.maas_host if now else None,
            required=True,
            help="The part before maas.checkpoint.com, or the whole login URL.",
        ),
        _text("tenant_uuid", "Tenant", now.tenant_uuid if now else None, required=True),
        _secret("api_key", "API key", required=True),
    ]
    group = DrawerGroup(
        title="Smart-1 Cloud",
        hint="They are in Smart-1 Cloud, under Settings, API & SmartConsole.",
        parts=[Fields(fields=fields)],
    )
    revision = setup.host("servers", now.server).revision if now else ""
    save = Button(
        action="connect_cloud",
        label="Connect",
        primary=True,
        params={"env": name, "revision": revision},
    )
    return DrawerContent(name=name, columns=[[group]], save=save)


def discover_drawer(
    setup: Setup, domains: Sequence[str], chosen: str, note: str = ""
) -> DrawerContent:
    """``note``: why there may be no ``domains``, or not all."""
    what = {"firewalls": "Firewalls", "servers": "Other management servers"}
    fields = [_select("what", "Look for", what, chosen if chosen in what else "firewalls")]
    if setup.environment.type == "mds":
        choices = {"": "Choose one" if domains else "None to choose from"}
        choices |= {d: d for d in domains}
        fields.append(_select("domain", "Domain", choices, "", when={"what": "firewalls"}))
    parts: list[Fields | Text] = [Fields(fields=fields)]
    if note:
        parts.append(warning(note[:1000]))
    group = DrawerGroup(
        title="Discover",
        hint="Convoy asks the primary server. It adds nothing: you choose from what it finds.",
        parts=parts,
    )
    save = Button(
        action="discover",
        label="Look for them",
        primary=True,
        params={"env": setup.environment.name},
    )
    return DrawerContent(name=setup.environment.name, columns=[[group]], save=save)


def found_drawer(
    setup: Setup, kind: str, run: str, found: Mapping[int, Found], more: bool
) -> DrawerContent:
    """``more``: there are others, for after these."""
    roles = FIREWALLS if kind == "firewalls" else setup.roles
    fields = []
    for n, f in found.items():
        known = f.role in roles and not f.needs_review
        fields.append(
            _select(
                f"{PICK}{n}",
                f"{f.name}, {f.address}"[:200],
                {"": "Leave it out"} | roles,
                f.role if known else "",
                help="" if known else f"Look at its role first. {f.note or ''}".strip()[:300],
            )
        )
    groups = []
    if setup.environment.store_credentials:
        credentials = Fields(fields=[_credentials(setup, setup.inherited)])
        groups.append(DrawerGroup(title="For all of them", parts=[credentials]))
        if kind == "servers":
            login = [
                _text("login_username", "Existing user"),
                _secret("login_password", "Password"),
            ]
            groups.append(
                DrawerGroup(
                    title="Bootstrap them too",
                    hint="With an account that each of them already has, Convoy makes the one of "
                    "these credentials there. It does not keep this login. Leave it empty to only "
                    "add them.",
                    parts=[Fields(fields=login)],
                )
            )
    hint = "There are more: these come first." if more else ""
    groups.append(DrawerGroup(title="Add as", hint=hint, parts=[Fields(fields=fields)]))
    at = {"env": setup.environment.name, "kind": kind, "run": run}
    save = Button(action="add_found", label="Add them", primary=True, params=at)
    return DrawerContent(name=setup.environment.name, columns=[groups], save=save)


def warning(text: str) -> Text:
    return Text(text=text, status=HealthStatus.WARNING)
