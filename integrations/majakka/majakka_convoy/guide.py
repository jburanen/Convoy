"""The steps of a new environment, in the order that Convoy's own pages take: bootstrap the primary
server, connect to it, discover the rest, and try to sign in to what was added.

This only remembers where that is, and which job to look at. No secret is in it, and it is only in
memory: after a restart of Majakka, each step still has its own button. Everyone sees the texts, so
they name nothing. What has names in it is on a button, which shows it to administrators.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from majakka.core.plugins import Button, Buttons, Text

from .setup_pages import Setup, warning


@dataclass
class Guide:
    step: str  # bootstrap or primary
    job: str  # of Convoy
    # Of a bootstrap, for the next step.
    server: str = ""
    address: str = ""
    port: int = 22
    credential_set: str = ""
    status: str = ""  # of the job, once it is finished

    def fits(self, setup: Setup) -> bool:
        """Not if what it made is gone, such as with an environment that was deleted."""
        if self.status != "succeeded":
            return True
        if self.step == "primary":
            return setup.primary is not None
        names = [c.name for c in setup.credential_sets]
        return not self.credential_set or self.credential_set in names

    @property
    def made(self) -> bool:
        return self.step == "bootstrap" and self.status == "succeeded"


@dataclass
class SignIn:
    """Convoy trying to sign in to hosts that were added, as it does on its own pages."""

    hosts: list[str]
    busy: bool = True
    failed: dict[str, str] = field(default_factory=dict)  # why, by name
    # Of those, the firewalls that refused the login, and can get the account from the management.
    refused: list[str] = field(default_factory=list)


def refused_login(why: str) -> bool:
    """Not if the host has another key: then nobody tried to sign in, and a bootstrap is wrong."""
    text = why.lower()
    return "auth" in text and "host key" not in text


def guide_blocks(setup: Setup, guide: Guide) -> list[Text | Buttons]:
    at = {"env": setup.environment.name}
    show = Button(action="guide_job", label="Show the job", params=at)
    close = Button(action="guide_close", label="Close", params=at)
    bootstrap = guide.step == "bootstrap"
    if not guide.status:
        text = (
            "Convoy is making its account on the server…"
            if bootstrap
            else "Convoy is connecting to the primary server…"
        )
        return [Text(text=text), Buttons(items=[show])]
    if guide.status != "succeeded":
        text = "Convoy could not make its account on the server."
        if not bootstrap:
            text = "Convoy could not connect to the primary server."
        elif setup.environment.store_credentials:
            text += " Its credentials are stored, so choose to overwrite them when you try again."
        return [warning(text), Buttons(items=[show, close])]
    if not bootstrap:
        servers = Button(
            drawer="discover",
            label="Discover servers",
            primary=True,
            params=at | {"what": "servers"},
        )
        firewalls = Button(
            drawer="discover", label="Discover firewalls", params=at | {"what": "firewalls"}
        )
        text = "Convoy is connected to the primary server. Next: discover the other servers, and "
        return [
            Text(text=text + "then the firewalls."),
            Buttons(items=[servers, firewalls, show, close]),
        ]
    stores = setup.environment.store_credentials
    text = "Convoy's account is on the server" + (", and stored here." if stores else ".")
    if setup.connected or not stores:
        return [Text(text=text), Buttons(items=[show, close])]
    connect = Button(drawer="primary", label="Connect to Primary", primary=True, params=at)
    return [
        Text(text=f"{text} Next: connect to the primary server."),
        Buttons(items=[connect, show, close]),
    ]


def sign_in_blocks(setup: Setup, tried: SignIn) -> list[Text | Buttons]:
    if tried.busy:
        return [Text(text="Convoy tries to sign in to what was added…")]
    at = {"env": setup.environment.name}
    close = Button(action="sign_in_close", label="Close", params=at)
    well = len(tried.hosts) - len(tried.failed)
    text = f"Convoy can sign in to {well} of the {len(tried.hosts)} that were added."
    if not tried.failed:
        return [Text(text=text), Buttons(items=[close])]
    why = Button(action="sign_in_said", label="Show why not", params=at)
    items = [why, close]
    if tried.refused:
        label = f"Bootstrap credentials on {len(tried.refused)}"
        which = at | {"hosts": ",".join(sorted(tried.refused))}
        again = Button(action="bootstrap_refused", label=label, primary=True, params=which)
        items.insert(0, again)
    return [warning(text), Buttons(items=items)]
