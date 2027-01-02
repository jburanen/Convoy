"""Command-line interface (Typer).

Verbs map to orchestration actions. Mutating verbs are dry-run by default; real
execution requires an explicit ``--execute``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from . import __version__
from .config import Config
from .errors import ConfigError, OrchestratorError, StoreError
from .inventory import Inventory
from .orchestrator import Orchestrator
from .reporting import configure_logging
from .store import Store, utcnow
from .web.api_tokens import ApiTokenManager, TokenScope

app = typer.Typer(
    name="convoy",
    help="Orchestrate Check Point CDT/CPUSE patching across management servers and firewalls.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

InventoryOpt = Annotated[Path, typer.Option("--inventory", "-i", help="Path to inventory YAML.")]
ConfigOpt = Annotated[Path | None, typer.Option("--config", "-c", help="Path to config YAML.")]


def _load(inventory: Path, config: Path | None) -> Orchestrator:
    inv = Inventory.load(inventory)
    cfg = Config.load(config)
    return Orchestrator(inv, cfg)


@app.callback()
def _main(
    json_logs: bool = typer.Option(False, "--json-logs", help="Emit structured JSON logs."),
) -> None:
    configure_logging(json_output=json_logs)


@app.command()
def version() -> None:
    """Print the tool version."""
    console.print(f"convoy {__version__}")


@app.command()
def validate(inventory: InventoryOpt, config: ConfigOpt = None) -> None:
    """Load and validate the inventory and config without touching any host."""
    try:
        orch = _load(inventory, config)
    except OrchestratorError as exc:
        console.print(f"[red]invalid:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    n_hosts = sum(len(s.hosts) for s in orch.inventory.sites)
    console.print(f"[green]ok[/green]: {len(orch.inventory.sites)} site(s), {n_hosts} host(s)")


@app.command()
def plan(
    package: Annotated[str, typer.Argument(help="Package identifier to deploy.")],
    inventory: InventoryOpt,
    config: ConfigOpt = None,
) -> None:
    """Build and print a deployment run plan (never touches live hosts)."""
    try:
        orch = _load(inventory, config)
        run_plan = orch.build_plan(package)
    except OrchestratorError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(run_plan.describe())


@app.command()
def deploy(
    package: Annotated[str, typer.Argument(help="Package identifier to deploy.")],
    inventory: InventoryOpt,
    config: ConfigOpt = None,
    execute: Annotated[
        bool, typer.Option("--execute", help="Actually run it. Omit for dry-run.")
    ] = False,
) -> None:
    """Execute a deployment. DRY-RUN unless --execute is given."""
    try:
        orch = _load(inventory, config)
        run_plan = orch.build_plan(package, dry_run=not execute)
        console.print(run_plan.describe())
        if not execute:
            console.print("[yellow]dry-run:[/yellow] pass --execute to apply.")
        orch.execute(run_plan)
    except NotImplementedError:
        console.print("[yellow]not yet wired:[/yellow] execution stubs are pending implementation.")
        raise typer.Exit(code=2) from None
    except OrchestratorError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


# -- API tokens ----------------------------------------------------------------------
# For `docker exec`: a first token without the web UI. They work on the running
# service's own database, so they take effect at once.

token_app = typer.Typer(help="API tokens for /api/v1.", no_args_is_help=True)
app.add_typer(token_app, name="token")
CREATED_BY = "cli"


def _tokens(config: Path | None) -> ApiTokenManager:
    # Only warnings, so that stdout has nothing but what was asked for.
    configure_logging(level=logging.WARNING)
    db = Config.load(config).paths.db_path
    if not db.is_file():
        # Store() would make a new one, and the service would never see the token.
        raise ConfigError(f"no Convoy database at {db}: start Convoy first, or check --config")
    return ApiTokenManager(Store(db))


def _fail(exc: Exception) -> typer.Exit:
    typer.echo(f"error: {exc}", err=True)
    return typer.Exit(code=1)


@token_app.command("create")
def token_create(
    name: Annotated[str, typer.Argument(help="A name for what uses it, such as majakka.")],
    scope: Annotated[
        TokenScope,
        typer.Option(help="read; deploy, to patch too; or manage, to set up Convoy too."),
    ] = TokenScope.READ,
    expires_days: Annotated[
        int, typer.Option(min=0, max=3650, help="Days until it expires. 0: never.")
    ] = 365,
    config: ConfigOpt = None,
) -> None:
    """Create a token and print it. It is not shown again."""
    try:
        token, row = _tokens(config).create(
            name, scope, created_by=CREATED_BY, expires_days=expires_days or None
        )
    except OrchestratorError as exc:
        raise _fail(exc) from exc
    until = f"expires {row.expires_at:%Y-%m-%d}" if row.expires_at else "never expires"
    typer.echo(f"Created {row.name!r} ({row.scope}, {until}). It is not shown again:", err=True)
    typer.echo(token)  # alone on stdout, so a script can capture it


@token_app.command("list")
def token_list(config: ConfigOpt = None) -> None:
    """List the tokens, without the tokens themselves."""
    try:
        rows = _tokens(config).list()
    except OrchestratorError as exc:
        raise _fail(exc) from exc
    table = [("NAME", "SCOPE", "CREATED", "BY", "EXPIRES", "LAST USED")]
    for row in rows:
        expired = row.expires_at is not None and row.expires_at <= utcnow()
        table.append(
            (
                row.name,
                row.scope,
                f"{row.created_at:%Y-%m-%d}",
                row.created_by,
                "expired"
                if expired
                else f"{row.expires_at:%Y-%m-%d}"
                if row.expires_at
                else "never",
                f"{row.last_used_at:%Y-%m-%d %H:%M}" if row.last_used_at else "never",
            )
        )
    widths = [max(len(line[i]) for line in table) for i in range(len(table[0]))]
    for line in table:
        typer.echo("  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True)).rstrip())


@token_app.command("revoke")
def token_revoke(
    name: Annotated[str, typer.Argument(help="Its name, from `token list`.")],
    config: ConfigOpt = None,
) -> None:
    """Revoke a token. What uses it loses access at once."""
    try:
        tokens = _tokens(config)
        row = next((t for t in tokens.list() if t.name == name), None)
        if row is None or not tokens.revoke(row.id, revoked_by=CREATED_BY):
            raise StoreError(f"no API token is named {name!r}")
    except OrchestratorError as exc:
        raise _fail(exc) from exc
    typer.echo(f"Revoked {name!r}.")


if __name__ == "__main__":  # pragma: no cover
    app()
