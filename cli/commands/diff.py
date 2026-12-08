"""Diff command."""

import json

import click

from cli.common import load_session, vendor_option
from core.diff import diff_sessions


@click.command()
@click.argument("file_a", type=click.Path(exists=True))
@click.argument("file_b", type=click.Path(exists=True))
@vendor_option
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
def diff(file_a, file_b, vendor, output):
    """Compare two firewall config files."""
    session_a, _ = load_session(file_a, vendor)
    session_b, _ = load_session(file_b, vendor)

    result = diff_sessions(session_a, session_b)

    if output:
        with open(output, "w") as f:
            json.dump(result.model_dump(mode="json"), f, indent=2)
        click.echo(f"Diff written to {output}")
    else:
        click.echo(f"Added rules: {len(result.added_rules)}")
        for r in result.added_rules:
            click.echo(f"  + {r.name or r.id}")
        click.echo(f"Removed rules: {len(result.removed_rules)}")
        for r in result.removed_rules:
            click.echo(f"  - {r.name or r.id}")
        click.echo(f"Modified rules: {len(result.modified_rules)}")
        for m in result.modified_rules:
            fields = ", ".join(c.field for c in m.changes)
            click.echo(f"  ~ {m.rule_name or m.rule_id} ({fields})")
