"""Export command."""

import json

import click

from cli.common import load_session, vendor_option


@click.command("export")
@click.argument("file", type=click.Path(exists=True))
@vendor_option
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
def export_cmd(file, vendor, output):
    """Export a firewall config as canonical JSON."""
    session, _ = load_session(file, vendor)

    output_path = output or "fw-insight-export.json"
    with open(output_path, "w") as f:
        json.dump(session.model_dump(mode="json"), f, indent=2)

    click.echo(f"Canonical model written to {output_path}")
