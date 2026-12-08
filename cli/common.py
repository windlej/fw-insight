"""Shared CLI helpers."""

from pathlib import Path

import click

from core.models import Session
from core.normalizer import normalize
from parsers import auto_detect_vendor, get_parser, list_parsers

vendor_option = click.option(
    "--vendor",
    type=click.Choice(list_parsers()),
    default=None,
    help="Vendor type. Auto-detected from the file when omitted.",
)


def load_session(file: str, vendor: str | None) -> tuple[Session, bytes]:
    """Read, parse and normalize a config file, turning failures into CLI errors."""
    raw = Path(file).read_bytes()
    if not vendor:
        vendor = auto_detect_vendor(raw)
        if not vendor:
            raise click.ClickException(
                f"Could not detect the vendor of {file}; pass --vendor "
                f"({', '.join(list_parsers())})."
            )
    parser = get_parser(vendor)
    try:
        data = parser.normalize(parser.parse(raw))
        return normalize(vendor, data, source_filename=file, source_content=raw), raw
    except Exception as e:
        raise click.ClickException(f"Failed to process {file} as {vendor}: {e}") from e
