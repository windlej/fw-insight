"""Report command."""

import click

from cli.common import load_session, vendor_option
from core.analysis.engine import AnalysisEngine
from report.generator import PdfUnavailableError, generate_pdf


@click.command()
@click.argument("file", type=click.Path(exists=True))
@vendor_option
@click.option("--format", "fmt", type=click.Choice(["pdf", "json"]), default="pdf")
@click.option("--output", "-o", type=click.Path(), help="Output file")
def report(file, vendor, fmt, output):
    """Generate a PDF or JSON report for a firewall config."""
    session, raw_content = load_session(file, vendor)

    engine = AnalysisEngine()
    result = engine.analyze(session)

    findings = [f.model_dump(mode="json") for f in result.findings]
    session_dict = session.model_dump(mode="json")
    session_dict["health_score"] = result.health_score
    session_dict["finding_counts"] = result.finding_counts

    if fmt == "pdf":
        output_path = output or "fw-insight-report.pdf"
        try:
            pdf_bytes = generate_pdf(session_dict, findings, raw_content)
        except PdfUnavailableError as e:
            raise click.ClickException(str(e)) from e
        with open(output_path, "wb") as pdf_file:
            pdf_file.write(pdf_bytes)
        click.echo(f"PDF report written to {output_path}")
    else:
        output_path = output or "fw-insight-report.json"
        import json

        output_data = {
            "session": session_dict,
            "findings": findings,
            "health_score": result.health_score,
        }
        with open(output_path, "w") as json_file:
            json.dump(output_data, json_file, indent=2, default=str)
        click.echo(f"JSON report written to {output_path}")
