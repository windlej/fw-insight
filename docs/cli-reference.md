# CLI Reference

The vendor is auto-detected from the file. Pass `--vendor` (`paloalto`, `fortinet`,
`cisco_asa`) only if detection fails.

## `fw-insight analyze`

Parse, normalize, and analyze a firewall config file.

```bash
fw-insight analyze <file> [--vendor <vendor>] [--output <file>] [--exit-on-severity <level>]
```

- `--output, -o`: write findings to a JSON file instead of printing a summary
- `--exit-on-severity`: exit with code 1 if any finding is at or above this severity
  (`critical`, `high`, `medium`, `low`). Useful as a CI gate on config changes.

## `fw-insight report`

Generate a PDF or JSON report. PDF needs Pango (see README).

```bash
fw-insight report <file> [--vendor <vendor>] [--format pdf|json] [--output <file>]
```

## `fw-insight diff`

Compare two config files; lists added, removed and modified rules.

```bash
fw-insight diff <file-a> <file-b> [--vendor <vendor>] [--output <file>]
```

## `fw-insight export`

Export the normalized, vendor-neutral model as JSON (see `docs/schema.md`).

```bash
fw-insight export <file> [--vendor <vendor>] [--output <file>]
```

## `fw-insight serve`

Start the web server (API + built UI).

```bash
fw-insight serve [--host <host>] [--port <port>]
```

Default: `http://127.0.0.1:8080`. See the README for environment variables.
