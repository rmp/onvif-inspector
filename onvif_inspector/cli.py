"""CLI entry point."""

import json
import sys

import click

from onvif_inspector import __version__
from onvif_inspector.display import console, render
from onvif_inspector.inspector import inspect


COMMON_ONVIF_PORTS = [80, 8080, 8000, 2020, 8888, 8899, 8090, 443]


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("ip")
@click.option("--port", "-p", default=80, show_default=True, type=int,
              help="ONVIF / HTTP port")
@click.option("--username", "-u", default="admin", show_default=True,
              help="Camera username")
@click.option("--password", "-P", default="", show_default=True,
              help="Camera password")
@click.option("--timeout", "-t", default=12.0, show_default=True, type=float,
              help="Per-operation timeout in seconds")
@click.option("--no-stream-test", is_flag=True,
              help="Skip live stream connectivity tests (faster)")
@click.option("--scan-ports", is_flag=True,
              help=f"Auto-detect ONVIF port by scanning {COMMON_ONVIF_PORTS}")
@click.option("--json", "output_json", is_flag=True,
              help="Output results as JSON")
@click.option("--verbose", "-v", is_flag=True,
              help="Show SDP, raw errors, and additional details")
@click.option("--frigate", is_flag=True,
              help="Append a Frigate NVR camera config snippet")
@click.version_option(__version__, "-V", "--version")
def main(
    ip: str,
    port: int,
    username: str,
    password: str,
    timeout: float,
    no_stream_test: bool,
    scan_ports: bool,
    output_json: bool,
    verbose: bool,
    frigate: bool,
) -> None:
    """
    Inspect a network camera at IP.

    Connects via ONVIF to retrieve device information, all available services,
    and every functional feed URL (RTSP, snapshot) with detected capabilities.

    \b
    Examples:
      onvif-inspector 192.168.1.100
      onvif-inspector 192.168.1.100 -u admin -P secret
      onvif-inspector 192.168.1.100 --port 8080 --no-stream-test
      onvif-inspector 192.168.1.100 --scan-ports
      onvif-inspector 192.168.1.100 --frigate
      onvif-inspector 192.168.1.100 --json | jq .
    """
    if scan_ports:
        port = _find_onvif_port(ip, COMMON_ONVIF_PORTS, timeout=3.0, quiet=output_json)
        if port is None:
            click.echo(f"No open port found at {ip} among {COMMON_ONVIF_PORTS}", err=True)
            sys.exit(1)

    if not output_json:
        console.print(f"[dim]Inspecting {ip}:{port} …[/]")

    try:
        report = inspect(
            ip=ip,
            port=port,
            username=username,
            password=password,
            timeout=timeout,
            test_streams=not no_stream_test,
        )
    except KeyboardInterrupt:
        click.echo("\nAborted.", err=True)
        sys.exit(1)
    except Exception as e:
        if verbose:
            raise
        click.echo(f"Fatal error: {e}", err=True)
        sys.exit(1)

    if output_json:
        click.echo(_report_to_json(report))
    else:
        render(report, verbose=verbose, frigate=frigate)


def _find_onvif_port(ip: str, ports: list[int], timeout: float = 3.0, quiet: bool = False) -> int | None:
    import socket
    for p in ports:
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                if not quiet:
                    console.print(f"[dim]Found open port: {p}[/]")
                return p
        except Exception:
            continue
    return None


def _report_to_json(report) -> str:
    import dataclasses

    def _convert(obj):
        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            return {k: _convert(v) for k, v in dataclasses.asdict(obj).items()}
        if isinstance(obj, list):
            return [_convert(i) for i in obj]
        return obj

    return json.dumps(_convert(report), indent=2, default=str)
