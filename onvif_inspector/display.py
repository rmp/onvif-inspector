"""
Rich terminal display for camera inspection results.
"""

from typing import Optional

from rich.console import Console
from rich.markup import escape as rescape
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich import box

from onvif_inspector.models import CameraReport, MediaProfile, PTZNode, ServiceInfo, StreamTest

console = Console()


def _yes(cond: bool) -> Text:
    return Text("✓", style="bold green") if cond else Text("✗", style="dim red")


def _optional(val, suffix: str = "") -> str:
    return f"{val}{suffix}" if val is not None else "—"


def _url_text(url: str, working: Optional[bool] = None) -> Text:
    t = Text()
    if working is True:
        t.append("✓ ", style="bold green")
    elif working is False:
        t.append("✗ ", style="bold red")
    t.append(url, style="cyan")
    return t


def render(report: CameraReport, verbose: bool = False, frigate: bool = False) -> None:
    _render_header(report)
    _render_device_info(report)
    _render_services(report)
    _render_capabilities(report)
    _render_profiles(report, verbose)
    _render_ptz(report)
    if report.system_log:
        _render_system_log(report)
    _render_web_interface(report)
    _render_errors(report, verbose)
    if frigate:
        _render_frigate_config(report)


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

def _render_header(report: CameraReport) -> None:
    if report.onvif_accessible and report.authenticated:
        status = "[bold green]ONVIF ✓[/]"
    elif report.onvif_accessible and not report.authenticated:
        status = "[bold yellow]ONVIF (auth failed)[/]"
    else:
        status = "[bold red]ONVIF unreachable[/]"
    auth_note = ""

    title_parts = []
    if report.manufacturer:
        title_parts.append(report.manufacturer)
    if report.model:
        title_parts.append(report.model)
    title = "  ".join(title_parts) if title_parts else "Unknown Camera"

    console.print()
    console.print(Panel(
        f"[bold]{title}[/]\n"
        f"[dim]{report.ip}:{report.port}[/]  {status}{auth_note}",
        title="[bold cyan]ONVIF Camera Inspector[/]",
        border_style="cyan",
        expand=False,
    ))


# ---------------------------------------------------------------------------
# Device Info
# ---------------------------------------------------------------------------

def _render_device_info(report: CameraReport) -> None:
    console.print()
    console.print(Rule("[bold]Device Information[/]", style="dim"))

    rows: list[tuple[str, str]] = []
    if report.manufacturer:
        rows.append(("Manufacturer", report.manufacturer))
    if report.model:
        rows.append(("Model", report.model))
    if report.firmware:
        rows.append(("Firmware", report.firmware))
    if report.serial:
        rows.append(("Serial Number", report.serial))
    if report.hardware_id:
        rows.append(("Hardware ID", report.hardware_id))
    if report.mac_address:
        rows.append(("MAC Address", report.mac_address))
    if report.hostname:
        rows.append(("Hostname", report.hostname))

    if not rows:
        console.print("  [dim]No device information available[/]")
        return

    tbl = Table(show_header=False, box=box.SIMPLE, padding=(0, 1))
    tbl.add_column("Label", style="dim", min_width=18)
    tbl.add_column("Value")
    for label, value in rows:
        tbl.add_row(label, value)
    console.print(tbl)


# ---------------------------------------------------------------------------
# ONVIF Services
# ---------------------------------------------------------------------------

def _render_services(report: CameraReport) -> None:
    if not report.services:
        return

    console.print(Rule(f"[bold]ONVIF Services ({len(report.services)})[/]", style="dim"))

    tbl = Table(box=box.SIMPLE_HEAD, padding=(0, 1), show_edge=False)
    tbl.add_column("Service", style="bold", min_width=22)
    tbl.add_column("Endpoint", style="cyan")
    tbl.add_column("Version", justify="right", style="dim", min_width=7)

    for svc in sorted(report.services, key=lambda s: s.short_name):
        tbl.add_row(svc.short_name, _truncate(svc.xaddr, 55), svc.version or "")

    console.print(tbl)


# ---------------------------------------------------------------------------
# Capabilities
# ---------------------------------------------------------------------------

def _render_capabilities(report: CameraReport) -> None:
    console.print(Rule("[bold]Capabilities[/]", style="dim"))

    # Features
    features: list[tuple[str, bool]] = [
        ("PTZ / Pan-Tilt-Zoom", report.has_ptz),
        ("Imaging Control", report.has_imaging),
        ("Video Analytics", report.has_analytics),
        ("Events / Subscriptions", report.has_events),
        ("Recording Service", report.has_recording),
        ("Multicast Streaming", report.rtp_multicast),
    ]
    sys_caps: list[tuple[str, bool]] = [
        ("System Log", report.system_caps.has_system_log),
        ("Firmware Upgrade", report.system_caps.can_firmware_upgrade),
        ("Config Backup/Restore", report.system_caps.can_system_backup),
        ("Factory Default Reset", report.system_caps.can_factory_default),
        ("HTTP Firmware Upgrade", report.system_caps.http_firmware_upgrade),
        ("HTTP System Backup", report.system_caps.http_system_backup),
        ("HTTP Diagnostic Log", report.system_caps.http_support_info),
    ]

    tbl = Table(show_header=False, box=box.SIMPLE, padding=(0, 1), expand=False)
    tbl.add_column("", min_width=3)
    tbl.add_column("Feature", min_width=26)
    tbl.add_column("", min_width=3)
    tbl.add_column("System Management")

    max_rows = max(len(features), len(sys_caps))
    for i in range(max_rows):
        left_icon = left_label = right_icon = right_label = ""
        if i < len(features):
            left_icon = _yes(features[i][1])
            left_label = features[i][0]
        if i < len(sys_caps):
            right_icon = _yes(sys_caps[i][1])
            right_label = sys_caps[i][0]
        tbl.add_row(left_icon, left_label, right_icon, right_label)

    console.print(tbl)


# ---------------------------------------------------------------------------
# Media Profiles & Feed URLs
# ---------------------------------------------------------------------------

def _render_profiles(report: CameraReport, verbose: bool) -> None:
    if not report.profiles:
        console.print(Rule("[bold]Feed URLs[/]", style="dim"))
        console.print("  [dim]No media profiles found[/]")
        return

    console.print(Rule(f"[bold]Feed URLs  ({len(report.profiles)} profile{'s' if len(report.profiles) != 1 else ''})[/]", style="dim"))

    for mp in report.profiles:
        _render_profile(mp, verbose)


def _render_profile(mp: MediaProfile, verbose: bool) -> None:
    # Profile header line
    config_parts = []
    if mp.video_codec:
        config_parts.append(mp.video_codec)
    if mp.h264_profile:
        config_parts.append(f"[{mp.h264_profile}]")
    if mp.resolution:
        config_parts.append(mp.resolution)
    if mp.framerate is not None:
        config_parts.append(f"{mp.framerate:g} fps")
    if mp.bitrate:
        config_parts.append(f"{mp.bitrate} kbps")
    if mp.has_audio and mp.audio_codec:
        config_parts.append(f"+ {mp.audio_codec} audio")
    elif mp.has_audio:
        config_parts.append("+ audio")
    if mp.has_ptz:
        config_parts.append("[cyan]PTZ[/]")

    config_str = "  ·  ".join(config_parts) if config_parts else "[dim]no encoder config[/]"

    source_tag = "  [dim][RTSP probe][/]" if mp.source == "probe" else f"  [dim](token: {mp.token})[/]"
    console.print()
    console.print(f"  [bold]{mp.name}[/]{source_tag}")
    console.print(f"  Config: {config_str}")

    # RTSP URL
    if mp.rtsp_url:
        _render_stream_entry("RTSP", mp.rtsp_url, mp.rtsp_test, verbose)

    # Snapshot URL
    if mp.snapshot_url:
        _render_http_entry("Snapshot", mp.snapshot_url, mp.snapshot_test, verbose)


def _render_stream_entry(label: str, url: str, test: Optional[StreamTest], verbose: bool) -> None:
    console.print()
    status_icon = ""
    if test is not None:
        status_icon = "[bold green]✓[/]" if test.working else "[bold red]✗[/]"

    url_line = Text()
    url_line.append(f"  ▸ [{label}]  ", style="dim")
    if test is not None:
        url_line.append("✓  " if test.working else "✗  ", style="bold green" if test.working else "bold red")
    url_line.append(url, style="cyan")
    console.print(url_line, overflow="fold")

    if test is not None:
        if test.working:
            caps: list[str] = []
            if test.codec:
                caps.append(test.codec)
            if test.resolution:
                caps.append(test.resolution)
            if test.framerate is not None:
                caps.append(f"{test.framerate:g} fps")
            if test.bitrate:
                caps.append(f"{test.bitrate} kbps")
            cap_text = Text()
            cap_text.append("          Tested: ", style="green")
            cap_text.append("  ·  ".join(caps))
            if test.has_audio:
                cap_text.append("  ·  ")
                cap_text.append(f"audio/{test.audio_codec}" if test.audio_codec else "audio", style="green")
            else:
                cap_text.append("  ·  no audio", style="dim")
            console.print(cap_text)
        else:
            err = test.error or "failed"
            console.print(f"          [red]Error:[/] {rescape(err)}")
            if verbose and test.raw_sdp:
                console.print(f"          [dim]SDP: {rescape(test.raw_sdp[:300])}[/]")


def _render_http_entry(label: str, url: str, test: Optional[StreamTest], verbose: bool) -> None:
    console.print()
    status_icon = ""
    if test is not None:
        status_icon = "✓" if test.working else "✗"

    url_line = Text()
    url_line.append(f"  ▸ [{label}]  ", style="dim")
    if test is not None:
        url_line.append(status_icon + "  ", style="bold green" if test.working else "bold red")
    url_line.append(url, style="cyan")
    console.print(url_line, overflow="fold")

    if test is not None:
        if test.working:
            details = []
            if test.content_type:
                details.append(test.content_type.split(";")[0])
            if test.content_length is not None:
                size_kb = test.content_length / 1024
                details.append(f"{size_kb:.1f} KB")
            console.print(f"          [green]Tested:[/] HTTP {test.http_status}  {' · '.join(details)}")
        else:
            err = test.error or f"HTTP {test.http_status}"
            console.print(f"          [red]Error:[/] {rescape(str(err)[:100])}")


# ---------------------------------------------------------------------------
# PTZ
# ---------------------------------------------------------------------------

def _render_ptz(report: CameraReport) -> None:
    if not report.ptz_nodes:
        return

    console.print()
    console.print(Rule(f"[bold]PTZ Nodes ({len(report.ptz_nodes)})[/]", style="dim"))

    for node in report.ptz_nodes:
        name = node.name or node.token
        console.print(f"\n  [bold]{name}[/]  [dim](token: {node.token})[/]")

        rows: list[tuple[str, str]] = []
        if node.pan_min is not None and node.pan_max is not None:
            rows.append(("Pan Range", f"{node.pan_min:g} → {node.pan_max:g}"))
        if node.tilt_min is not None and node.tilt_max is not None:
            rows.append(("Tilt Range", f"{node.tilt_min:g} → {node.tilt_max:g}"))
        if node.max_presets:
            rows.append(("Max Presets", str(node.max_presets)))
        rows.append(("Fixed Home Position", "Yes" if node.fixed_home_position else "No"))

        tbl = Table(show_header=False, box=box.SIMPLE, padding=(0, 1))
        tbl.add_column("Label", style="dim", min_width=22)
        tbl.add_column("Value")
        for label, value in rows:
            tbl.add_row(label, value)
        console.print(tbl)


# ---------------------------------------------------------------------------
# System Log
# ---------------------------------------------------------------------------

def _render_system_log(report: CameraReport) -> None:
    if not report.system_log:
        return

    console.print()
    console.print(Rule("[bold]System Log (recent entries)[/]", style="dim"))
    lines = report.system_log.splitlines()
    for line in lines[-15:]:
        console.print(f"  [dim]{line.rstrip()}[/]")


# ---------------------------------------------------------------------------
# Web interface
# ---------------------------------------------------------------------------

def _render_web_interface(report: CameraReport) -> None:
    if not report.web_url:
        return

    console.print()
    console.print(Rule("[bold]Web Interface[/]", style="dim"))
    icon = "[bold green]✓[/]" if report.web_accessible else "[bold red]✗[/]"
    status = "Accessible" if report.web_accessible else "Not accessible"
    console.print(f"  {icon}  [cyan]{report.web_url}[/]  [dim]{status}[/]")


# ---------------------------------------------------------------------------
# Errors / warnings
# ---------------------------------------------------------------------------

def _render_errors(report: CameraReport, verbose: bool) -> None:
    if not report.errors and not report.warnings:
        return

    console.print()
    for warn in report.warnings:
        console.print(f"  [yellow]⚠  {warn}[/]")
    for err in report.errors:
        console.print(f"  [bold red]✗  {err}[/]")

    console.print()


# ---------------------------------------------------------------------------
# Frigate NVR config snippet
# ---------------------------------------------------------------------------

def _render_frigate_config(report: CameraReport) -> None:
    console.print()
    console.print(Rule("[bold cyan]Frigate NVR Config[/]", style="dim cyan"))

    working = [p for p in report.profiles if p.rtsp_url and (p.rtsp_test is None or p.rtsp_test.working)]
    if not working:
        working = [p for p in report.profiles if p.rtsp_url]

    if not working:
        console.print("  [dim]No RTSP streams found for Frigate config[/]")
        return

    def _pixels(p) -> int:
        w = (p.rtsp_test.width if p.rtsp_test and p.rtsp_test.width else None) or p.width or 0
        h = (p.rtsp_test.height if p.rtsp_test and p.rtsp_test.height else None) or p.height or 0
        return w * h

    def _fps(p) -> int:
        f = (p.rtsp_test.framerate if p.rtsp_test and p.rtsp_test.framerate else None) or p.framerate or 5
        return max(1, int(f))

    def _codec(p) -> str:
        if p.rtsp_test and p.rtsp_test.codec:
            return p.rtsp_test.codec.upper()
        return (p.video_codec or "H264").upper()

    by_size = sorted(working, key=_pixels)
    detect = by_size[0]
    record = by_size[-1]
    has_two = detect.token != record.token

    cam_name = (report.model or report.ip).lower()
    cam_name = "".join(c if c.isalnum() else "_" for c in cam_name)[:24].strip("_")

    dw = (detect.rtsp_test.width if detect.rtsp_test and detect.rtsp_test.width else None) or detect.width
    dh = (detect.rtsp_test.height if detect.rtsp_test and detect.rtsp_test.height else None) or detect.height

    any_h265 = any(_codec(p) == "H265" for p in working)

    console.print()

    if any_h265:
        console.print("  [yellow]⚠  H265 stream(s) detected — using go2rtc for restreaming (recommended for Frigate)[/]")
        console.print()
        # go2rtc-based config (cleaner, handles H265)
        sub_alias = f"{cam_name}_sub"
        main_alias = f"{cam_name}_main" if has_two else cam_name

        lines = [
            "go2rtc:",
            "  streams:",
            f"    {sub_alias}: {detect.rtsp_url}",
        ]
        if has_two:
            lines.append(f"    {main_alias}: {record.rtsp_url}")

        lines += [
            "",
            "cameras:",
            f"  {cam_name}:",
            "    ffmpeg:",
            "      inputs:",
            f"        - path: rtsp://localhost:8554/{sub_alias}",
            "          roles:",
            "            - detect",
        ]
        if has_two:
            lines += [
                f"        - path: rtsp://localhost:8554/{main_alias}",
                "          roles:",
                "            - record",
            ]
        else:
            lines += [
                "            - record",
            ]
        if dw and dh:
            lines += [
                "    detect:",
                f"      width: {dw}",
                f"      height: {dh}",
                f"      fps: {_fps(detect)}",
            ]
    else:
        # Direct RTSP config (H264)
        lines = [
            "cameras:",
            f"  {cam_name}:",
            "    ffmpeg:",
            "      inputs:",
            f"        - path: {detect.rtsp_url}",
            "          roles:",
            "            - detect",
        ]
        if has_two:
            lines += [
                f"        - path: {record.rtsp_url}",
                "          roles:",
                "            - record",
            ]
        else:
            lines.append("            - record")
        if dw and dh:
            lines += [
                "    detect:",
                f"      width: {dw}",
                f"      height: {dh}",
                f"      fps: {_fps(detect)}",
            ]

    console.print(Rule("frigate.yml", style="dim", align="left"))
    for line in lines:
        console.print(f"  [dim]{line}[/]", overflow="fold")
    console.print()


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _truncate(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n - 1] + "…"
