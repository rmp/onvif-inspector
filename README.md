# onvif-inspector

A CLI tool for inspecting network cameras. It queries the camera via ONVIF, probes common RTSP paths, and reports every feed URL with live connectivity results, encoder settings, and optional Frigate NVR config.

## Installation

Requires Python 3.9+. For live stream testing, `ffprobe` (part of [ffmpeg](https://ffmpeg.org/download.html)) should be on your `PATH` — the tool falls back to raw RTSP DESCRIBE if it isn't.

```bash
pip install .
```

Or in an isolated environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

## Running the Tool

```
onvif-inspector <IP> [OPTIONS]
```

**Basic usage**

```bash
# Default port 80, username "admin", no password
onvif-inspector 192.168.1.100

# With credentials
onvif-inspector 192.168.1.100 -u admin -P secret

# Non-standard ONVIF port
onvif-inspector 192.168.1.100 --port 8080

# Auto-detect the ONVIF port
onvif-inspector 192.168.1.100 --scan-ports
```

**Options**

| Flag | Default | Description |
|---|---|---|
| `-p`, `--port` | `80` | ONVIF / HTTP port |
| `-u`, `--username` | `admin` | Camera username |
| `-P`, `--password` | _(empty)_ | Camera password |
| `-t`, `--timeout` | `12.0` | Per-operation timeout (seconds) |
| `--no-stream-test` | | Skip live RTSP/snapshot tests (faster) |
| `--scan-ports` | | Auto-detect ONVIF port from common candidates |
| `--frigate` | | Append a Frigate NVR `cameras:` config snippet |
| `--json` | | Output full report as JSON |
| `-v`, `--verbose` | | Show SDP data and raw errors |
| `-V`, `--version` | | Print version and exit |

**Examples**

```bash
# Quick check with no stream tests
onvif-inspector 192.168.1.100 --no-stream-test

# Generate a Frigate NVR config snippet
onvif-inspector 192.168.1.100 -u admin -P secret --frigate

# Machine-readable JSON output
onvif-inspector 192.168.1.100 --json | jq .profiles
```

