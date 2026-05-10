"""
Stream testing: RTSP (via ffprobe or raw DESCRIBE) and HTTP snapshots.
"""

import hashlib
import json
import re
import shutil
import socket
import subprocess
import sys
from typing import Optional
from urllib.parse import urlparse, quote

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from onvif_inspector.models import StreamTest


FFPROBE = shutil.which("ffprobe")

# Common RTSP paths to try when no ONVIF profiles are available
FALLBACK_RTSP_PATHS: list[tuple[str, str]] = [
    ("/Streaming/Channels/101", "Hikvision main"),
    ("/Streaming/Channels/102", "Hikvision sub"),
    ("/cam/realmonitor?channel=1&subtype=0", "Dahua/Amcrest main"),
    ("/cam/realmonitor?channel=1&subtype=1", "Dahua/Amcrest sub"),
    ("/axis-media/media.amp", "Axis"),
    ("/h264Preview_01_main", "Reolink main"),
    ("/h264Preview_01_sub", "Reolink sub"),
    ("/live/ch00_0", "Generic"),
    ("/live/ch00_1", "Generic sub"),
    ("/stream1", "Generic stream1"),
    ("/stream2", "Generic stream2"),
    ("/video", "Generic video"),
    ("/h264", "Generic H264"),
    ("/unicast/c1/s0/live", "Uniview"),
    ("/profile1/media.smp", "Wisenet/Hanwha"),
    ("/live.sdp", "Vivotek"),
    ("/videoMain", "Foscam"),
    ("/ch01.264", "Generic ch01"),
    ("/av0_0", "Generic av0"),
]


# ---------------------------------------------------------------------------
# ffprobe-based RTSP testing
# ---------------------------------------------------------------------------

def _ffprobe_probe(url: str, timeout: float = 12.0) -> Optional[dict]:
    """Run ffprobe against an RTSP URL and return stream metadata dict."""
    if not FFPROBE:
        return None
    cmd = [
        FFPROBE,
        "-v", "quiet",
        "-rtsp_transport", "tcp",
        "-stimeout", str(int(timeout * 1_000_000)),  # microseconds
        "-analyzeduration", "5000000",
        "-probesize", "2000000",
        "-print_format", "json",
        "-show_streams",
        url,
    ]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout + 5,
        )
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return None


def _parse_ffprobe(data: dict) -> dict:
    """Extract codec/resolution/fps info from ffprobe output."""
    out: dict = {
        "codec": None, "width": None, "height": None,
        "framerate": None, "bitrate": None,
        "has_audio": False, "audio_codec": None,
    }
    for stream in data.get("streams", []):
        codec_type = stream.get("codec_type", "")
        if codec_type == "video" and out["codec"] is None:
            out["codec"] = stream.get("codec_name", "").upper() or None
            out["width"] = stream.get("width") or None
            out["height"] = stream.get("height") or None
            # Parse framerate: "30/1" or "30000/1001"
            r_frame = stream.get("r_frame_rate") or stream.get("avg_frame_rate")
            if r_frame and "/" in r_frame:
                try:
                    n, d = r_frame.split("/")
                    fps = float(n) / float(d)
                    out["framerate"] = round(fps, 2) if fps > 0 else None
                except (ValueError, ZeroDivisionError):
                    pass
            try:
                br = int(stream.get("bit_rate") or 0)
                out["bitrate"] = br // 1000 if br > 0 else None  # kbps
            except (ValueError, TypeError):
                pass
        elif codec_type == "audio":
            out["has_audio"] = True
            out["audio_codec"] = stream.get("codec_name", "").upper() or None
    return out


# ---------------------------------------------------------------------------
# Raw RTSP DESCRIBE (fallback when ffprobe unavailable or fails)
# ---------------------------------------------------------------------------

def _recv_response(sock: socket.socket, timeout: float) -> str:
    """Read a complete HTTP/RTSP response from a socket."""
    sock.settimeout(timeout)
    buf = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if b"\r\n\r\n" in buf:
                headers, _, body = buf.partition(b"\r\n\r\n")
                cl = re.search(rb"Content-Length:\s*(\d+)", headers, re.I)
                if cl:
                    if len(body) >= int(cl.group(1)):
                        break
                else:
                    break
    except socket.timeout:
        pass
    return buf.decode("utf-8", errors="replace")


def _parse_www_auth(header: str) -> dict:
    """Parse WWW-Authenticate: Digest realm=... into a dict."""
    params: dict = {}
    for m in re.finditer(r'(\w+)="([^"]*)"', header):
        params[m.group(1).lower()] = m.group(2)
    return params


def _digest_auth(username: str, password: str, realm: str, nonce: str, uri: str, method: str = "DESCRIBE") -> str:
    ha1 = hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    resp = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
    return (
        f'Digest username="{username}", realm="{realm}", '
        f'nonce="{nonce}", uri="{uri}", response="{resp}"'
    )


def _parse_sdp(sdp: str) -> dict:
    """Extract codec/resolution/audio info from SDP text."""
    out: dict = {
        "codec": None, "width": None, "height": None,
        "framerate": None, "has_audio": False, "audio_codec": None,
    }
    has_video = False
    for line in sdp.splitlines():
        line = line.strip()
        if line.startswith("m=video"):
            has_video = True
        elif line.startswith("m=audio"):
            out["has_audio"] = True
        if has_video and line.startswith("a=rtpmap:"):
            # a=rtpmap:96 H264/90000
            m = re.match(r"a=rtpmap:\d+\s+(\w+)/", line)
            if m and out["codec"] is None:
                codec = m.group(1).upper()
                if codec not in ("PCMU", "PCMA", "G711", "G726", "AAC", "OPUS"):
                    out["codec"] = codec
        if line.startswith("a=framesize:"):
            # a=framesize:96 1920-1080
            m = re.match(r"a=framesize:\d+\s+(\d+)-(\d+)", line)
            if m:
                out["width"] = int(m.group(1))
                out["height"] = int(m.group(2))
        if line.startswith("a=framerate:"):
            try:
                out["framerate"] = float(line.split(":")[1])
            except (ValueError, IndexError):
                pass
        if out["has_audio"] and line.startswith("a=rtpmap:"):
            m = re.match(r"a=rtpmap:\d+\s+(\w+)/", line)
            if m and out["audio_codec"] is None:
                out["audio_codec"] = m.group(1).upper()
    return out


def _rtsp_describe(
    url: str,
    username: str = "",
    password: str = "",
    timeout: float = 6.0,
) -> dict:
    """
    Send RTSP DESCRIBE (with optional Digest auth) and return a result dict.
    Returns: {working, sdp, codec, width, height, framerate, has_audio, audio_codec, error}
    """
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or 554

    result: dict = {
        "working": False, "sdp": None, "error": None,
        "codec": None, "width": None, "height": None,
        "framerate": None, "has_audio": False, "audio_codec": None,
    }

    def _make_req(cseq: int, auth_header: str = "") -> bytes:
        lines = [
            f"DESCRIBE {url} RTSP/1.0",
            f"CSeq: {cseq}",
            "User-Agent: onvif-inspector/1.0",
            "Accept: application/sdp",
        ]
        if auth_header:
            lines.append(f"Authorization: {auth_header}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(_make_req(1))
            resp = _recv_response(sock, timeout)

            m = re.match(r"RTSP/1\.\d\s+(\d+)", resp)
            if not m:
                result["error"] = "No RTSP response"
                return result

            status = int(m.group(1))

            if status == 401 and username:
                auth_line = re.search(r"WWW-Authenticate:\s*(.+)", resp, re.I)
                if auth_line:
                    params = _parse_www_auth(auth_line.group(1))
                    realm = params.get("realm", "")
                    nonce = params.get("nonce", "")
                    auth = _digest_auth(username, password, realm, nonce, url)
                    sock.sendall(_make_req(2, auth))
                    resp = _recv_response(sock, timeout)
                    m2 = re.match(r"RTSP/1\.\d\s+(\d+)", resp)
                    status = int(m2.group(1)) if m2 else 0

            if status == 200:
                result["working"] = True
                header_end = resp.find("\r\n\r\n")
                if header_end >= 0:
                    sdp = resp[header_end + 4:]
                    result["sdp"] = sdp
                    sdp_info = _parse_sdp(sdp)
                    result.update(sdp_info)
            elif status == 401:
                # Port is open, auth failed — stream exists but needs credentials
                result["working"] = False
                result["error"] = "Authentication required"
            elif status == 403:
                result["working"] = False
                result["error"] = "Forbidden"
            elif status == 404:
                result["working"] = False
                result["error"] = "Stream not found"
            else:
                result["working"] = False
                result["error"] = f"RTSP {status}"

    except ConnectionRefusedError:
        result["error"] = "Connection refused"
    except socket.timeout:
        result["error"] = "Timeout"
    except OSError as e:
        result["error"] = str(e)

    return result


# ---------------------------------------------------------------------------
# Public test functions
# ---------------------------------------------------------------------------

def test_rtsp(
    url: str,
    username: str = "",
    password: str = "",
    timeout: float = 12.0,
) -> StreamTest:
    """Test an RTSP URL, using ffprobe if available, else RTSP DESCRIBE."""
    url_with_creds = _inject_creds(url, username, password)

    # Try ffprobe first
    if FFPROBE:
        data = _ffprobe_probe(url_with_creds, timeout)
        if data is not None:
            info = _parse_ffprobe(data)
            return StreamTest(
                url=url,
                protocol="rtsp",
                working=True,
                codec=info["codec"],
                width=info["width"],
                height=info["height"],
                framerate=info["framerate"],
                bitrate=info["bitrate"],
                has_audio=info["has_audio"],
                audio_codec=info["audio_codec"],
            )

    # Fallback: raw RTSP DESCRIBE
    info = _rtsp_describe(url, username, password, timeout=min(timeout, 8.0))
    return StreamTest(
        url=url,
        protocol="rtsp",
        working=info["working"],
        error=info.get("error"),
        codec=info.get("codec"),
        width=info.get("width"),
        height=info.get("height"),
        framerate=info.get("framerate"),
        has_audio=info.get("has_audio", False),
        audio_codec=info.get("audio_codec"),
        raw_sdp=info.get("sdp"),
    )


def test_http(
    url: str,
    username: str = "",
    password: str = "",
    timeout: float = 6.0,
) -> StreamTest:
    """Test an HTTP URL (snapshot or MJPEG stream)."""
    session = requests.Session()
    session.verify = False
    auth: Optional[tuple] = (username, password) if username else None

    try:
        # Use stream=True and read only a small amount so we don't download the full file
        resp = session.get(url, auth=auth, timeout=timeout, stream=True)
        content_type = resp.headers.get("content-type", "").lower()
        content_length_str = resp.headers.get("content-length")
        content_length = int(content_length_str) if content_length_str else None

        working = resp.status_code == 200
        return StreamTest(
            url=url,
            protocol="http",
            working=working,
            http_status=resp.status_code,
            error=None if working else f"HTTP {resp.status_code}",
            content_type=resp.headers.get("content-type"),
            content_length=content_length,
        )
    except requests.exceptions.ConnectTimeout:
        return StreamTest(url=url, protocol="http", working=False, error="Timeout")
    except requests.exceptions.ConnectionError as e:
        return StreamTest(url=url, protocol="http", working=False, error=str(e)[:80])
    except Exception as e:
        return StreamTest(url=url, protocol="http", working=False, error=str(e)[:80])


def probe_fallback_rtsp(
    host: str,
    port: int = 554,
    username: str = "",
    password: str = "",
    timeout: float = 5.0,
    max_results: int = 0,
) -> list[tuple[StreamTest, str]]:
    """Try common RTSP paths. Returns (StreamTest, label) pairs for working/auth-required streams."""
    found: list[tuple[StreamTest, str]] = []
    for path, label in FALLBACK_RTSP_PATHS:
        url = f"rtsp://{host}:{port}{path}"
        result = test_rtsp(url, username, password, timeout=timeout)
        if result.working or result.error == "Authentication required":
            found.append((result, label))
        if max_results and len(found) >= max_results:
            break
    return found


def _inject_creds(url: str, username: str, password: str) -> str:
    if not username:
        return url
    try:
        parsed = urlparse(url)
        netloc = parsed.hostname or ""
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        cred = f"{quote(username, safe='')}:{quote(password, safe='')}@"
        from urllib.parse import urlunparse
        return urlunparse(parsed._replace(netloc=cred + netloc))
    except Exception:
        return url
