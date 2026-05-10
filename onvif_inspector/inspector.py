"""
Orchestrates the full camera inspection: ONVIF queries, profile parsing,
stream testing, and fallback probing.
"""

from typing import Optional
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from onvif_inspector.models import (
    CameraReport,
    MediaProfile,
    NetworkCapabilities,
    PTZNode,
    ServiceInfo,
    SystemCapabilities,
)
from onvif_inspector.onvif_client import (
    ONVIFClient,
    ONVIFError,
    TT,
    TPTZ,
    _find,
    _findall,
    _text,
    _bool,
    inject_credentials,
    normalize_url,
)
from onvif_inspector.streams import probe_fallback_rtsp, test_http, test_rtsp


def inspect(
    ip: str,
    port: int = 80,
    username: str = "",
    password: str = "",
    timeout: float = 10.0,
    test_streams: bool = True,
    try_anon_first: bool = True,
) -> CameraReport:
    """Run a full camera inspection and return a CameraReport."""
    report = CameraReport(ip=ip, port=port)
    report.onvif_url = f"http://{ip}:{port}/onvif/device_service"

    client = ONVIFClient(ip, port, username, password, timeout)

    # -----------------------------------------------------------------------
    # 1. Probe TCP port — fast connectivity check before SOAP attempts
    # -----------------------------------------------------------------------
    if not client.probe():
        report.onvif_accessible = False
        report.errors.append(f"Host not reachable at {ip}:{port}")
        if test_streams:
            report.profiles = _fallback_rtsp_profiles(ip, username, password, timeout)
        _probe_web_interface(report, ip, port, username, password, timeout)
        return report

    # -----------------------------------------------------------------------
    # 2. Get device info — this validates ONVIF and authenticates
    # -----------------------------------------------------------------------
    info: dict = {}
    try:
        info = client.get_device_information()
        report.onvif_accessible = True
        report.authenticated = True
    except ONVIFError as e:
        err_lower = str(e).lower()
        if "unauthorized" in err_lower or "not authorized" in err_lower or "sender not authorized" in err_lower:
            # ONVIF is present but auth failed
            report.onvif_accessible = True
            report.authenticated = False
            report.warnings.append("Authentication failed — some data may be unavailable")
        else:
            # SOAP fault from ONVIF service (e.g. wrong WSDL path); still accessible
            report.onvif_accessible = True
            report.authenticated = True
    except Exception:
        # Port was open but ONVIF SOAP didn't work — try alternate URL paths
        for alt_path in ["/onvif/device_service", "/onvif/device", "/onvif/Services"]:
            client.device_url = f"http://{ip}:{port}{alt_path}"
            try:
                info = client.get_device_information()
                report.onvif_accessible = True
                report.authenticated = True
                break
            except ONVIFError:
                report.onvif_accessible = True
                report.authenticated = True
                break
            except Exception:
                continue
        else:
            report.onvif_accessible = False
            report.warnings.append("Port is open but ONVIF SOAP not detected")

    if info:
        report.manufacturer = info.get("manufacturer")
        report.model = info.get("model")
        report.firmware = info.get("firmware")
        report.serial = info.get("serial")
        report.hardware_id = info.get("hardware_id")

    # -----------------------------------------------------------------------
    # 3. Hostname
    # -----------------------------------------------------------------------
    try:
        report.hostname = client.get_hostname()
    except Exception:
        pass

    # -----------------------------------------------------------------------
    # 4. Network interfaces (MAC address)
    # -----------------------------------------------------------------------
    try:
        ifaces = client.get_network_interfaces()
        for iface in ifaces:
            if iface.get("mac"):
                report.mac_address = iface["mac"]
                break
    except Exception:
        pass

    # -----------------------------------------------------------------------
    # 5. Services
    # -----------------------------------------------------------------------
    raw_services: list[dict] = []
    try:
        raw_services = client.get_services()
    except ONVIFError as e:
        report.warnings.append(f"GetServices: {e}")

    for svc in raw_services:
        si = ServiceInfo(
            namespace=svc["namespace"],
            xaddr=svc["xaddr"],
            version_major=svc.get("major"),
            version_minor=svc.get("minor"),
        )
        report.services.append(si)
        ns = svc["namespace"].lower()
        if "ptz" in ns:
            report.has_ptz = True
        if "imaging" in ns:
            report.has_imaging = True
        if "analytic" in ns:
            report.has_analytics = True
        if "event" in ns:
            report.has_events = True
        if "recording" in ns:
            report.has_recording = True
        if "search" in ns:
            report.has_search = True
        if "replay" in ns:
            report.has_replay = True

    # -----------------------------------------------------------------------
    # 6. Capabilities (enriches service info and reveals system caps)
    # -----------------------------------------------------------------------
    raw_caps: dict = {}
    try:
        raw_caps = client.get_capabilities()
    except ONVIFError as e:
        report.warnings.append(f"GetCapabilities: {e}")

    if raw_caps:
        _parse_capabilities(raw_caps, report)

    # -----------------------------------------------------------------------
    # 7. Video sources
    # -----------------------------------------------------------------------
    try:
        report.video_sources = client.get_video_sources()
    except Exception:
        pass

    # -----------------------------------------------------------------------
    # 8. Media profiles and stream URIs
    # -----------------------------------------------------------------------
    profiles_xml = []
    try:
        profiles_xml = client.get_profiles()
    except ONVIFError as e:
        report.warnings.append(f"GetProfiles: {e}")

    for prof_el in profiles_xml:
        mp = _parse_profile(prof_el)
        if mp is None:
            continue

        # Get stream URI
        raw_rtsp = client.get_stream_uri(mp.token)
        if raw_rtsp:
            mp.rtsp_url = normalize_url(raw_rtsp, ip, port)

        # Get snapshot URI
        raw_snap = client.get_snapshot_uri(mp.token)
        if raw_snap:
            snap = normalize_url(raw_snap, ip, port)
            mp.snapshot_url = _try_fix_snapshot_url(snap, ip, username, password)

        report.profiles.append(mp)

    # -----------------------------------------------------------------------
    # 9. Test streams
    # -----------------------------------------------------------------------
    if test_streams:
        for mp in report.profiles:
            if mp.rtsp_url:
                mp.rtsp_test = test_rtsp(mp.rtsp_url, username, password, timeout=timeout)
            if mp.snapshot_url:
                mp.snapshot_test = test_http(mp.snapshot_url, username, password, timeout=8.0)

    # -----------------------------------------------------------------------
    # 9b. Probe common RTSP paths for streams not reported by ONVIF
    # -----------------------------------------------------------------------
    if test_streams:
        existing_paths = {urlparse(p.rtsp_url).path for p in report.profiles if p.rtsp_url}
        probe_results = probe_fallback_rtsp(ip, 554, username, password, timeout=min(timeout, 5.0))
        for i, (stream_test, label) in enumerate(probe_results):
            path = urlparse(stream_test.url).path
            if path not in existing_paths:
                mp = MediaProfile(
                    token=f"probe_{i}",
                    name=label,
                    rtsp_url=stream_test.url,
                    rtsp_test=stream_test,
                    video_codec=stream_test.codec,
                    width=stream_test.width,
                    height=stream_test.height,
                    framerate=stream_test.framerate,
                    has_audio=stream_test.has_audio,
                    audio_codec=stream_test.audio_codec,
                    source="probe",
                )
                report.profiles.append(mp)

    # -----------------------------------------------------------------------
    # 10. PTZ nodes
    # -----------------------------------------------------------------------
    if report.has_ptz:
        try:
            ptz_nodes_xml = client.get_ptz_nodes()
            for node_el in ptz_nodes_xml:
                ptz_node = _parse_ptz_node(node_el)
                if ptz_node:
                    report.ptz_nodes.append(ptz_node)
        except Exception as e:
            report.warnings.append(f"PTZ nodes: {e}")

    # -----------------------------------------------------------------------
    # 11. System log (best-effort)
    # -----------------------------------------------------------------------
    try:
        log = client.get_system_log()
        if log:
            lines = log.splitlines()
            report.system_log = "\n".join(lines[-20:]) if len(lines) > 20 else log
    except Exception:
        pass

    # -----------------------------------------------------------------------
    # 12. Web interface probe
    # -----------------------------------------------------------------------
    _probe_web_interface(report, ip, port, username, password, timeout)

    return report


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _parse_profile(el) -> Optional[MediaProfile]:
    from onvif_inspector.onvif_client import TRT

    token = el.get("token", "")
    name = _text(el, TT, "Name") or token
    mp = MediaProfile(token=token, name=name)

    # Video encoder config
    vec = _find(el, TT, "VideoEncoderConfiguration")
    if vec is not None:
        mp.video_codec = _text(vec, TT, "Encoding")
        res_el = _find(vec, TT, "Resolution")
        if res_el is not None:
            try:
                mp.width = int(_text(res_el, TT, "Width") or 0) or None
                mp.height = int(_text(res_el, TT, "Height") or 0) or None
            except ValueError:
                pass
        rate_el = _find(vec, TT, "RateControl")
        if rate_el is not None:
            try:
                mp.framerate = float(_text(rate_el, TT, "FrameRateLimit") or 0) or None
                mp.bitrate = int(_text(rate_el, TT, "BitrateLimit") or 0) or None
            except ValueError:
                pass
        try:
            mp.quality = float(_text(vec, TT, "Quality") or 0) or None
        except ValueError:
            pass
        h264_el = _find(vec, TT, "H264")
        if h264_el is not None:
            mp.h264_profile = _text(h264_el, TT, "H264Profile")
            try:
                gop = int(_text(h264_el, TT, "GovLength") or 0)
                mp.gop = gop or None
            except ValueError:
                pass

    # Audio encoder config
    aec = _find(el, TT, "AudioEncoderConfiguration")
    if aec is not None:
        mp.has_audio = True
        mp.audio_codec = _text(aec, TT, "Encoding")
        try:
            mp.audio_bitrate = int(_text(aec, TT, "Bitrate") or 0) or None
            mp.audio_sample_rate = int(_text(aec, TT, "SampleRate") or 0) or None
        except ValueError:
            pass

    # PTZ config
    if _find(el, TT, "PTZConfiguration") is not None:
        mp.has_ptz = True

    return mp


def _parse_ptz_node(el) -> Optional[PTZNode]:
    token = el.get("token", "")
    node = PTZNode(token=token)
    node.name = _text(el, TT, "Name")
    node.fixed_home_position = _bool(el, TT, "FixedHomePosition")
    node.has_home = node.fixed_home_position or _find(el, TT, "HomePosition") is not None

    # Supported PTZ spaces (pan-tilt, zoom ranges)
    spaces_el = _find(el, TT, "SupportedPTZSpaces")
    if spaces_el is not None:
        for space_el in list(spaces_el):
            uri_el = _find(space_el, TT, "URI")
            if uri_el is not None and uri_el.text:
                node.supported_spaces.append(uri_el.text.strip())
            # Extract pan range from AbsolutePanTiltPositionSpace or ContinuousPanTiltVelocitySpace
            min_el = _find(space_el, TT, "XRange") or _find(space_el, TT, "XRange")
            if min_el is not None:
                try:
                    node.pan_min = float(_text(min_el, TT, "Min") or 0)
                    node.pan_max = float(_text(min_el, TT, "Max") or 0)
                except ValueError:
                    pass
            y_el = _find(space_el, TT, "YRange")
            if y_el is not None:
                try:
                    node.tilt_min = float(_text(y_el, TT, "Min") or 0)
                    node.tilt_max = float(_text(y_el, TT, "Max") or 0)
                except ValueError:
                    pass
            z_el = _find(space_el, TT, "ZRange") or _find(space_el, TT, "XRange")
            # Skip zoom for now — would need to check URI type

    try:
        node.max_presets = int(_text(el, TT, "MaximumNumberOfPresets") or 0) or None
    except ValueError:
        pass

    return node


def _parse_capabilities(raw: dict, report: CameraReport) -> None:
    def _truthy(val) -> bool:
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            return val.lower() in ("true", "1", "yes")
        return bool(val)

    # Services present in capabilities
    if "analytics" in raw:
        report.has_analytics = True
    if "events" in raw:
        report.has_events = True
    if "imaging" in raw:
        report.has_imaging = True
    if "ptz" in raw:
        report.has_ptz = True

    # Media streaming caps
    media = raw.get("media", {})
    if isinstance(media, dict):
        streaming = media.get("raw", {}).get("StreamingCapabilities", {})
        if isinstance(streaming, dict):
            report.rtsp_streaming = _truthy(streaming.get("RTP_RTSP_TCP", True))
            report.rtp_multicast = _truthy(streaming.get("RTPMulticast", False))
            report.snapshot_uri_supported = _truthy(streaming.get("NonAggregateControl", False))

    # System capabilities
    sys_raw = raw.get("system", {})
    if isinstance(sys_raw, dict):
        sc = report.system_caps
        sc.can_reboot = _truthy(sys_raw.get("SystemLogging", False)) or True  # present means available
        sc.can_system_backup = _truthy(sys_raw.get("SystemBackup", False))
        sc.can_firmware_upgrade = _truthy(sys_raw.get("FirmwareUpgrade", False))
        sc.has_system_log = _truthy(sys_raw.get("SystemLogging", False))
        sc.has_support_info = _truthy(sys_raw.get("SupportInformation", False))
        sc.http_firmware_upgrade = _truthy(sys_raw.get("HttpFirmwareUpgrade", False))
        sc.http_system_backup = _truthy(sys_raw.get("HttpSystemBackup", False))
        sc.http_support_info = _truthy(sys_raw.get("HttpSupportInformation", False))
        sc.http_system_logging = _truthy(sys_raw.get("HttpSystemLogging", False))
        sc.can_factory_default = _truthy(sys_raw.get("FactoryDefault", False))

    # Network capabilities
    net_raw = raw.get("network", {})
    if isinstance(net_raw, dict):
        nc = report.network_caps
        nc.has_dot1x = _truthy(net_raw.get("Dot1X", False))
        nc.has_ntp = _truthy(net_raw.get("NTP", False))
        nc.has_dns = _truthy(net_raw.get("DNSInformation", False))
        nc.has_nat = _truthy(net_raw.get("IPAddressFilter", False))
        nc.has_zero_config = _truthy(net_raw.get("ZeroConfiguration", False))
        nc.has_ip_filter = _truthy(net_raw.get("IPAddressFilter", False))


def _probe_web_interface(
    report: CameraReport,
    ip: str,
    port: int,
    username: str,
    password: str,
    timeout: float,
) -> None:
    session = requests.Session()
    session.verify = False
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    report.web_url = url
    try:
        resp = session.get(
            url,
            timeout=min(timeout, 5.0),
            auth=(username, password) if username else None,
            allow_redirects=True,
        )
        report.web_accessible = resp.status_code in (200, 401, 403)
    except Exception:
        report.web_accessible = False


def _fallback_rtsp_profiles(
    ip: str,
    username: str,
    password: str,
    timeout: float,
) -> list[MediaProfile]:
    found = probe_fallback_rtsp(ip, 554, username, password, timeout=min(timeout, 5.0), max_results=5)
    profiles = []
    for i, (stream_test, label) in enumerate(found):
        mp = MediaProfile(
            token=f"fallback_{i}",
            name=label,
            rtsp_url=stream_test.url,
            rtsp_test=stream_test,
            video_codec=stream_test.codec,
            width=stream_test.width,
            height=stream_test.height,
            framerate=stream_test.framerate,
            has_audio=stream_test.has_audio,
            audio_codec=stream_test.audio_codec,
            source="probe",
        )
        profiles.append(mp)
    return profiles


def _try_fix_snapshot_url(url: str, ip: str, username: str, password: str) -> str:
    """
    Detect truncated snapshot URLs (camera firmware bug) and reconstruct them.
    Goke/H264DVR cameras truncate URLs in ONVIF responses.
    """
    if not url:
        return url
    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

    parsed = urlparse(url)
    qs = parsed.query

    # Detect truncation: a query parameter with no value (ends mid-word)
    if qs and not qs.endswith("&") and "=" not in qs.split("&")[-1]:
        # Last param has no value — truncated. Try to rebuild using known credentials.
        if "user=" in qs and ("passw" in qs or "passwd" in qs):
            # Goke pattern: ?command=snap&channel=N&user=U&password=P
            try:
                pairs = [p.split("=", 1) for p in qs.split("&") if "=" in p]
                params = {k: v for k, v in pairs}
                if username:
                    params["password"] = password
                new_qs = urlencode(params)
                url = urlunparse(parsed._replace(query=new_qs))
            except Exception:
                pass
    return url


def _orig_url(url: str, ip: str) -> str:
    return url
