"""
Pure-requests ONVIF SOAP client. Implements WS-Security PasswordDigest auth
and the ONVIF Device, Media, and PTZ service operations needed for inspection.
"""

import base64
import hashlib
import os
import datetime
import re
import xml.etree.ElementTree as ET
from typing import Optional
from urllib.parse import urlparse, urlunparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Namespace constants
# ---------------------------------------------------------------------------

SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
WSSE_PW_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
WSSE_B64 = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"

TDS = "http://www.onvif.org/ver10/device/wsdl"
TRT = "http://www.onvif.org/ver10/media/wsdl"
TR2 = "http://www.onvif.org/ver20/media/wsdl"
TPTZ = "http://www.onvif.org/ver20/ptz/wsdl"
TIMG = "http://www.onvif.org/ver20/imaging/wsdl"
TEV = "http://www.onvif.org/ver10/events/wsdl"
TAN = "http://www.onvif.org/ver20/analytics/wsdl"
TT = "http://www.onvif.org/ver10/schema"

# Register namespace prefixes for nicer debug output
for _prefix, _uri in [
    ("env", SOAP12), ("tds", TDS), ("trt", TRT), ("tr2", TR2),
    ("tptz", TPTZ), ("timg", TIMG), ("tev", TEV), ("tan", TAN), ("tt", TT),
]:
    ET.register_namespace(_prefix, _uri)


def _t(ns: str, tag: str) -> str:
    return f"{{{ns}}}{tag}"


def _text(el: ET.Element, ns: str, tag: str, default: Optional[str] = None) -> Optional[str]:
    child = el.find(_t(ns, tag))
    if child is not None and child.text:
        return child.text.strip()
    return default


def _bool(el: ET.Element, ns: str, tag: str, default: bool = False) -> bool:
    val = _text(el, ns, tag)
    if val is None:
        return default
    return val.lower() in ("true", "1", "yes")


def _find(el: ET.Element, ns: str, tag: str) -> Optional[ET.Element]:
    return el.find(_t(ns, tag))


def _findall(el: ET.Element, ns: str, tag: str) -> list[ET.Element]:
    return el.findall(_t(ns, tag))


def element_to_dict(el: ET.Element) -> dict:
    """Recursively convert an XML element to a nested dict for display."""
    result: dict = {}
    if el.text and el.text.strip():
        result["_value"] = el.text.strip()
    for k, v in el.attrib.items():
        local = k.split("}")[-1] if "}" in k else k
        result[f"@{local}"] = v
    for child in el:
        local = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        child_dict = element_to_dict(child)
        if set(child_dict.keys()) == {"_value"}:
            child_dict = child_dict["_value"]
        if local in result:
            if not isinstance(result[local], list):
                result[local] = [result[local]]
            result[local].append(child_dict)
        else:
            result[local] = child_dict
    return result


# ---------------------------------------------------------------------------
# SOAP building helpers
# ---------------------------------------------------------------------------

def _ws_security_header(username: str, password: str) -> str:
    nonce = os.urandom(16)
    created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = base64.b64encode(
        hashlib.sha1(nonce + created.encode() + password.encode()).digest()
    ).decode()
    nonce_b64 = base64.b64encode(nonce).decode()
    return (
        f'<wsse:Security xmlns:wsse="{WSSE}" xmlns:wsu="{WSU}">'
        f"<wsse:UsernameToken>"
        f"<wsse:Username>{username}</wsse:Username>"
        f'<wsse:Password Type="{WSSE_PW_DIGEST}">{digest}</wsse:Password>'
        f'<wsse:Nonce EncodingType="{WSSE_B64}">{nonce_b64}</wsse:Nonce>'
        f"<wsu:Created>{created}</wsu:Created>"
        f"</wsse:UsernameToken>"
        f"</wsse:Security>"
    )


_NS_ATTRS = (
    f'xmlns:env="{SOAP12}" xmlns:tds="{TDS}" xmlns:trt="{TRT}" '
    f'xmlns:tr2="{TR2}" xmlns:tptz="{TPTZ}" xmlns:timg="{TIMG}" '
    f'xmlns:tev="{TEV}" xmlns:tan="{TAN}" xmlns:tt="{TT}"'
)


def _envelope(body: str, header: str = "") -> str:
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<env:Envelope {_NS_ATTRS}>'
        f"<env:Header>{header}</env:Header>"
        f"<env:Body>{body}</env:Body>"
        f"</env:Envelope>"
    )


# ---------------------------------------------------------------------------
# ONVIFClient
# ---------------------------------------------------------------------------

class ONVIFError(Exception):
    def __init__(self, message: str, fault_code: str = "", fault_reason: str = ""):
        super().__init__(message)
        self.fault_code = fault_code
        self.fault_reason = fault_reason


class ONVIFClient:
    """Minimal ONVIF SOAP client using plain HTTP requests."""

    def __init__(
        self,
        host: str,
        port: int = 80,
        username: str = "",
        password: str = "",
        timeout: float = 10.0,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout

        # Try HTTPS if port is 443 or 8443
        scheme = "https" if port in (443, 8443) else "http"
        self.device_url = f"{scheme}://{host}:{port}/onvif/device_service"
        self._media_url: Optional[str] = None
        self._ptz_url: Optional[str] = None
        self._imaging_url: Optional[str] = None
        self._events_url: Optional[str] = None
        self._analytics_url: Optional[str] = None
        self._use_soap11 = False  # Some cameras need SOAP 1.1

        self._session = requests.Session()
        self._session.verify = False

    # ------------------------------------------------------------------
    # Low-level transport
    # ------------------------------------------------------------------

    def _post(self, url: str, body: str, include_auth: bool = True) -> ET.Element:
        header = _ws_security_header(self.username, self.password) if (include_auth and self.username) else ""
        envelope = _envelope(body, header)
        data = envelope.encode("utf-8")

        if self._use_soap11:
            headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '""'}
        else:
            headers = {"Content-Type": "application/soap+xml; charset=utf-8"}

        try:
            resp = self._session.post(url, data=data, headers=headers, timeout=self.timeout)
        except requests.exceptions.SSLError:
            # Retry without SSL verification (already disabled, but might need http fallback)
            if url.startswith("https://"):
                url = url.replace("https://", "http://", 1)
                resp = self._session.post(url, data=data, headers=headers, timeout=self.timeout)
            else:
                raise
        except requests.exceptions.ConnectionError as e:
            raise ONVIFError(f"Connection failed: {e}")

        # Some cameras return 400 with SOAP 1.2; retry with SOAP 1.1
        if resp.status_code == 400 and not self._use_soap11:
            self._use_soap11 = True
            return self._post(url, body, include_auth)

        try:
            root = ET.fromstring(resp.content)
        except ET.ParseError as e:
            snippet = resp.text[:200] if resp.text else "(empty)"
            raise ONVIFError(f"Invalid XML response ({resp.status_code}): {e} — {snippet!r}")

        # Check for SOAP Fault
        fault = root.find(f".//{{{SOAP12}}}Fault") or root.find(f".//{{{SOAP11}}}Fault")
        if fault is not None:
            code_el = (
                fault.find(f".//{{{SOAP12}}}Value")
                or fault.find(f"{{{SOAP11}}}faultcode")
            )
            reason_el = (
                fault.find(f".//{{{SOAP12}}}Text")
                or fault.find(f"{{{SOAP11}}}faultstring")
            )
            code = (code_el.text or "Unknown") if code_el is not None else "Unknown"
            reason = (reason_el.text or "Unknown") if reason_el is not None else "Unknown"
            raise ONVIFError(f"SOAP Fault: {code} — {reason}", code, reason)

        body_el = root.find(f"{{{SOAP12}}}Body") or root.find(f"{{{SOAP11}}}Body")
        if body_el is None:
            raise ONVIFError("No SOAP Body in response")
        children = list(body_el)
        if not children:
            raise ONVIFError("Empty SOAP Body")
        return children[0]

    def _get(self, url: str, body: str, include_auth: bool = True) -> ET.Element:
        return self._post(url, body, include_auth)

    # ------------------------------------------------------------------
    # Device Management Service
    # ------------------------------------------------------------------

    def get_device_information(self) -> dict:
        body = "<tds:GetDeviceInformation/>"
        resp = self._get(self.device_url, body)
        return {
            "manufacturer": _text(resp, TDS, "Manufacturer"),
            "model": _text(resp, TDS, "Model"),
            "firmware": _text(resp, TDS, "FirmwareVersion"),
            "serial": _text(resp, TDS, "SerialNumber"),
            "hardware_id": _text(resp, TDS, "HardwareId"),
        }

    def get_hostname(self) -> Optional[str]:
        body = "<tds:GetHostname/>"
        try:
            resp = self._get(self.device_url, body)
            info = _find(resp, TDS, "HostnameInformation")
            if info is not None:
                return _text(info, TT, "Name")
        except ONVIFError:
            pass
        return None

    def get_network_interfaces(self) -> list[dict]:
        body = "<tds:GetNetworkInterfaces/>"
        try:
            resp = self._get(self.device_url, body)
        except ONVIFError:
            return []
        results = []
        for iface in _findall(resp, TDS, "NetworkInterfaces"):
            info = _find(iface, TT, "Info")
            ipv4 = _find(iface, TT, "IPv4")
            mac = None
            if info is not None:
                mac = _text(info, TT, "HwAddress")
            ip_addr = None
            if ipv4 is not None:
                config = _find(ipv4, TT, "Config")
                if config is not None:
                    manual = _find(config, TT, "Manual")
                    dhcp = _find(config, TT, "DHCP")
                    if dhcp is not None:
                        addr_el = _find(dhcp, TT, "Address")
                        ip_addr = addr_el.text.strip() if addr_el is not None and addr_el.text else None
                    if ip_addr is None and manual is not None:
                        addr_el = _find(manual, TT, "Address")
                        ip_addr = addr_el.text.strip() if addr_el is not None and addr_el.text else None
            results.append({"mac": mac, "ip": ip_addr})
        return results

    def get_services(self) -> list[dict]:
        body = "<tds:GetServices><tds:IncludeCapability>false</tds:IncludeCapability></tds:GetServices>"
        try:
            resp = self._get(self.device_url, body)
        except ONVIFError:
            return []
        services = []
        for svc in _findall(resp, TDS, "Service"):
            ns = _text(svc, TDS, "Namespace")
            xaddr = _text(svc, TDS, "XAddr")
            ver_el = _find(svc, TDS, "Version")
            major = minor = None
            if ver_el is not None:
                try:
                    major = int(_text(ver_el, TT, "Major") or 0)
                    minor = int(_text(ver_el, TT, "Minor") or 0)
                except ValueError:
                    pass
            if ns and xaddr:
                services.append({"namespace": ns, "xaddr": xaddr, "major": major, "minor": minor})
                self._register_service_url(ns, xaddr)
        return services

    def _register_service_url(self, namespace: str, xaddr: str) -> None:
        ns_lower = namespace.lower()
        if "media2" in ns_lower or "ver20/media" in ns_lower:
            pass  # prefer media1 for compatibility; we'll try media2 separately
        elif "media" in ns_lower and self._media_url is None:
            self._media_url = xaddr
        elif "ptz" in ns_lower:
            self._ptz_url = xaddr
        elif "imaging" in ns_lower:
            self._imaging_url = xaddr
        elif "event" in ns_lower:
            self._events_url = xaddr
        elif "analytic" in ns_lower:
            self._analytics_url = xaddr

    def get_capabilities(self) -> dict:
        body = "<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>"
        try:
            resp = self._get(self.device_url, body)
        except ONVIFError:
            return {}
        caps_el = _find(resp, TDS, "Capabilities")
        if caps_el is None:
            return {}

        result: dict = {}

        def _extract_service(ns_tag: str, key: str) -> None:
            el = _find(caps_el, TT, ns_tag)
            if el is None:
                return
            xaddr = _text(el, TT, "XAddr")
            if xaddr:
                result[key] = {"xaddr": xaddr, "raw": element_to_dict(el)}
                self._register_service_url(key, xaddr)

        _extract_service("Analytics", "analytics")
        _extract_service("Events", "events")
        _extract_service("Imaging", "imaging")
        _extract_service("Media", "media")
        _extract_service("PTZ", "ptz")

        # Device system capabilities
        device_el = _find(caps_el, TT, "Device")
        if device_el is not None:
            sys_el = _find(device_el, TT, "System")
            if sys_el is not None:
                result["system"] = element_to_dict(sys_el)
            net_el = _find(device_el, TT, "Network")
            if net_el is not None:
                result["network"] = element_to_dict(net_el)
            io_el = _find(device_el, TT, "IO")
            if io_el is not None:
                result["io"] = element_to_dict(io_el)
            sec_el = _find(device_el, TT, "Security")
            if sec_el is not None:
                result["security"] = element_to_dict(sec_el)

        # Set media URL from capabilities if not set via GetServices
        if self._media_url is None and "media" in result:
            self._media_url = result["media"].get("xaddr")
        if self._ptz_url is None and "ptz" in result:
            self._ptz_url = result["ptz"].get("xaddr")

        return result

    def get_system_log(self, log_type: str = "System") -> Optional[str]:
        body = f"<tds:GetSystemLog><tds:LogType>{log_type}</tds:LogType></tds:GetSystemLog>"
        try:
            resp = self._get(self.device_url, body)
            log_el = _find(resp, TDS, "SystemLog")
            if log_el is not None:
                string_el = _find(log_el, TT, "String")
                if string_el is not None and string_el.text:
                    return string_el.text.strip()
        except ONVIFError:
            pass
        return None

    def get_system_date_time(self) -> Optional[dict]:
        body = "<tds:GetSystemDateAndTime/>"
        try:
            resp = self._get(self.device_url, body)
            sdt = _find(resp, TDS, "SystemDateAndTime")
            if sdt is None:
                return None
            time_type = _text(sdt, TT, "DateTimeType")
            daylight = _bool(sdt, TT, "DaylightSavings")
            tz_el = _find(sdt, TT, "TimeZone")
            tz = _text(tz_el, TT, "TZ") if tz_el is not None else None
            utc_el = _find(sdt, TT, "UTCDateTime")
            utc_str = None
            if utc_el is not None:
                t = _find(utc_el, TT, "Time")
                d = _find(utc_el, TT, "Date")
                if t is not None and d is not None:
                    hr = _text(t, TT, "Hour") or "0"
                    mn = _text(t, TT, "Minute") or "0"
                    sc = _text(t, TT, "Second") or "0"
                    yr = _text(d, TT, "Year") or "?"
                    mo = _text(d, TT, "Month") or "?"
                    dy = _text(d, TT, "Day") or "?"
                    utc_str = f"{yr}-{int(mo):02d}-{int(dy):02d} {int(hr):02d}:{int(mn):02d}:{int(sc):02d} UTC"
            return {"type": time_type, "daylight": daylight, "timezone": tz, "utc": utc_str}
        except ONVIFError:
            return None

    # ------------------------------------------------------------------
    # Media Service
    # ------------------------------------------------------------------

    @property
    def media_url(self) -> str:
        if self._media_url:
            return self._media_url
        scheme = "https" if self.port in (443, 8443) else "http"
        return f"{scheme}://{self.host}:{self.port}/onvif/Media"

    def get_profiles(self) -> list[ET.Element]:
        body = "<trt:GetProfiles/>"
        try:
            resp = self._get(self.media_url, body)
            return _findall(resp, TRT, "Profiles")
        except ONVIFError:
            return []

    def get_stream_uri(self, profile_token: str) -> Optional[str]:
        body = (
            "<trt:GetStreamUri>"
            "<trt:StreamSetup>"
            "<tt:Stream>RTP-Unicast</tt:Stream>"
            "<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport>"
            "</trt:StreamSetup>"
            f"<trt:ProfileToken>{_escape(profile_token)}</trt:ProfileToken>"
            "</trt:GetStreamUri>"
        )
        try:
            resp = self._get(self.media_url, body)
            uri_el = _find(resp, TRT, "MediaUri")
            if uri_el is not None:
                return _clean_url(_text(uri_el, TT, "Uri"))
        except ONVIFError:
            pass
        return None

    def get_snapshot_uri(self, profile_token: str) -> Optional[str]:
        body = (
            "<trt:GetSnapshotUri>"
            f"<trt:ProfileToken>{_escape(profile_token)}</trt:ProfileToken>"
            "</trt:GetSnapshotUri>"
        )
        try:
            resp = self._get(self.media_url, body)
            uri_el = _find(resp, TRT, "MediaUri")
            if uri_el is not None:
                return _clean_url(_text(uri_el, TT, "Uri"))
        except ONVIFError:
            pass
        return None

    def get_video_sources(self) -> list[dict]:
        body = "<trt:GetVideoSources/>"
        try:
            resp = self._get(self.media_url, body)
        except ONVIFError:
            return []
        sources = []
        for vs in _findall(resp, TRT, "VideoSources"):
            token = vs.get("token", "")
            res_el = _find(vs, TT, "Resolution")
            width = height = None
            if res_el is not None:
                try:
                    width = int(_text(res_el, TT, "Width") or 0) or None
                    height = int(_text(res_el, TT, "Height") or 0) or None
                except ValueError:
                    pass
            sources.append({"token": token, "width": width, "height": height})
        return sources

    # ------------------------------------------------------------------
    # PTZ Service
    # ------------------------------------------------------------------

    @property
    def ptz_url(self) -> Optional[str]:
        return self._ptz_url

    def get_ptz_nodes(self) -> list[ET.Element]:
        if not self.ptz_url:
            return []
        body = "<tptz:GetNodes/>"
        try:
            resp = self._get(self.ptz_url, body)
            return _findall(resp, TPTZ, "PTZNode")
        except ONVIFError:
            return []

    # ------------------------------------------------------------------
    # Connectivity probe
    # ------------------------------------------------------------------

    def probe(self) -> bool:
        """Return True if the TCP port is open (any HTTP service is listening)."""
        import socket as _socket
        from urllib.parse import urlparse as _urlparse
        parsed = _urlparse(self.device_url)
        host = parsed.hostname or self.host
        port = parsed.port or self.port
        try:
            with _socket.create_connection((host, port), timeout=min(self.timeout, 3.0)):
                return True
        except Exception:
            return False


def _clean_url(url: Optional[str]) -> Optional[str]:
    """
    Fix double-encoded URLs from buggy camera firmware.
    Some cameras return &amp;amp; in XML which becomes &amp; after parsing —
    unescape once more to get the actual &.
    """
    if not url:
        return url
    import html
    return html.unescape(url)


def _escape(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def normalize_url(url: str, host: str, port: int) -> str:
    """
    Replace the host/port in a camera-reported URL with the known-routable IP.
    Cameras often report their own internal hostname which may not resolve externally.
    """
    if not url:
        return url
    try:
        parsed = urlparse(url)
        new_netloc = host
        if parsed.port and parsed.port not in (80, 443):
            new_netloc = f"{host}:{parsed.port}"
        elif parsed.scheme == "rtsp" and (parsed.port is None or parsed.port == 554):
            new_netloc = host  # omit default RTSP port
        return urlunparse(parsed._replace(netloc=new_netloc))
    except Exception:
        return url


def inject_credentials(url: str, username: str, password: str) -> str:
    """Return URL with credentials embedded (for ffprobe / VLC)."""
    if not url or not username:
        return url
    try:
        parsed = urlparse(url)
        from urllib.parse import quote
        cred = f"{quote(username, safe='')}:{quote(password, safe='')}@"
        netloc = parsed.hostname or ""
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        return urlunparse(parsed._replace(netloc=cred + netloc))
    except Exception:
        return url
