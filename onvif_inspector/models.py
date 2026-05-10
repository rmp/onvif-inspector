"""Data models for camera inspection results."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class StreamTest:
    url: str
    protocol: str  # 'rtsp', 'http'
    working: bool
    error: Optional[str] = None
    http_status: Optional[int] = None
    content_type: Optional[str] = None
    content_length: Optional[int] = None
    codec: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    framerate: Optional[float] = None
    bitrate: Optional[int] = None
    has_audio: bool = False
    audio_codec: Optional[str] = None
    raw_sdp: Optional[str] = None

    @property
    def resolution(self) -> Optional[str]:
        if self.width and self.height:
            return f"{self.width}×{self.height}"
        return None


@dataclass
class MediaProfile:
    token: str
    name: str
    video_codec: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    framerate: Optional[float] = None
    bitrate: Optional[int] = None
    gop: Optional[int] = None
    quality: Optional[float] = None
    h264_profile: Optional[str] = None
    has_audio: bool = False
    audio_codec: Optional[str] = None
    audio_bitrate: Optional[int] = None
    audio_sample_rate: Optional[int] = None
    has_ptz: bool = False
    rtsp_url: Optional[str] = None
    rtsp_test: Optional[StreamTest] = None
    snapshot_url: Optional[str] = None
    snapshot_test: Optional[StreamTest] = None
    source: str = "onvif"  # "onvif" or "probe"

    @property
    def resolution(self) -> Optional[str]:
        if self.width and self.height:
            return f"{self.width}×{self.height}"
        return None


@dataclass
class ServiceInfo:
    namespace: str
    xaddr: str
    version_major: Optional[int] = None
    version_minor: Optional[int] = None

    @property
    def version(self) -> Optional[str]:
        if self.version_major is not None:
            return f"{self.version_major}.{self.version_minor or 0}"
        return None

    @property
    def short_name(self) -> str:
        ns = self.namespace.lower()
        if "device" in ns and "io" not in ns:
            return "Device Management"
        if "media2" in ns or "ver20/media" in ns:
            return "Media2"
        if "media" in ns:
            return "Media"
        if "ptz" in ns:
            return "PTZ"
        if "imaging" in ns:
            return "Imaging"
        if "event" in ns:
            return "Events"
        if "analytic" in ns:
            return "Analytics"
        if "recording" in ns:
            return "Recording"
        if "search" in ns:
            return "Search"
        if "replay" in ns:
            return "Replay"
        if "receiver" in ns:
            return "Receiver"
        if "display" in ns:
            return "Display"
        if "deviceio" in ns:
            return "Device I/O"
        if "credential" in ns:
            return "Credential"
        if "access" in ns:
            return "Access Control"
        return self.namespace.rstrip("/").split("/")[-1].title()


@dataclass
class SystemCapabilities:
    can_reboot: bool = False
    can_factory_default: bool = False
    can_system_backup: bool = False
    can_firmware_upgrade: bool = False
    has_system_log: bool = False
    has_support_info: bool = False
    http_firmware_upgrade: bool = False
    http_system_backup: bool = False
    http_support_info: bool = False
    http_system_logging: bool = False


@dataclass
class NetworkCapabilities:
    has_dot1x: bool = False
    has_ntp: bool = False
    has_dns: bool = False
    has_nat: bool = False
    has_zero_config: bool = False
    has_ip_filter: bool = False
    has_multicast: bool = False


@dataclass
class PTZNode:
    token: str
    name: Optional[str] = None
    has_home: bool = False
    fixed_home_position: bool = False
    pan_min: Optional[float] = None
    pan_max: Optional[float] = None
    tilt_min: Optional[float] = None
    tilt_max: Optional[float] = None
    zoom_min: Optional[float] = None
    zoom_max: Optional[float] = None
    max_presets: Optional[int] = None
    supported_spaces: list[str] = field(default_factory=list)


@dataclass
class CameraReport:
    ip: str
    port: int
    onvif_url: str = ""
    onvif_accessible: bool = False
    authenticated: bool = False
    # Device info
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    firmware: Optional[str] = None
    serial: Optional[str] = None
    hardware_id: Optional[str] = None
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    onvif_version: Optional[str] = None
    # Services
    services: list[ServiceInfo] = field(default_factory=list)
    # Capabilities
    has_ptz: bool = False
    has_imaging: bool = False
    has_analytics: bool = False
    has_events: bool = False
    has_recording: bool = False
    has_search: bool = False
    has_replay: bool = False
    rtsp_streaming: bool = False
    rtp_multicast: bool = False
    snapshot_uri_supported: bool = False
    system_caps: SystemCapabilities = field(default_factory=SystemCapabilities)
    network_caps: NetworkCapabilities = field(default_factory=NetworkCapabilities)
    # Media
    profiles: list[MediaProfile] = field(default_factory=list)
    video_sources: list[dict] = field(default_factory=list)
    # PTZ
    ptz_nodes: list[PTZNode] = field(default_factory=list)
    # Web interface
    web_url: Optional[str] = None
    web_accessible: bool = False
    # System log snippet
    system_log: Optional[str] = None
    # Errors / warnings
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
