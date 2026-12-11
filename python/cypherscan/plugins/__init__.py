from __future__ import annotations

from .base import BasePlugin
from .binary import BinaryPlugin
from .crypto import CryptoPlugin
from .forensics import ForensicsPlugin
from .logic_audit import LogicAuditPlugin
from .osint import OsintPlugin
from .pcap_stego import PcapStegoPlugin
from .rsa_z3 import RsaZ3Plugin
from .web import WebPlugin


def default_plugins() -> list[BasePlugin]:
    """Return the default ordered plugin pipeline."""
    return [
        CryptoPlugin(),
        RsaZ3Plugin(),
        PcapStegoPlugin(),
        LogicAuditPlugin(),
        OsintPlugin(),
        ForensicsPlugin(),
        WebPlugin(),
        BinaryPlugin(),
    ]


__all__ = [
    "BasePlugin",
    "BinaryPlugin",
    "CryptoPlugin",
    "ForensicsPlugin",
    "LogicAuditPlugin",
    "OsintPlugin",
    "PcapStegoPlugin",
    "RsaZ3Plugin",
    "WebPlugin",
    "default_plugins",
]
