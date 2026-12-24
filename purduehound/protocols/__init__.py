"""Shared event model and parser registry.

Every protocol parser produces ProtocolEvent objects. Parser contract for all
modules in this package:

    parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac,
              src_port, dst_port, ts, direction) -> list[ProtocolEvent]

direction is 'c2s' (client-to-server/request) or 's2c'. The pcap reader
reassembles TCP streams and calls parsers with COMPLETE PDUs only (it strips
framing). Parsers registered via register() are dispatched by server port;
see purduehound.pcap for the optional pdu_len() framing hook.
"""

from dataclasses import dataclass, field

ACTION_READ = "read"; ACTION_WRITE = "write"; ACTION_PROGRAM = "program"
ACTION_OPERATE = "operate"; ACTION_RESET = "reset"; ACTION_REACH = "reach"
ACTION_INVENTORY = "inventory"

@dataclass(frozen=True)
class ProtocolEvent:
    src_ip: str | None
    dst_ip: str | None
    src_mac: str | None      # "AA:BB:CC:DD:EE:FF" format or None
    dst_mac: str | None
    src_port: int
    dst_port: int
    proto: str               # registry key: "modbus", "s7comm", "s7comm_plus", "enip", "dnp3", "bacnet", "opcua", "melsec", "fins", "iec104", "profinet", "mms", "goose", "codesys", "pcworx", "fox", "mqtt"
    action: str              # one of the ACTION_* constants
    service: str             # short protocol-specific label, e.g. "FC6", "ROS:Write"
    ts: float                # epoch seconds
    properties: dict = field(default_factory=dict)  # JSON-serializable evidence

REGISTRY: dict = {}

def register(name: str, ports: tuple[int, ...]):
    """Decorator: registers a parser class with its well-known TCP/UDP ports."""
    def deco(cls):
        cls.name = name; cls.ports = ports
        REGISTRY[name] = cls
        return cls
    return deco
