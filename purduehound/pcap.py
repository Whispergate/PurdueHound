"""Native pcap/pcapng reader with TCP stream reassembly.

Reads capture files packet by packet through scapy's PcapReader, never
loading the whole file into memory. Handles Ethernet, 802.1Q and QinQ VLAN
tags, Linux cooked (SLL) captures and raw IP link types (scapy parses each
packet according to the capture datalink). IP fragments are skipped with a
one-time stderr warning.

TCP payloads are reassembled per stream keyed on the 4-tuple, with a per
stream buffer cap (STREAM_BUFFER_CAP). Reassembled PDUs are dispatched to
protocol parsers from purduehound.protocols.REGISTRY by server port. A
parser without pdu_len() receives whatever is buffered when the stream
closes; a parser with pdu_len() is fed complete PDUs as they form (see
purduehound.protocols for the framing hook contract). UDP datagrams on
registered ports are parsed directly. Every flow, protocol-matching or not,
also produces one ACTION_REACH event so every connection yields a
Purdue_CanReach edge. Out-of-order segments are buffered until the gap
fills; a stream whose buffer overflows the cap is dropped and resynced
(PDU boundaries are self-describing, so parsers resync after the drop).
"""

import importlib
import sys

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

try:  # scapy <= 2.6 exposed SLL; 2.7+ names it CookedLinux
    from scapy.layers.l2 import SLL as _CookedLinux
except ImportError:  # pragma: no cover - depends on scapy version
    from scapy.layers.l2 import CookedLinux as _CookedLinux
from scapy.utils import PcapReader

from .protocols import ACTION_REACH, REGISTRY, ProtocolEvent

# Maximum bytes buffered per stream direction before the buffer is dropped.
STREAM_BUFFER_CAP = 1024 * 1024

# Protocol parser modules loaded into REGISTRY. Missing modules are skipped
# so the reader works before every protocol parser has been delivered.
PARSER_MODULES = (
    "modbus", "tpkt", "s7comm", "s7comm_plus", "enip", "dnp3", "bacnet", "opcua",
    "melsec", "fins", "iec104", "profinet", "mms", "goose", "codesys",
    "pcworx", "fox", "mqtt",
)


def load_parsers():
    """Import every available protocol module to populate REGISTRY."""
    for name in PARSER_MODULES:
        try:
            module = importlib.import_module(f"purduehound.protocols.{name}")
        except ImportError:
            continue
        # The dispatch contract calls cls.parse_pdu; some parser modules only
        # define a module-level parse_pdu next to a bare registered class.
        # Bridge it so every registered parser is dispatchable.
        cls = REGISTRY.get(name)
        if cls is not None and not hasattr(cls, "parse_pdu") \
                and hasattr(module, "parse_pdu"):
            cls.parse_pdu = staticmethod(module.parse_pdu)


def port_map():
    """Map well-known port to parser name for every registered parser."""
    ports = {}
    for name, cls in REGISTRY.items():
        for port in cls.ports:
            ports.setdefault(port, name)
    return ports


def _macs(pkt):
    """Extract (src_mac, dst_mac) from the link layer, or (None, None)."""
    try:
        eth = pkt.getlayer(Ether)
        if eth is not None:
            return eth.src, eth.dst
        sll = pkt.getlayer(_CookedLinux)
        if sll is not None:
            # scapy <= 2.6: sll_addr/sll_halen; 2.7+: src/lladdrlen
            addr = getattr(sll, "sll_addr", None)
            if addr is None:
                addr = getattr(sll, "src", None)
            halen = getattr(sll, "sll_halen", None)
            if halen is None:
                halen = getattr(sll, "halen", None)
            if halen is None:
                halen = getattr(sll, "lladdrlen", None)
            if halen == 6 and addr:
                mac = ":".join(f"{b:02X}" for b in bytes(addr)[:6])
                return mac, mac
    except Exception:
        pass
    return None, None


def _canonical(ep_a, ep_b):
    return (ep_a, ep_b) if str(ep_a) <= str(ep_b) else (ep_b, ep_a)


class _DirectionBuffer:
    """Ordered reassembly buffer for one direction of one TCP stream."""

    def __init__(self, cap=STREAM_BUFFER_CAP):
        self.cap = cap
        self.next_seq = None
        self.data = bytearray()
        self.pending = {}
        self.dropped = False
        self.parsed = False  # True once a PDU has been handed to a parser

    def add(self, seq, payload):
        if not payload:
            return
        if self.next_seq is None:
            self.next_seq = seq
        if seq < self.next_seq:
            if not self.parsed:
                # Nothing parsed yet, so an earlier segment can still be
                # prepended: mid-stream captures often start on a PDU tail.
                prefix = payload[:min(len(payload), self.next_seq - seq)]
                self.data = bytearray(prefix) + self.data
                self.next_seq = seq
                return
            payload = payload[self.next_seq - seq:]
            if not payload:
                return
            seq = self.next_seq
        if seq > self.next_seq:
            self.pending[seq] = payload
        else:
            self.data += payload
            self.next_seq += len(payload)
            self._drain_pending()

    def _drain_pending(self):
        while self.next_seq in self.pending:
            payload = self.pending.pop(self.next_seq)
            self.data += payload
            self.next_seq += len(payload)

    def overflow(self):
        buffered = len(self.data) + sum(len(p) for p in self.pending.values())
        return buffered > self.cap

    def reset(self):
        self.data = bytearray()
        self.pending = {}
        self.next_seq = None
        self.dropped = True
        self.parsed = False


class _PcapProcessor:
    """Per-file packet processor producing ProtocolEvent objects."""

    def __init__(self, path):
        self.path = str(path)
        self.ports = port_map()
        self.streams = {}
        self.warned_fragments = False

    def _warn(self, message):
        print(f"purduehound: {self.path}: {message}", file=sys.stderr)

    def _stream(self, ep_src, ep_dst):
        key = _canonical(ep_src, ep_dst)
        st = self.streams.get(key)
        if st is None:
            st = {
                "server_ep": None, "parser": None, "reach": False,
                "c2s": _DirectionBuffer(), "s2c": _DirectionBuffer(),
            }
            self.streams[key] = st
        if st["server_ep"] is None:
            if ep_dst[1] in self.ports:
                st["server_ep"] = ep_dst
            elif ep_src[1] in self.ports:
                st["server_ep"] = ep_src
            if st["server_ep"] is not None:
                st["parser"] = self.ports[st["server_ep"][1]]  # parser NAME
        return st

    def _reach(self, src_ip, dst_ip, src_mac, dst_mac, sport, dport, transport, ts):
        return ProtocolEvent(
            src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
            src_port=sport, dst_port=dport,
            proto="reach", action=ACTION_REACH, service=transport, ts=ts,
            properties={"transport": transport},
        )

    def process(self, pkt):
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            yield from self._process_l2(pkt)
            return
        if isinstance(ip, IP) and (ip.frag != 0 or ip.flags.MF):
            if not self.warned_fragments:
                self.warned_fragments = True
                self._warn("skipping fragmented IP packets (no reassembly in this phase)")
            return
        ts = float(pkt.time)
        src_mac, dst_mac = _macs(pkt)
        src_ip, dst_ip = ip.src, ip.dst
        tcp = pkt.getlayer(TCP)
        if tcp is not None:
            yield from self._process_tcp(tcp, src_ip, dst_ip, src_mac, dst_mac, ts)
            return
        udp = pkt.getlayer(UDP)
        if udp is not None:
            yield from self._process_udp(udp, src_ip, dst_ip, src_mac, dst_mac, ts)

    def _process_tcp(self, tcp, src_ip, dst_ip, src_mac, dst_mac, ts):
        ep_src, ep_dst = (src_ip, tcp.sport), (dst_ip, tcp.dport)
        st = self._stream(ep_src, ep_dst)
        if not st["reach"]:
            st["reach"] = True
            yield self._reach(src_ip, dst_ip, src_mac, dst_mac,
                              tcp.sport, tcp.dport, "tcp", ts)
        payload = bytes(tcp.payload)
        if not payload or st["server_ep"] is None:
            return
        if st["server_ep"] == ep_dst:
            direction, buf = "c2s", st["c2s"]
            fields = (src_ip, dst_ip, src_mac, dst_mac, tcp.sport, tcp.dport)
        else:
            direction, buf = "s2c", st["s2c"]
            fields = (dst_ip, src_ip, dst_mac, src_mac, tcp.dport, tcp.sport)
        buf.add(tcp.seq, payload)
        if buf.overflow():
            if not buf.dropped:
                self._warn("stream buffer cap exceeded, dropping buffered bytes")
            buf.reset()
            return
        yield from _drain_parser(REGISTRY[st["parser"]], buf, direction, fields, ts)

    def _process_l2(self, pkt):
        """Dispatch raw-L2 protocol frames (no IP layer): PROFINET DCP and GOOSE."""
        eth = pkt.getlayer(Ether)
        if eth is None:
            return
        # Effective EtherType, tolerating 802.1Q/QinQ VLAN tags.
        etype = eth.type
        payload = eth.payload
        while etype in (0x8100, 0x88A8) and payload is not None:
            etype = getattr(payload, "type", None)
            payload = payload.payload
        if etype not in (0x8892, 0x88B8):
            return
        src_mac, dst_mac = _macs(pkt)
        name = "profinet" if etype == 0x8892 else "goose"
        parser = REGISTRY.get(name)
        if parser is None:
            return
        fields = (None, None, src_mac, dst_mac, 0, 0)
        yield from _run_parser(parser, bytes(eth), "c2s", fields, float(pkt.time))

    def _process_udp(self, udp, src_ip, dst_ip, src_mac, dst_mac, ts):
        ep_src, ep_dst = (src_ip, udp.sport), (dst_ip, udp.dport)
        st = self._stream(ep_src, ep_dst)
        if not st["reach"]:
            st["reach"] = True
            yield self._reach(src_ip, dst_ip, src_mac, dst_mac,
                              udp.sport, udp.dport, "udp", ts)
        parser_name = st["parser"]
        if parser_name is None:
            return
        payload = bytes(udp.payload)
        if not payload:
            return
        parser = REGISTRY[parser_name]
        if st["server_ep"] == ep_dst:
            direction = "c2s"
            fields = (src_ip, dst_ip, src_mac, dst_mac, udp.sport, udp.dport)
        else:
            direction = "s2c"
            fields = (dst_ip, src_ip, dst_mac, src_mac, udp.dport, udp.sport)
        yield from _run_parser(parser, payload, direction, fields, ts)

    def finish(self):
        """Flush remaining stream buffers at end of capture."""
        for st in self.streams.values():
            if st["parser"] is None:
                continue
            parser = REGISTRY[st["parser"]]
            for direction, buf, flip in (("c2s", st["c2s"], False),
                                         ("s2c", st["s2c"], True)):
                if not buf.data:
                    continue
                # Parsers with pdu_len already consumed complete PDUs; a
                # trailing partial PDU is dropped. Parsers without pdu_len
                # only ever see the full buffer here.
                if not hasattr(parser, "pdu_len"):
                    server_ep, client_ep = self._endpoints_of(st)
                    if flip:
                        fields = (server_ep[0], client_ep[0], None, None,
                                  server_ep[1], client_ep[1])
                    else:
                        fields = (client_ep[0], server_ep[0], None, None,
                                  client_ep[1], server_ep[1])
                    yield from _run_parser(parser, bytes(buf.data), direction,
                                           fields, 0.0)

    def _endpoints_of(self, st):
        key = next(k for k, v in self.streams.items() if v is st)
        ep_a, ep_b = key
        if st["server_ep"] == ep_a:
            return ep_a, ep_b
        return ep_b, ep_a


def _parse_kwargs(fields, ts, direction):
    src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port = fields
    return {
        "src_ip": src_ip, "dst_ip": dst_ip, "src_mac": src_mac,
        "dst_mac": dst_mac, "src_port": src_port, "dst_port": dst_port,
        "ts": ts, "direction": direction,
    }


def _run_parser(parser, pdu, direction, fields, ts):
    try:
        return parser.parse_pdu(pdu, **_parse_kwargs(fields, ts, direction))
    except Exception as exc:
        print(f"purduehound: parser {parser.name} failed on a PDU: {exc}",
              file=sys.stderr)
        return []


def _drain_parser(parser, buf, direction, fields, ts):
    if parser is None or not hasattr(parser, "pdu_len"):
        return
    while buf.data:
        try:
            n = parser.pdu_len(bytes(buf.data))
        except ValueError:
            # A desync at the very start of a stream may be a PDU tail whose
            # head arrives in a later (earlier-sequence) segment; keep the
            # buffer so it can be rewound. After anything parsed, resync.
            if buf.parsed:
                buf.reset()
            return
        if n is None or n > len(buf.data):
            return
        pdu = bytes(buf.data[:n])
        del buf.data[:n]
        buf.parsed = True
        yield from _run_parser(parser, pdu, direction, fields, ts)


def iter_pcap_events(path):
    """Stream ProtocolEvent objects from a pcap/pcapng file."""
    load_parsers()
    proc = _PcapProcessor(path)
    with PcapReader(proc.path) as reader:
        for pkt in reader:
            yield from proc.process(pkt)
    yield from proc.finish()


def read_pcap(path):
    """Return all ProtocolEvent objects from a pcap/pcapng file as a list."""
    return list(iter_pcap_events(path))
