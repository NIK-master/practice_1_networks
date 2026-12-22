from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import struct

ETH_HEADER_LEN = 14
IPV4_MIN_LEN = 20
IPV6_HEADER_LEN = 40
TCP_MIN_LEN = 20
UDP_HEADER_LEN = 8

ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_IPV6 = 0x86DD

IP_PROTO_TCP = 6
IP_PROTO_UDP = 17


@dataclass(frozen=True)
class EthernetHeader:
    src: str
    dst: str
    ethertype: int

    def format_verbose(self) -> str:
        return f"    Ethernet: src={self.src} dst={self.dst} type=0x{self.ethertype:04x}"


@dataclass(frozen=True)
class IPv4Header:
    src: str
    dst: str
    ttl: int
    proto: int
    total_len: int
    ident: int
    flags: str
    frag_offset: int
    checksum: int
    ihl: int

    def format_verbose(self) -> str:
        return (
            f"    IPv4: src={self.src} dst={self.dst} ttl={self.ttl} "
            f"proto={self.proto} len={self.total_len} id=0x{self.ident:04x} "
            f"flags={self.flags} frag={self.frag_offset} cksum=0x{self.checksum:04x}"
        )


@dataclass(frozen=True)
class IPv6Header:
    src: str
    dst: str
    hop_limit: int
    next_header: int
    payload_len: int
    flow_label: int

    def format_verbose(self) -> str:
        return (
            f"    IPv6: src={self.src} dst={self.dst} hlim={self.hop_limit} "
            f"nh={self.next_header} plen={self.payload_len} flow=0x{self.flow_label:05x}"
        )


@dataclass(frozen=True)
class TCPHeader:
    sport: int
    dport: int
    seq: int
    ack: int
    flags_str: str
    window: int
    checksum: int
    data_offset: int

    def format_verbose(self) -> str:
        return (
            f"    TCP: sport={self.sport} dport={self.dport} seq={self.seq} "
            f"ack={self.ack} flags={self.flags_str} win={self.window} "
            f"cksum=0x{self.checksum:04x}"
        )


@dataclass(frozen=True)
class UDPHeader:
    sport: int
    dport: int
    length: int
    checksum: int

    def format_verbose(self) -> str:
        return (
            f"    UDP: sport={self.sport} dport={self.dport} "
            f"len={self.length} cksum=0x{self.checksum:04x}"
        )


@dataclass(frozen=True)
class ParsedPacket:
    raw: bytes
    eth: EthernetHeader | None = None
    ipv4: IPv4Header | None = None
    ipv6: IPv6Header | None = None
    tcp: TCPHeader | None = None
    udp: UDPHeader | None = None

    @property
    def ip_addrs(self) -> tuple[str, str] | None:
        if self.ipv4 is not None:
            return self.ipv4.src, self.ipv4.dst
        if self.ipv6 is not None:
            return self.ipv6.src, self.ipv6.dst
        return None

    @property
    def ports(self) -> tuple[int, int] | None:
        if self.tcp is not None:
            return self.tcp.sport, self.tcp.dport
        if self.udp is not None:
            return self.udp.sport, self.udp.dport
        return None


def _format_mac(raw_mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw_mac)


def _format_ipv4_flags(raw_flags: int) -> str:
    names: list[str] = []
    if raw_flags & 0x4:
        names.append("R")
    if raw_flags & 0x2:
        names.append("DF")
    if raw_flags & 0x1:
        names.append("MF")
    return ",".join(names) if names else "none"


def _format_tcp_flags(flags: int) -> str:
    mapping = (
        (0x01, "F"),  # FIN
        (0x02, "S"),  # SYN
        (0x04, "R"),  # RST
        (0x08, "P"),  # PSH
        (0x10, "."),  # ACK
        (0x20, "U"),  # URG
        (0x40, "E"),  # ECE
        (0x80, "W"),  # CWR
    )
    chars = "".join(ch for bit, ch in mapping if flags & bit)
    return f"[{chars or 'none'}]"


def parse_ethernet(data: bytes) -> tuple[EthernetHeader, bytes] | None:
    if len(data) < ETH_HEADER_LEN:
        return None
    dst_raw, src_raw, ethertype = struct.unpack("!6s6sH", data[:ETH_HEADER_LEN])
    header = EthernetHeader(
        src=_format_mac(src_raw),
        dst=_format_mac(dst_raw),
        ethertype=ethertype,
    )
    return header, data[ETH_HEADER_LEN:]


def parse_ipv4(data: bytes) -> tuple[IPv4Header, bytes] | None:
    if len(data) < IPV4_MIN_LEN:
        return None
    ver_ihl, _tos, total_len, ident, flags_frag, ttl, proto, cksum, src_raw, dst_raw = (
        struct.unpack("!BBHHHBBH4s4s", data[:IPV4_MIN_LEN])
    )
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < IPV4_MIN_LEN or len(data) < ihl:
        return None

    raw_flags = (flags_frag >> 13) & 0x7
    frag_offset = flags_frag & 0x1FFF
    header = IPv4Header(
        src=str(ipaddress.IPv4Address(src_raw)),
        dst=str(ipaddress.IPv4Address(dst_raw)),
        ttl=ttl,
        proto=proto,
        total_len=total_len,
        ident=ident,
        flags=_format_ipv4_flags(raw_flags),
        frag_offset=frag_offset,
        checksum=cksum,
        ihl=ihl,
    )
    end = min(len(data), total_len) if total_len >= ihl else len(data)
    return header, data[ihl:end]


def parse_ipv6(data: bytes) -> tuple[IPv6Header, bytes] | None:
    if len(data) < IPV6_HEADER_LEN:
        return None
    ver_tc_fl, payload_len, next_header, hop_limit, src_raw, dst_raw = struct.unpack(
        "!IHBB16s16s", data[:IPV6_HEADER_LEN]
    )
    version = (ver_tc_fl >> 28) & 0xF
    if version != 6:
        return None

    flow_label = ver_tc_fl & 0xFFFFF
    header = IPv6Header(
        src=str(ipaddress.IPv6Address(src_raw)),
        dst=str(ipaddress.IPv6Address(dst_raw)),
        hop_limit=hop_limit,
        next_header=next_header,
        payload_len=payload_len,
        flow_label=flow_label,
    )
    payload = data[IPV6_HEADER_LEN : IPV6_HEADER_LEN + payload_len]
    return header, payload


def parse_tcp(data: bytes) -> TCPHeader | None:
    if len(data) < TCP_MIN_LEN:
        return None
    sport, dport, seq, ack, offset_flags, window, cksum, _urg = struct.unpack(
        "!HHIIHHHH", data[:TCP_MIN_LEN]
    )
    data_offset = ((offset_flags >> 12) & 0xF) * 4
    if data_offset < TCP_MIN_LEN or len(data) < data_offset:
        return None

    flags = offset_flags & 0xFF
    return TCPHeader(
        sport=sport,
        dport=dport,
        seq=seq,
        ack=ack,
        flags_str=_format_tcp_flags(flags),
        window=window,
        checksum=cksum,
        data_offset=data_offset,
    )


def parse_udp(data: bytes) -> UDPHeader | None:
    if len(data) < UDP_HEADER_LEN:
        return None
    sport, dport, length, cksum = struct.unpack("!HHHH", data[:UDP_HEADER_LEN])
    return UDPHeader(sport=sport, dport=dport, length=length, checksum=cksum)


def parse_packet(raw: bytes) -> ParsedPacket:
    eth_res = parse_ethernet(raw)
    if eth_res is None:
        return ParsedPacket(raw=raw)
    eth, payload = eth_res

    ipv4: IPv4Header | None = None
    ipv6: IPv6Header | None = None
    next_proto: int | None = None
    l4_payload = b""

    if eth.ethertype == ETH_TYPE_IPV4:
        ip_res = parse_ipv4(payload)
        if ip_res is not None:
            ipv4, l4_payload = ip_res
            next_proto = ipv4.proto
    elif eth.ethertype == ETH_TYPE_IPV6:
        ip6_res = parse_ipv6(payload)
        if ip6_res is not None:
            ipv6, l4_payload = ip6_res
            next_proto = ipv6.next_header

    tcp: TCPHeader | None = None
    udp: UDPHeader | None = None
    if next_proto == IP_PROTO_TCP:
        tcp = parse_tcp(l4_payload)
    elif next_proto == IP_PROTO_UDP:
        udp = parse_udp(l4_payload)

    return ParsedPacket(raw=raw, eth=eth, ipv4=ipv4, ipv6=ipv6, tcp=tcp, udp=udp)