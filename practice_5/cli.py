from __future__ import annotations

import argparse
from datetime import datetime
import ipaddress
import selectors
import signal
import socket
import sys
import time
from typing import Sequence

from practice_5.parsers import ParsedPacket, parse_packet
from practice_5.pcap import PcapWriter

ETH_P_ALL = 0x0003


def format_hex_dump(data: bytes) -> str:
    lines: list[str] = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)


def _format_endpoint(ip: str, port: int, is_ipv6: bool) -> str:
    return f"[{ip}]:{port}" if is_ipv6 else f"{ip}:{port}"


def format_summary(timestamp: float, iface: str, pkt: ParsedPacket) -> str:
    ts_str = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")
    frame_len = len(pkt.raw)
    is_ipv6 = pkt.ipv6 is not None

    if pkt.tcp is not None and pkt.ip_addrs is not None:
        src_ip, dst_ip = pkt.ip_addrs
        src = _format_endpoint(src_ip, pkt.tcp.sport, is_ipv6)
        dst = _format_endpoint(dst_ip, pkt.tcp.dport, is_ipv6)
        return f"{ts_str} {iface} TCP {src} > {dst} {frame_len} {pkt.tcp.flags_str}"

    if pkt.udp is not None and pkt.ip_addrs is not None:
        src_ip, dst_ip = pkt.ip_addrs
        src = _format_endpoint(src_ip, pkt.udp.sport, is_ipv6)
        dst = _format_endpoint(dst_ip, pkt.udp.dport, is_ipv6)
        return f"{ts_str} {iface} UDP {src} > {dst} {frame_len}"

    if pkt.ipv4 is not None:
        proto = f"IPv4(proto={pkt.ipv4.proto})"
        return f"{ts_str} {iface} {proto} {pkt.ipv4.src} > {pkt.ipv4.dst} {frame_len}"

    if pkt.ipv6 is not None:
        proto = f"IPv6(nh={pkt.ipv6.next_header})"
        return f"{ts_str} {iface} {proto} {pkt.ipv6.src} > {pkt.ipv6.dst} {frame_len}"

    if pkt.eth is not None:
        proto = f"ETH(type=0x{pkt.eth.ethertype:04x})"
        return f"{ts_str} {iface} {proto} {pkt.eth.src} > {pkt.eth.dst} {frame_len}"

    return f"{ts_str} {iface} ETH(type=0x0000) unknown > unknown {frame_len}"


def format_verbose(pkt: ParsedPacket) -> list[str]:
    lines: list[str] = []
    if pkt.eth is not None:
        lines.append(pkt.eth.format_verbose())
    if pkt.ipv4 is not None:
        lines.append(pkt.ipv4.format_verbose())
    if pkt.ipv6 is not None:
        lines.append(pkt.ipv6.format_verbose())
    if pkt.tcp is not None:
        lines.append(pkt.tcp.format_verbose())
    if pkt.udp is not None:
        lines.append(pkt.udp.format_verbose())
    return lines


def matches_filters(
    pkt: ParsedPacket,
    proto: str | None,
    host: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    port: int | None,
) -> bool:
    if proto == "tcp" and pkt.tcp is None:
        return False
    if proto == "udp" and pkt.udp is None:
        return False

    if host is not None:
        if pkt.ip_addrs is None:
            return False
        src_ip = ipaddress.ip_address(pkt.ip_addrs[0])
        dst_ip = ipaddress.ip_address(pkt.ip_addrs[1])
        if host != src_ip and host != dst_ip:
            return False

    if port is not None:
        if pkt.ports is None or port not in pkt.ports:
            return False

    return True

def _non_empty_iface(value: str) -> str:
    iface = value.strip()
    if not iface:
        raise argparse.ArgumentTypeError("interface name cannot be empty")
    return iface


def _output_file(value: str) -> str:
    path = value.strip()
    if not path:
        raise argparse.ArgumentTypeError("file path cannot be empty")
    return path


def _non_negative_int(value: str) -> int:
    try:
        num = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from None
    if num < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return num


def _port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port value: {value!r}") from None
    if not (0 <= port <= 65535):
        raise argparse.ArgumentTypeError("must be between 0 and 65535")
    return port


def _ip_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid IP address: {value!r}") from None

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer",
        description="Console packet sniffer",
    )
    parser.add_argument(
        "-i",
        "--interface",
        dest="interfaces",
        type=_non_empty_iface,
        action="append",
        required=True,
        metavar="IFACE",
        help="Network interface to listen on (can be specified multiple times)",
    )
    parser.add_argument(
        "-w",
        dest="write_file",
        type=_output_file,
        metavar="FILE",
        help="Write captured packets to a pcap file",
    )
    parser.add_argument(
        "-c",
        dest="count",
        type=_non_negative_int,
        default=None,
        metavar="N",
        help="Stop after capturing N packets",
    )
    parser.add_argument(
        "-v",
        dest="verbose",
        action="store_true",
        help="Verbose output: print all parsed header fields",
    )
    parser.add_argument(
        "-x",
        dest="hexdump",
        action="store_true",
        help="Print hex dump of each packet",
    )
    parser.add_argument(
        "--proto",
        type=str.lower,
        choices=("tcp", "udp"),
        default=None,
        help="Filter by transport protocol",
    )
    parser.add_argument(
        "--host",
        type=_ip_address,
        default=None,
        metavar="IP",
        help="Filter by source or destination IP address",
    )
    parser.add_argument(
        "--port",
        type=_port_number,
        default=None,
        metavar="PORT",
        help="Filter by source or destination port",
    )
    parser.add_argument(
        "expression",
        nargs="*",
        help="Optional tcpdump-style filter expression",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not hasattr(socket, "AF_PACKET"):
        print("Error: AF_PACKET raw sockets are only supported on Linux.", file=sys.stderr)
        return 1

    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    selector = selectors.DefaultSelector()
    sockets: list[socket.socket] = []
    writer: PcapWriter | None = None

    try:
        for iface in dict.fromkeys(args.interfaces):
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
            sock.bind((iface, 0))
            sock.setblocking(False)
            sockets.append(sock)
            selector.register(sock, selectors.EVENT_READ, data=iface)

        if args.write_file is not None:
            writer = PcapWriter(args.write_file)

        captured = 0
        while not stop_requested:
            if args.count is not None and captured >= args.count:
                break

            events = selector.select(timeout=0.5)
            for key, _ in events:
                if stop_requested or (args.count is not None and captured >= args.count):
                    break

                sock = key.fileobj
                iface = str(key.data)
                try:
                    raw = sock.recv(65535)
                except BlockingIOError:
                    continue

                ts = time.time()
                pkt = parse_packet(raw)

                if not matches_filters(pkt, args.proto, args.host, args.port):
                    continue

                if writer is not None:
                    writer.write_packet(ts, raw)

                print(format_summary(ts, iface, pkt), flush=True)
                if args.verbose:
                    for line in format_verbose(pkt):
                        print(line)
                if args.hexdump:
                    print(format_hex_dump(raw))
                if args.verbose or args.hexdump:
                    sys.stdout.flush()

                captured += 1

    except PermissionError:
        print("Error: root privileges or CAP_NET_RAW capability required.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        if writer is not None:
            writer.close()
        selector.close()
        for sock in sockets:
            sock.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())