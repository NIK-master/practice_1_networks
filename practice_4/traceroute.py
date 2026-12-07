import argparse
import ipaddress
import re
import socket
import sys
import time

from scapy.config import conf
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.sendrecv import sr1

# Отключаем служебный вывод scapy, чтобы не получить штраф за мусор в stdout
conf.verb = 0


def query_whois_server(server: str, query: str, timeout: float = 3.0) -> str:
    """Отправляет сырой запрос по протоколу WHOIS (TCP порт 43)."""
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("utf-8"))
            response = bytearray()
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            return response.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def get_asn(ip_str: str) -> str:
    """Определяет номер автономной системы (AS) для IPv4-адреса через WHOIS."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return "-"
    except ValueError:
        return "-"

    iana_resp = query_whois_server("whois.iana.org", ip_str)
    refer_match = re.search(r"^refer:\s*(\S+)", iana_resp, re.IGNORECASE | re.MULTILINE)
    rir_server = refer_match.group(1) if refer_match else "whois.ripe.net"

    if "arin.net" in rir_server:
        query = f"n + {ip_str}"
    else:
        query = ip_str

    rir_resp = query_whois_server(rir_server, query)

    # Ищем поле origin (RIPE/APNIC/AFRINIC/LACNIC) или OriginAS (ARIN)
    # Берём последнее совпадение, т.к. в ответе сначала может идти менее специфичный блок
    matches = re.findall(
        r"^(?:origin|OriginAS|aut-num):\s*(?:AS)?(\d+)",
        rir_resp,
        re.IGNORECASE | re.MULTILINE,
    )
    if matches:
        return matches[-1]

    return "-"


def build_packet(dst_ip: str, proto: str, ttl: int, port: int):
    """Собирает пакет нужного протокола с заданным TTL."""
    ip_layer = IP(dst=dst_ip, ttl=ttl)
    if proto == "icmp":
        return ip_layer / ICMP(type=8, code=0, seq=ttl)
    elif proto == "tcp":
        return ip_layer / TCP(dport=port, flags="S", seq=ttl)
    elif proto == "udp":
        payload = DNS(rd=1, qd=DNSQR(qname="example.com")) if port == 53 else b"\x00" * 16
        return ip_layer / UDP(dport=port) / payload
    raise ValueError(f"Unsupported protocol: {proto}")


def is_destination_reached(reply, dst_ip: str, proto: str) -> bool:
    """Проверяет, дошёл ли пакет до целевого узла."""
    if reply.src != dst_ip:
        return False

    # Если промежуточный узел прислал ICMP Time Exceeded (type 11), мы ещё не у цели
    if reply.haslayer(ICMP) and reply.getlayer(ICMP).type == 11:
        return False

    if proto == "icmp":
        return reply.haslayer(ICMP) and reply.getlayer(ICMP).type == 0
    elif proto == "tcp":
        # Целевой сервер ответит SYN-ACK или RST (или ICMP Unreachable от самой цели)
        return reply.haslayer(TCP) or reply.haslayer(ICMP)
    elif proto == "udp":
        # При закрытом порте цель отвечает ICMP Port Unreachable (type 3, code 3),
        # при открытом (например, DNS) может ответить UDP-пакетом
        return reply.haslayer(ICMP) or reply.haslayer(UDP)

    return True


def run_traceroute(dst_ip: str, proto: str, timeout: float, port: int, max_hops: int, show_as: bool):
    asn_cache: dict[str, str] = {}

    for ttl in range(1, max_hops + 1):
        pkt = build_packet(dst_ip, proto, ttl, port)

        start_time = time.perf_counter()
        reply = sr1(pkt, timeout=timeout, verbose=0)
        elapsed_ms = round((time.perf_counter() - start_time) * 1000)

        if reply is None:
            # Формат при истечении таймаута
            if show_as:
                print(f"{ttl} *")
            else:
                print(f"{ttl} *")
            continue

        hop_ip = reply.src
        parts = [str(ttl), hop_ip, f"{elapsed_ms}ms"]

        if show_as:
            if hop_ip not in asn_cache:
                asn_cache[hop_ip] = get_asn(hop_ip)
            parts.append(asn_cache[hop_ip])

        print(" ".join(parts))

        if is_destination_reached(reply, dst_ip, proto):
            break


def parse_args():
    parser = argparse.ArgumentParser(
        prog="traceroute",
        description="Custom traceroute supporting ICMP, TCP, and UDP.",
    )
    parser.add_argument("-t", type=float, default=2.0, help="Таймаут ожидания ответа в секундах (по умолчанию 2с)")
    parser.add_argument("-p", type=int, default=33434, help="Порт для TCP или UDP")
    parser.add_argument("-n", type=int, default=30, help="Максимальное количество запросов (TTL)")
    parser.add_argument("-v", action="store_true", help="Вывод номера автономной системы (AS)")
    parser.add_argument("ip_address", help="Целевой IPv4-адрес")
    parser.add_argument("protocol", choices=["tcp", "udp", "icmp"], help="Протокол отправки пакетов")
    return parser.parse_args()


def main():
    args = parse_args()

    # Валидация IPv4 адреса
    try:
        ip_obj = ipaddress.ip_address(args.ip_address)
        if ip_obj.version != 4:
            print("Поддерживается только IPv4.", file=sys.stderr)
            sys.exit(1)
    except ValueError:
        print(f"Некорректный IP-адрес: {args.ip_address}", file=sys.stderr)
        sys.exit(1)

    if args.protocol in ("tcp", "udp") and not (1 <= args.p <= 65535):
        print("Порт должен быть в диапазоне 1..65535.", file=sys.stderr)
        sys.exit(1)

    try:
        run_traceroute(
            dst_ip=args.ip_address,
            proto=args.protocol,
            timeout=args.t,
            port=args.p,
            max_hops=args.n,
            show_as=args.v,
        )
    except PermissionError:
        print("Ошибка прав доступа: для отправки сырых пакетов запустите скрипт с правами администратора / sudo.", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()