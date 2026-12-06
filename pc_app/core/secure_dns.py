from __future__ import annotations

import ipaddress
import re
import socket
import struct
import threading
import time
from typing import Dict, Optional, Tuple

import certifi
import httpx

from pc_app.logger import ProxyLogger


class _SecureDnsResolver:
    """Anti-censorship DNS resolver via RFC 8484 DoH and TCP DNS fallback."""

    DOH_SERVERS = [
        "https://1.1.1.1/dns-query",
        "https://dns.google/dns-query",
        "https://common.dot.dns.yandex.net/dns-query",
    ]

    TCP_DNS_SERVERS = [
        "1.1.1.1",
        "8.8.8.8",
        "77.88.8.8",
        "8.8.4.4",
    ]

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._packet_cache: Dict[str, Tuple[bytes, float]] = {}
        self._host_cache: Dict[str, Tuple[str, float]] = {}
        self._client = httpx.Client(
            timeout=2.0,
            verify=certifi.where(),
            headers={"User-Agent": "TgByeDpiPC/1.0"},
        )

    @staticmethod
    def is_ip_address(host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def resolve_dns_packet(self, query_packet: bytes) -> Optional[bytes]:
        if len(query_packet) < 12:
            return None

        cache_key = self._extract_question_key(query_packet)
        now = time.monotonic()

        # Fast-reject IPv6 AAAA (QTYPE 28) queries to force IPv4 and prevent IPv6 leaks
        if cache_key is not None:
            qtype_str = cache_key.rsplit(":", 1)[-1]
            if qtype_str.isdigit() and int(qtype_str) == 28:
                return self.build_dns_empty_response(query_packet)

            with self._lock:
                cached = self._packet_cache.get(cache_key)
                if cached is not None and now < cached[1]:
                    resp = bytearray(cached[0])
                    resp[0] = query_packet[0]
                    resp[1] = query_packet[1]
                    return bytes(resp)

        # 1. RFC 8484 DoH
        for doh_url in self.DOH_SERVERS:
            try:
                r = self._client.post(
                    doh_url,
                    content=query_packet,
                    headers={
                        "Content-Type": "application/dns-message",
                        "Accept": "application/dns-message",
                    },
                )
                if r.status_code == 200 and len(r.content) >= 12:
                    resp_bytes = r.content
                    if cache_key is not None:
                        with self._lock:
                            self._packet_cache[cache_key] = (resp_bytes, now + 300.0)
                    return resp_bytes
            except Exception:
                continue

        # 2. TCP DNS fallback
        for dns_ip in self.TCP_DNS_SERVERS:
            try:
                resp_bytes = self._query_tcp_dns(query_packet, dns_ip)
                if resp_bytes is not None and len(resp_bytes) >= 12:
                    if cache_key is not None:
                        with self._lock:
                            self._packet_cache[cache_key] = (resp_bytes, now + 300.0)
                    return resp_bytes
            except Exception:
                continue

        return None

    def resolve_host(self, host: str) -> str:
        trimmed = host.strip().lower()
        if not trimmed or self.is_ip_address(trimmed):
            return trimmed

        now = time.monotonic()
        with self._lock:
            cached = self._host_cache.get(trimmed)
            if cached is not None and now < cached[1]:
                return cached[0]

        # 1. Primary: RFC 8484 DoH packet
        try:
            query_pkt = self.build_dns_query(trimmed)
            resp_bytes = self.resolve_dns_packet(query_pkt)
            if resp_bytes is not None:
                ip = self.extract_first_ip_from_dns_response(resp_bytes)
                if ip is not None:
                    with self._lock:
                        self._host_cache[trimmed] = (ip, now + 600.0)
                    ProxyLogger.d(f"DoH resolved {trimmed} -> {ip}")
                    return ip
        except Exception as exc:
            ProxyLogger.w(f"RFC 8484 query failed for {trimmed}: {exc}")

        # 2. Secondary fallback: DoH JSON API
        for doh_url in self.DOH_SERVERS:
            if "yandex" in doh_url:
                continue
            try:
                if "dns.google" in doh_url:
                    url = f"https://dns.google/resolve?name={trimmed}&type=A"
                else:
                    url = f"{doh_url}?name={trimmed}&type=A"
                r = self._client.get(url, headers={"Accept": "application/dns-json"})
                if r.status_code == 200 and r.text:
                    m = re.search(r'"data"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"', r.text)
                    if m:
                        ip = m.group(1)
                        with self._lock:
                            self._host_cache[trimmed] = (ip, now + 600.0)
                        ProxyLogger.d(f"DoH JSON resolved {trimmed} -> {ip}")
                        return ip
            except Exception:
                continue

        return trimmed

    @staticmethod
    def _query_tcp_dns(query_packet: bytes, server_ip: str) -> Optional[bytes]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(2.5)
            sock.connect((server_ip, 53))
            payload = struct.pack(">H", len(query_packet)) + query_packet
            sock.sendall(payload)

            len_buf = _recv_exact(sock, 2)
            if not len_buf:
                return None
            resp_len = struct.unpack(">H", len_buf)[0]
            if resp_len < 12 or resp_len > 65535:
                return None
            return _recv_exact(sock, resp_len)

    @staticmethod
    def _extract_question_key(query: bytes) -> Optional[str]:
        if len(query) < 13:
            return None
        labels = []
        idx = 12
        while idx < len(query):
            length = query[idx]
            if length == 0:
                idx += 1
                break
            if (length & 0xC0) == 0xC0:
                idx += 2
                break
            end = min(idx + 1 + length, len(query))
            labels.append(query[idx + 1 : end].decode("ascii", errors="ignore"))
            idx += length + 1
        qname = ".".join(labels).lower()
        qtype = 1
        if idx + 2 <= len(query):
            qtype = struct.unpack_from(">H", query, idx)[0]
        return f"{qname}:{qtype}"

    @staticmethod
    def build_dns_query(host: str, qtype: int = 1) -> bytes:
        labels = [lbl for lbl in host.strip(".").split(".") if lbl]
        buf = bytearray()
        buf.extend(b"\x41\x47")  # TxID
        buf.extend(b"\x01\x00")  # Standard query, RD=1
        buf.extend(b"\x00\x01\x00\x00\x00\x00\x00\x00")  # QDCOUNT=1
        for lbl in labels:
            b = lbl.encode("ascii", errors="ignore")[:63]
            buf.append(len(b))
            buf.extend(b)
        buf.append(0)
        buf.extend(struct.pack(">HH", qtype, 1))
        return bytes(buf)

    @staticmethod
    def extract_first_ip_from_dns_response(resp: bytes) -> Optional[str]:
        if len(resp) < 12:
            return None
        an_count = struct.unpack_from(">H", resp, 6)[0]
        if an_count == 0:
            return None

        pos = 12
        while pos < len(resp):
            length = resp[pos]
            if length == 0:
                pos += 5
                break
            if (length & 0xC0) == 0xC0:
                pos += 6
                break
            pos += length + 1

        for _ in range(an_count):
            if pos >= len(resp):
                break
            if (resp[pos] & 0xC0) == 0xC0:
                pos += 2
            else:
                while pos < len(resp) and resp[pos] != 0:
                    pos += resp[pos] + 1
                pos += 1
            if pos + 10 > len(resp):
                break
            rtype = struct.unpack_from(">H", resp, pos)[0]
            rdlength = struct.unpack_from(">H", resp, pos + 8)[0]
            pos += 10
            if rtype == 1 and rdlength == 4 and pos + 4 <= len(resp):
                return ".".join(str(b) for b in resp[pos : pos + 4])
            pos += rdlength
        return None

    @staticmethod
    def build_dns_empty_response(query: bytes) -> bytes:
        tx_id = query[:2]
        flags = b"\x81\x80"
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
        pos = 12
        while pos < len(query) and query[pos] != 0:
            if (query[pos] & 0xC0) == 0xC0:
                pos += 1
                break
            pos += query[pos] + 1
        pos += 5
        question = query[12 : min(pos, len(query))]
        return tx_id + flags + counts + question


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            return None
        chunks.extend(part)
    return bytes(chunks)


SecureDnsResolver = _SecureDnsResolver()
