from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import struct
import threading
from typing import Callable, Optional, Set, Tuple

from pc_app.core.mtproto_decryptor import MtProtoDecryptor
from pc_app.core.secure_dns import SecureDnsResolver
from pc_app.core.ws_bridge import WsBridgeConnection, _tune_tcp_socket
from pc_app.logger import ProxyLogger


_SIO_UDP_CONNRESET = 0x9800000C

_RU_SUFFIXES = (".ru", ".xn--p1ai", ".su", ".by")
_RU_SPECIAL_DOMAINS = (
    "vk.com",
    "vk.me",
    "vkvideo.ru",
    "ok.ru",
    "sberbank.ru",
    "online.sberbank.ru",
    "tbank.ru",
    "tinkoff.ru",
    "gosuslugi.ru",
    "vtb.ru",
    "alfabank.ru",
    "yandex.ru",
    "ya.ru",
    "ozon.ru",
    "wildberries.ru",
    "kinopoisk.ru",
    "nalog.gov.ru",
    "mos.ru",
    "mail.ru",
    "rambler.ru",
    "avito.ru",
    "rutube.ru",
)


def is_ru_bypass_host(hostname: Optional[str]) -> bool:
    if not hostname:
        return False
    h = hostname.strip().lower().rstrip(".")
    if not h:
        return False
    for suf in _RU_SUFFIXES:
        if h.endswith(suf):
            return True
    for dom in _RU_SPECIAL_DOMAINS:
        if h == dom or h.endswith("." + dom):
            return True
    return False


def extract_tls_sni(data: bytes) -> Optional[str]:
    """Extract SNI hostname from a TLS ClientHello packet if present."""
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        record_len = struct.unpack_from(">H", data, 3)[0]
        if len(data) < 5 + 4:
            return None
        pos = 5
        if data[pos] != 0x01:  # HandshakeType = ClientHello
            return None
        pos += 4  # type(1) + length(3)
        if pos + 2 + 32 + 1 > len(data):
            return None
        pos += 2 + 32  # client_version(2) + random(32)
        sess_len = data[pos]
        pos += 1 + sess_len
        if pos + 2 > len(data):
            return None
        cs_len = struct.unpack_from(">H", data, pos)[0]
        pos += 2 + cs_len
        if pos + 1 > len(data):
            return None
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data):
            return None
        ext_total_len = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        end = min(len(data), pos + ext_total_len, 5 + record_len)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack_from(">HH", data, pos)
            pos += 4
            if pos + ext_len > end:
                break
            if ext_type == 0x0000:  # server_name
                if ext_len < 2:
                    return None
                list_len = struct.unpack_from(">H", data, pos)[0]
                p2 = pos + 2
                l_end = min(pos + 2 + list_len, pos + ext_len)
                while p2 + 3 <= l_end:
                    name_type = data[p2]
                    name_len = struct.unpack_from(">H", data, p2 + 1)[0]
                    p2 += 3
                    if p2 + name_len <= l_end and name_type == 0:
                        return data[p2 : p2 + name_len].decode("ascii", errors="ignore")
                    p2 += name_len
                return None
            pos += ext_len
    except Exception:
        return None
    return None


def extract_http_host(data: bytes) -> Optional[str]:
    try:
        head = data[:4096].decode("latin-1", errors="ignore")
        m = re.search(r"(?im)^Host:\s*([^\r\n:]+)", head)
        if m:
            return m.group(1).strip()
    except Exception:
        pass
    return None


def _encode_socks5_addr(host: str) -> bytes:
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.version == 4:
            return b"\x01" + ip_obj.packed
        return b"\x04" + ip_obj.packed
    except ValueError:
        hb = host.encode("latin-1", errors="ignore")[:255]
        return bytes([3, len(hb)]) + hb


def _parse_socks5_udp_packet(
    data: bytes,
) -> Optional[Tuple[int, bytes, str, int, bytes]]:
    """Parse SOCKS5 UDP packet -> (atyp, dst_addr_bytes, dst_host, dst_port, payload)."""
    if len(data) < 10:
        return None
    if data[2] != 0:  # FRAG != 0 not supported
        return None
    atyp = data[3]
    offset = 4
    if atyp == 1:
        if len(data) < offset + 4 + 2:
            return None
        addr_bytes = data[offset : offset + 4]
        dst_host = socket.inet_ntop(socket.AF_INET, addr_bytes)
        offset += 4
    elif atyp == 3:
        dlen = data[offset]
        offset += 1
        if len(data) < offset + dlen + 2:
            return None
        addr_bytes = data[offset : offset + dlen]
        dst_host = addr_bytes.decode("latin-1", errors="ignore")
        offset += dlen
    elif atyp == 4:
        if len(data) < offset + 16 + 2:
            return None
        addr_bytes = data[offset : offset + 16]
        dst_host = socket.inet_ntop(socket.AF_INET6, addr_bytes)
        offset += 16
    else:
        return None

    dst_port = struct.unpack_from(">H", data, offset)[0]
    offset += 2
    payload = data[offset:]
    if not payload:
        return None
    return atyp, addr_bytes, dst_host, dst_port, payload


def _wrap_socks5_udp(atyp: int, addr_bytes: bytes, port: int, payload: bytes) -> bytes:
    hdr = bytearray(b"\x00\x00\x00")
    hdr.append(atyp)
    if atyp == 3:
        hdr.append(len(addr_bytes))
    hdr.extend(addr_bytes)
    hdr.extend(struct.pack(">H", port))
    hdr.extend(payload)
    return bytes(hdr)


def build_quic_version_negotiation(payload: bytes) -> Optional[bytes]:
    """Build RFC 9000 Section 17.2.1 Version Negotiation packet with GREASE 0x0A1A2A3A."""
    if len(payload) < 7:
        return None
    first_byte = payload[0]
    if (first_byte & 0x80) == 0:  # Not a QUIC Long Header
        return None
    dcil = payload[5]
    if len(payload) < 7 + dcil:
        return None
    dcid = payload[6 : 6 + dcil]
    scil_offset = 6 + dcil
    scil = payload[scil_offset]
    if len(payload) < scil_offset + 1 + scil:
        return None
    scid = payload[scil_offset + 1 : scil_offset + 1 + scil]

    vn = bytearray()
    vn.append(0xC0)  # Header Form=1, Fixed Bit=1
    vn.extend(b"\x00\x00\x00\x00")  # Version 0x00000000 = Version Negotiation
    vn.append(scil)
    vn.extend(scid)
    vn.append(dcil)
    vn.extend(dcid)
    vn.extend(b"\x0a\x1a\x2a\x3a")  # Unsupported GREASE version
    return bytes(vn)


class _UdpRelayProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        conn_id: int,
        ciadpi_udp_port: Optional[int],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        self._conn_id = conn_id
        self._ciadpi_udp_port = ciadpi_udp_port
        self._loop = loop
        self.transport: Optional[asyncio.DatagramTransport] = None
        self._client_ep: Optional[Tuple[str, int]] = None
        self._closed = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self._closed or self.transport is None:
            return

        # Upstream response from ciadpi UDP relay -> forward back to client
        if self._ciadpi_udp_port is not None and addr[0] == "127.0.0.1" and addr[1] == self._ciadpi_udp_port:
            if self._client_ep is not None:
                self.transport.sendto(data, self._client_ep)
            return

        # Packet from client
        self._client_ep = addr
        parsed = _parse_socks5_udp_packet(data)
        if parsed is None:
            return
        atyp, addr_bytes, dst_host, dst_port, payload = parsed

        # 1. QUIC / HTTP3 Fast-Reject on UDP port 443
        if dst_port == 443:
            vn = build_quic_version_negotiation(payload)
            if vn is not None:
                resp = _wrap_socks5_udp(atyp, addr_bytes, dst_port, vn)
                self.transport.sendto(resp, addr)
                ProxyLogger.d(
                    f"[{self._conn_id}] Fast-rejected QUIC Initial for {dst_host}:443 (RFC 9000 VN)"
                )
            return

        # 2. Secure DNS on UDP port 53
        if dst_port == 53:
            self._loop.create_task(
                self._handle_dns_query(atyp, addr_bytes, dst_port, payload, addr)
            )
            return

        # 3. Other UDP (Discord Voice WebRTC / Telegram Voice) -> forward to ciadpi
        if self._ciadpi_udp_port is not None:
            self.transport.sendto(data, ("127.0.0.1", self._ciadpi_udp_port))

    async def _handle_dns_query(
        self,
        atyp: int,
        addr_bytes: bytes,
        dst_port: int,
        payload: bytes,
        client_ep: Tuple[str, int],
    ) -> None:
        try:
            dns_resp = await asyncio.to_thread(SecureDnsResolver.resolve_dns_packet, payload)
            if dns_resp is not None and not self._closed and self.transport is not None:
                resp = _wrap_socks5_udp(atyp, addr_bytes, dst_port, dns_resp)
                self.transport.sendto(resp, client_ep)
                ProxyLogger.d(
                    f"[{self._conn_id}] Secure DNS answered query (len: {len(dns_resp)})"
                )
        except Exception as exc:
            ProxyLogger.w(f"[{self._conn_id}] Secure DNS resolution error: {exc}")

    def close(self) -> None:
        self._closed = True
        if self.transport is not None:
            try:
                self.transport.close()
            except Exception:
                pass


class MasterSocks5Server:
    """Master SOCKS5 Server (127.0.0.1:1080) with Triple Router: Telegram WS, ByeDPI, QUIC/DoH."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 1080,
        byedpi_port: int = 1081,
        bypass_ru: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.byedpi_port = byedpi_port
        self._bypass_ru = bypass_ru

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._running = False
        self._conn_counter = 0
        self._active_bridges: Set[WsBridgeConnection] = set()
        self._active_udp_cleanups: Set[Callable[[], None]] = set()
        self._ready_event = threading.Event()
        self._start_error: Optional[BaseException] = None

    @property
    def running(self) -> bool:
        return self._running

    def set_bypass_ru(self, enabled: bool) -> None:
        self._bypass_ru = enabled

    def start(self) -> None:
        if self._running:
            ProxyLogger.w("Master SOCKS5 server already running")
            return

        self._ready_event.clear()
        self._start_error = None
        self._running = True
        self._thread = threading.Thread(
            target=self._run_loop, name="Socks5-AsyncLoop", daemon=True
        )
        self._thread.start()
        self._ready_event.wait(timeout=5.0)
        if self._start_error is not None:
            self._running = False
            raise self._start_error

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._start_server())
            self._ready_event.set()
            loop.run_forever()
        except BaseException as exc:
            self._start_error = exc
            self._ready_event.set()
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()
            self._loop = None
            self._running = False
            ProxyLogger.i("Master SOCKS5 server stopped")

    async def _start_server(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            backlog=1024,
            reuse_address=True,
        )
        ProxyLogger.i(
            f"Master SOCKS5 server started on {self.host}:{self.port} "
            f"(ByeDPI bridge: 127.0.0.1:{self.byedpi_port})"
        )

    def stop(self) -> None:
        if not self._running and self._loop is None:
            return
        self._running = False
        ProxyLogger.i("Stopping Master SOCKS5 server...")

        loop = self._loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(lambda: asyncio.create_task(self._shutdown_async()))
            if self._thread is not None and self._thread.is_alive():
                self._thread.join(timeout=3.0)

    async def _shutdown_async(self) -> None:
        if self._server is not None:
            try:
                self._server.close()
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

        for bridge in list(self._active_bridges):
            try:
                await bridge.close()
            except Exception:
                pass
        self._active_bridges.clear()

        for cleanup in list(self._active_udp_cleanups):
            try:
                cleanup()
            except Exception:
                pass
        self._active_udp_cleanups.clear()

        if self._loop is not None:
            self._loop.stop()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._conn_counter += 1
        conn_id = self._conn_counter
        _tune_tcp_socket(writer)

        try:
            # 1. SOCKS5 Method Negotiation
            ver_n = await asyncio.wait_for(reader.readexactly(2), timeout=15.0)
            if ver_n[0] != 5:
                writer.close()
                return
            nmethods = ver_n[1]
            methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=15.0)
            if 0x00 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                writer.close()
                return
            writer.write(b"\x05\x00")
            await writer.drain()

            # 2. SOCKS5 Request Header
            req_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=15.0)
            req_ver, cmd, _, atyp = req_hdr
            if req_ver != 5:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            # Parse destination address & port (required for both CONNECT and UDP ASSOCIATE!)
            dst_host, dst_port = await self._read_socks5_target(reader, atyp)
            if dst_host is None:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            if cmd == 3:  # UDP ASSOCIATE
                await self._handle_udp_associate(reader, writer, conn_id)
                return

            if cmd != 1:  # Only CONNECT supported
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            # --- TELEGRAM PATH ---
            if MtProtoDecryptor.is_telegram_host(dst_host):
                writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()

                handshake = await asyncio.wait_for(
                    reader.readexactly(MtProtoDecryptor.HANDSHAKE_LEN), timeout=15.0
                )
                hs_res = MtProtoDecryptor.parse_handshake(handshake, dst_host)
                if hs_res is None:
                    await self._handle_byedpi_tcp(
                        reader, writer, dst_host, dst_port, handshake, conn_id
                    )
                    return

                async def start_ws_bridge() -> None:
                    bridge = WsBridgeConnection(
                        client_reader=reader,
                        client_writer=writer,
                        handshake_result=hs_res,
                        byedpi_port=self.byedpi_port,
                        connection_id=conn_id,
                        on_fallback_to_direct=lambda: self._handle_byedpi_tcp(
                            reader, writer, dst_host, dst_port, handshake, conn_id
                        ),
                        on_closed=lambda b: self._active_bridges.discard(b),
                    )
                    self._active_bridges.add(bridge)
                    await bridge.run()

                ProxyLogger.i(
                    f"[{conn_id}] Telegram MTProto detected ({dst_host}:{dst_port}, media={hs_res.is_media}) "
                    f"-> Cloudflare WS DC{hs_res.dc_id}"
                )
                await start_ws_bridge()
                return

            # --- NON-TELEGRAM PATH (YouTube, Discord, Browsers, etc.) ---
            await self._handle_non_telegram(
                reader, writer, dst_host, dst_port, conn_id
            )

        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            try:
                writer.close()
            except Exception:
                pass
        except asyncio.TimeoutError:
            ProxyLogger.d(f"[{conn_id}] SOCKS5 handshake timed out")
            try:
                writer.close()
            except Exception:
                pass
        except Exception as exc:
            ProxyLogger.e(f"[{conn_id}] Error handling client", exc)
            try:
                writer.close()
            except Exception:
                pass

    @staticmethod
    async def _read_socks5_target(
        reader: asyncio.StreamReader, atyp: int
    ) -> Tuple[Optional[str], int]:
        if atyp == 1:
            ip_bytes = await asyncio.wait_for(reader.readexactly(4), timeout=15.0)
            host = socket.inet_ntop(socket.AF_INET, ip_bytes)
        elif atyp == 3:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=15.0))[0]
            dbytes = await asyncio.wait_for(reader.readexactly(dlen), timeout=15.0)
            host = dbytes.decode("latin-1", errors="ignore")
        elif atyp == 4:
            ip6_bytes = await asyncio.wait_for(reader.readexactly(16), timeout=15.0)
            host = socket.inet_ntop(socket.AF_INET6, ip6_bytes)
        else:
            return None, 0
        port = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), timeout=15.0))[0]
        return host, port

    async def _handle_tcp_dns(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        conn_id: int,
    ) -> None:
        try:
            client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            while self._running:
                try:
                    len_bytes = await asyncio.wait_for(client_reader.readexactly(2), timeout=5.0)
                except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                    break
                qlen = struct.unpack(">H", len_bytes)[0]
                if qlen < 12 or qlen > 65535:
                    break
                query = await asyncio.wait_for(client_reader.readexactly(qlen), timeout=5.0)
                resp = await asyncio.to_thread(SecureDnsResolver.resolve_dns_packet, query)
                if resp is None:
                    break
                client_writer.write(struct.pack(">H", len(resp)) + resp)
                await client_writer.drain()
                ProxyLogger.d(f"[{conn_id}] Secure TCP DNS answered query (len: {len(resp)})")
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            ProxyLogger.d(f"[{conn_id}] Secure TCP DNS error: {exc}")
        finally:
            try:
                client_writer.close()
            except Exception:
                pass

    async def _handle_non_telegram(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        dst_host: str,
        dst_port: int,
        conn_id: int,
    ) -> None:
        if dst_port == 53:
            await self._handle_tcp_dns(client_reader, client_writer, conn_id)
            return

        is_ip = SecureDnsResolver.is_ip_address(dst_host)
        if not is_ip and self._bypass_ru and is_ru_bypass_host(dst_host):
            # Domain explicitly in RU list -> direct TCP bypass
            target_host = await asyncio.to_thread(SecureDnsResolver.resolve_host, dst_host)
            client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            ProxyLogger.d(f"[{conn_id}] RU direct bypass -> {dst_host} ({target_host}):{dst_port}")
            await self._handle_direct_tcp(
                client_reader, client_writer, target_host, dst_port, b"", conn_id
            )
            return

        target_host = (
            dst_host
            if is_ip
            else await asyncio.to_thread(SecureDnsResolver.resolve_host, dst_host)
        )

        # Bypass loopback / private LAN addresses directly without DPI fragmentation
        try:
            ip_obj = ipaddress.ip_address(target_host)
            if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
                client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                ProxyLogger.d(f"[{conn_id}] LAN/loopback direct bypass -> {target_host}:{dst_port}")
                await self._handle_direct_tcp(
                    client_reader, client_writer, target_host, dst_port, b"", conn_id
                )
                return
        except ValueError:
            pass

        # When RU bypass is active on ports 80/443 and destination came as IP (like from ProxiFyre),
        # inspect initial ClientHello SNI / HTTP Host so .ru & bank domains go direct!
        if self._bypass_ru and dst_port in (80, 443):
            client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()

            initial_data = b""
            try:
                initial_data = await asyncio.wait_for(client_reader.read(16384), timeout=2.0)
                if not initial_data:
                    client_writer.close()
                    return
            except asyncio.TimeoutError:
                initial_data = b""

            sniffed_host = (
                extract_tls_sni(initial_data)
                if dst_port == 443
                else extract_http_host(initial_data)
            )
            if sniffed_host and is_ru_bypass_host(sniffed_host):
                ProxyLogger.d(
                    f"[{conn_id}] RU/Bank direct bypass ({sniffed_host}) -> {target_host}:{dst_port}"
                )
                await self._handle_direct_tcp(
                    client_reader, client_writer, target_host, dst_port, initial_data, conn_id
                )
                return

            ProxyLogger.d(
                f"[{conn_id}] Non-Telegram active ({sniffed_host or dst_host}) -> "
                f"{target_host}:{dst_port} via ByeDPI"
            )
            await self._handle_byedpi_tcp(
                client_reader, client_writer, target_host, dst_port, initial_data, conn_id
            )
            return

        # Standard transparent splice to ByeDPI (safe for server-speaks-first protocols)
        bye_writer: Optional[asyncio.StreamWriter] = None
        try:
            bye_reader, bye_writer = await self._connect_byedpi_socks5(target_host, dst_port)
            client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            ProxyLogger.d(
                f"[{conn_id}] Non-Telegram active -> {dst_host} ({target_host}):{dst_port} via ByeDPI"
            )
            await self._splice_bidirectional(
                client_reader, client_writer, bye_reader, bye_writer, conn_id, "ByeDPI"
            )
        except Exception as exc:
            ProxyLogger.w(f"[{conn_id}] Non-Telegram proxy failed for {dst_host}: {exc}")
        finally:
            if bye_writer is not None:
                try:
                    bye_writer.close()
                except Exception:
                    pass
            try:
                client_writer.close()
            except Exception:
                pass

    async def _connect_byedpi_socks5(
        self, dst_host: str, dst_port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", self.byedpi_port),
            timeout=3.0,
        )
        try:
            _tune_tcp_socket(writer)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            ver_m = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
            if ver_m[0] != 5 or ver_m[1] != 0:
                raise ConnectionError(f"ByeDPI rejected handshake: {ver_m!r}")

            req = bytearray(b"\x05\x01\x00")
            req.extend(_encode_socks5_addr(dst_host))
            req.extend(struct.pack(">H", dst_port))
            writer.write(bytes(req))
            await writer.drain()

            rep = await asyncio.wait_for(reader.readexactly(4), timeout=2.5)
            atyp = rep[3]
            if atyp == 1:
                await asyncio.wait_for(reader.readexactly(6), timeout=3.0)
            elif atyp == 4:
                await asyncio.wait_for(reader.readexactly(18), timeout=3.0)
            elif atyp == 3:
                dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=3.0))[0]
                await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=3.0)

            if rep[1] != 0:
                raise ConnectionError(f"ByeDPI SOCKS5 connect error code: {rep[1]}")
            return reader, writer
        except BaseException:
            try:
                writer.close()
            except Exception:
                pass
            raise

    async def _handle_byedpi_tcp(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        dst_host: str,
        dst_port: int,
        initial_data: bytes,
        conn_id: int,
        fallback_to_ws: Optional[Callable[[], Awaitable[None]]] = None,
    ) -> None:
        bye_writer: Optional[asyncio.StreamWriter] = None
        try:
            bye_reader, bye_writer = await self._connect_byedpi_socks5(dst_host, dst_port)
            if initial_data:
                bye_writer.write(initial_data)
                await bye_writer.drain()
            await self._splice_bidirectional(
                client_reader, client_writer, bye_reader, bye_writer, conn_id, "ByeDpiTcp"
            )
        except Exception as exc:
            if fallback_to_ws is not None and not client_writer.is_closing():
                ProxyLogger.w(
                    f"[{conn_id}] ByeDPI unavailable ({exc}), falling back to WebSocket bridge"
                )
                await fallback_to_ws()
                return
            ProxyLogger.w(
                f"[{conn_id}] ByeDPI unavailable ({exc}), falling back to direct TCP {dst_host}:{dst_port}"
            )
            await self._handle_direct_tcp(
                client_reader, client_writer, dst_host, dst_port, initial_data, conn_id
            )
        finally:
            if bye_writer is not None:
                try:
                    bye_writer.close()
                except Exception:
                    pass
            try:
                client_writer.close()
            except Exception:
                pass

    async def _handle_direct_tcp(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        dst_host: str,
        dst_port: int,
        initial_data: bytes,
        conn_id: int,
    ) -> None:
        target_writer: Optional[asyncio.StreamWriter] = None
        try:
            target_reader, target_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_host, dst_port), timeout=3.0
            )
            _tune_tcp_socket(target_writer)
            if initial_data:
                target_writer.write(initial_data)
                await target_writer.drain()
            await self._splice_bidirectional(
                client_reader, client_writer, target_reader, target_writer, conn_id, "DirectTcp"
            )
        except Exception as exc:
            ProxyLogger.w(f"[{conn_id}] Direct TCP failed for {dst_host}:{dst_port}: {exc}")
        finally:
            if target_writer is not None:
                try:
                    target_writer.close()
                except Exception:
                    pass
            try:
                client_writer.close()
            except Exception:
                pass

    async def _splice_bidirectional(
        self,
        r_a: asyncio.StreamReader,
        w_a: asyncio.StreamWriter,
        r_b: asyncio.StreamReader,
        w_b: asyncio.StreamWriter,
        conn_id: int,
        tag: str,
    ) -> None:
        up_bytes = 0
        down_bytes = 0

        async def copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_up: bool) -> None:
            nonlocal up_bytes, down_bytes
            try:
                while True:
                    buf = await src.read(65536)
                    if not buf:
                        break
                    if is_up:
                        up_bytes += len(buf)
                    else:
                        down_bytes += len(buf)
                    dst.write(buf)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass

        t1 = asyncio.create_task(copy(r_a, w_b, True))
        t2 = asyncio.create_task(copy(r_b, w_a, False))
        await asyncio.gather(t1, t2, return_exceptions=True)

        if up_bytes > 0 or down_bytes > 0:
            ProxyLogger.d(
                f"[{conn_id}] [{tag}] stream closed (up: {up_bytes} B, down: {down_bytes} B)"
            )

    async def _handle_udp_associate(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        conn_id: int,
    ) -> None:
        bye_writer: Optional[asyncio.StreamWriter] = None
        ciadpi_udp_port: Optional[int] = None

        # 1. Try establishing upstream UDP ASSOCIATE with ByeDPI (non-fatal if unavailable)
        try:
            bye_reader, bye_writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", self.byedpi_port), timeout=3.0
            )
            bye_writer.write(b"\x05\x01\x00")
            await bye_writer.drain()
            vm = await asyncio.wait_for(bye_reader.readexactly(2), timeout=3.0)
            if vm[0] == 5 and vm[1] == 0:
                bye_writer.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                await bye_writer.drain()
                rep = await asyncio.wait_for(bye_reader.readexactly(4), timeout=3.0)
                atyp = rep[3]
                if atyp == 1:
                    await bye_reader.readexactly(4)
                elif atyp == 3:
                    dlen = (await bye_reader.readexactly(1))[0]
                    await bye_reader.readexactly(dlen)
                elif atyp == 4:
                    await bye_reader.readexactly(16)
                port_bytes = await asyncio.wait_for(bye_reader.readexactly(2), timeout=3.0)
                if rep[1] == 0:
                    ciadpi_udp_port = struct.unpack(">H", port_bytes)[0]
        except Exception as exc:
            ProxyLogger.w(f"[{conn_id}] ByeDPI UDP ASSOCIATE skipped ({exc}), using QUIC/DoH only")
            if bye_writer is not None:
                try:
                    bye_writer.close()
                except Exception:
                    pass
                bye_writer = None

        # 2. Bind local UDP relay socket with SIO_UDP_CONNRESET disabled on Windows
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            try:
                udp_sock.ioctl(_SIO_UDP_CONNRESET, False)
            except Exception:
                pass
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
            udp_sock.bind((self.host, 0))
            udp_sock.setblocking(False)
            bound_port = udp_sock.getsockname()[1]
        except Exception as exc:
            udp_sock.close()
            if bye_writer is not None:
                bye_writer.close()
            ProxyLogger.e(f"[{conn_id}] Failed to bind UDP relay", exc)
            client_writer.close()
            return

        loop = asyncio.get_running_loop()
        protocol = _UdpRelayProtocol(conn_id, ciadpi_udp_port, loop)
        transport, _ = await loop.create_datagram_endpoint(lambda: protocol, sock=udp_sock)

        def cleanup() -> None:
            protocol.close()
            if bye_writer is not None:
                try:
                    bye_writer.close()
                except Exception:
                    pass
            try:
                client_writer.close()
            except Exception:
                pass

        self._active_udp_cleanups.add(cleanup)
        ProxyLogger.i(
            f"[{conn_id}] SOCKS5 UDP Relay active on {self.host}:{bound_port} "
            f"(ciadpi upstream UDP port: {ciadpi_udp_port})"
        )

        try:
            resp = b"\x05\x00\x00\x01" + socket.inet_aton(self.host) + struct.pack(">H", bound_port)
            client_writer.write(resp)
            await client_writer.drain()

            # Keep UDP association alive while TCP control connection remains open
            while self._running:
                chunk = await client_reader.read(512)
                if not chunk:
                    break
        except Exception:
            pass
        finally:
            self._active_udp_cleanups.discard(cleanup)
            cleanup()
            ProxyLogger.d(f"[{conn_id}] SOCKS5 UDP ASSOCIATE cleaned up")
