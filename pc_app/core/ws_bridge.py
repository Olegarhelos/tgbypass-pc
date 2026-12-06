from __future__ import annotations

import asyncio
import base64
import ipaddress
import os
import socket
import ssl
import struct
from typing import Awaitable, Callable, Optional, Tuple

import certifi

from pc_app.core.domain_balancer import DomainBalancer
from pc_app.core.msg_splitter import MsgSplitter
from pc_app.core.mtproto_decryptor import HandshakeResult
from pc_app.core.secure_dns import SecureDnsResolver
from pc_app.logger import ProxyLogger


_XOR_TABLES = tuple(bytes(v ^ k for v in range(256)) for k in range(256))

_SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return data
    n = len(data)
    if n >= 512:
        masked = bytearray(data)
        for offset in range(4):
            masked[offset::4] = masked[offset::4].translate(_XOR_TABLES[mask[offset]])
        return bytes(masked)
    mask_rep = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(mask_rep, "big")).to_bytes(n, "big")


def _build_ws_frame(opcode: int, data: bytes, mask: bool = True) -> bytes:
    length = len(data)
    fb = 0x80 | opcode
    if not mask:
        if length < 126:
            return struct.pack(">BB", fb, length) + data
        if length < 65536:
            return struct.pack(">BBH", fb, 126, length) + data
        return struct.pack(">BBQ", fb, 127, length) + data

    mask_key = os.urandom(4)
    masked = _xor_mask(data, mask_key)
    if length < 126:
        return struct.pack(">BB4s", fb, 0x80 | length, mask_key) + masked
    if length < 65536:
        return struct.pack(">BBH4s", fb, 0x80 | 126, length, mask_key) + masked
    return struct.pack(">BBQ4s", fb, 0x80 | 127, length, mask_key) + masked


def _tune_tcp_socket(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
    except OSError:
        pass


class WsBridgeConnection:
    """Bridges an MTProto client stream over Cloudflare WSS tunneled through ByeDPI."""

    OP_CONT = 0x0
    OP_TEXT = 0x1
    OP_BINARY = 0x2
    OP_CLOSE = 0x8
    OP_PING = 0x9
    OP_PONG = 0xA
    MAX_MESSAGE_LEN = 16 * 1024 * 1024

    def __init__(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        handshake_result: HandshakeResult,
        byedpi_port: int,
        connection_id: int,
        on_fallback_to_direct: Optional[Callable[[], Awaitable[None]]] = None,
        on_closed: Optional[Callable[["WsBridgeConnection"], None]] = None,
    ) -> None:
        self._client_reader = client_reader
        self._client_writer = client_writer
        self._handshake = handshake_result
        self._byedpi_port = byedpi_port
        self._conn_id = connection_id
        self._on_fallback_to_direct = on_fallback_to_direct
        self._on_closed = on_closed

        self._closed = False
        self._ws_reader: Optional[asyncio.StreamReader] = None
        self._ws_writer: Optional[asyncio.StreamWriter] = None
        self._bytes_up = 0
        self._bytes_down = 0
        self._frag = bytearray()

    async def run(self) -> None:
        dc_id = self._handshake.dc_id
        ProxyLogger.i(
            f"[{self._conn_id}] Bridging client to DC{dc_id} (media={self._handshake.is_media})"
        )

        candidates = DomainBalancer.get_candidate_domains(dc_id)[:2]
        opened = False

        for domain in candidates:
            if self._closed or self._client_writer.is_closing():
                break

            host = f"kws{dc_id}.{domain}"
            ProxyLogger.d(f"[{self._conn_id}] Trying WS -> wss://{host}/apiws")
            try:
                ws_reader, ws_writer = await self._open_ws_via_byedpi(host)
                self._ws_reader = ws_reader
                self._ws_writer = ws_writer
                DomainBalancer.mark_domain_success(dc_id, domain)
                ProxyLogger.i(
                    f"[{self._conn_id}] WebSocket connected to DC{dc_id} via {domain} (HTTP 101)"
                )

                relay_init = self._handshake.relay_init
                ws_writer.write(_build_ws_frame(self.OP_BINARY, relay_init, mask=True))
                await ws_writer.drain()
                self._bytes_up += len(relay_init)
                ProxyLogger.d(
                    f"[{self._conn_id}] Sent MTProto relay handshake ({len(relay_init)} bytes)"
                )
                opened = True
                break
            except Exception as exc:
                ProxyLogger.d(f"[{self._conn_id}] Connect failed to {domain}: {exc}")
                DomainBalancer.mark_domain_failure(dc_id, domain)

        if not opened or self._ws_reader is None or self._ws_writer is None:
            if (
                not self._closed
                and self._on_fallback_to_direct is not None
                and not self._client_writer.is_closing()
            ):
                ProxyLogger.w(
                    f"[{self._conn_id}] All WebSocket endpoints failed for DC{dc_id}, "
                    "falling back to direct ByeDPI TCP"
                )
                if self._on_closed:
                    self._on_closed(self)
                await self._on_fallback_to_direct()
                return

            ProxyLogger.e(f"[{self._conn_id}] All WebSocket endpoints failed for DC{dc_id}")
            await self.close()
            return

        _tune_tcp_socket(self._client_writer)

        try:
            task_up = asyncio.create_task(self._pump_client_to_ws())
            task_down = asyncio.create_task(self._pump_ws_to_client())
            done, pending = await asyncio.wait(
                {task_up, task_down}, return_when=asyncio.FIRST_COMPLETED
            )
            for t in pending:
                t.cancel()
            for t in pending:
                try:
                    await t
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
            for t in done:
                try:
                    await t
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
        finally:
            await self.close()

    async def _open_ws_via_byedpi(
        self, host: str
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        resolved_ip = await asyncio.to_thread(SecureDnsResolver.resolve_host, host)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", self._byedpi_port),
            timeout=3.5,
        )
        try:
            _tune_tcp_socket(writer)

            # 1. SOCKS5 NO_AUTH handshake with ByeDPI
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            greeting = await asyncio.wait_for(reader.readexactly(2), timeout=3.5)
            if greeting[0] != 5 or greeting[1] != 0:
                raise ConnectionError(f"ByeDPI rejected SOCKS5 greeting: {greeting!r}")

            # 2. SOCKS5 CONNECT to resolved_ip:443
            req = bytearray(b"\x05\x01\x00")
            try:
                ip_obj = ipaddress.ip_address(resolved_ip)
                if ip_obj.version == 4:
                    req.append(1)
                    req.extend(ip_obj.packed)
                else:
                    req.append(4)
                    req.extend(ip_obj.packed)
            except ValueError:
                hb = resolved_ip.encode("ascii", errors="ignore")
                req.append(3)
                req.append(len(hb))
                req.extend(hb)
            req.extend(struct.pack(">H", 443))

            writer.write(bytes(req))
            await writer.drain()

            rep_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=3.5)
            if rep_hdr[1] != 0:
                raise ConnectionError(f"ByeDPI SOCKS5 connect error: {rep_hdr[1]}")
            atyp = rep_hdr[3]
            if atyp == 1:
                await asyncio.wait_for(reader.readexactly(6), timeout=3.5)
            elif atyp == 4:
                await asyncio.wait_for(reader.readexactly(18), timeout=3.5)
            elif atyp == 3:
                dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=3.5))[0]
                await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=3.5)
            else:
                raise ConnectionError(f"Unsupported ATYP in ByeDPI reply: {atyp}")

            # 3. TLS handshake through ByeDPI tunnel (ByeDPI fragments ClientHello)
            await asyncio.wait_for(
                writer.start_tls(_SSL_CONTEXT, server_hostname=host),
                timeout=3.5,
            )

            # 4. HTTP/1.1 WebSocket Upgrade
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            http_req = (
                f"GET /apiws HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Protocol: binary\r\n"
                f"Origin: https://web.telegram.org\r\n"
                f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
                f"\r\n"
            ).encode("ascii")

            writer.write(http_req)
            await writer.drain()

            lines = []
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=3.5)
                if line in (b"\r\n", b"\n", b""):
                    break
                lines.append(line.decode("utf-8", errors="replace").strip())

            if not lines:
                raise ConnectionError("Empty HTTP response from Cloudflare WS")
            parts = lines[0].split(" ", 2)
            status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            if status != 101:
                raise ConnectionError(f"Unexpected WS status: {lines[0]}")

            return reader, writer
        except BaseException:
            try:
                writer.close()
            except Exception:
                pass
            raise

    async def _pump_client_to_ws(self) -> None:
        crypto = self._handshake.crypto_ctx
        splitter = MsgSplitter(self._handshake.protocol_tag)
        ws_writer = self._ws_writer
        assert ws_writer is not None

        while not self._closed:
            chunk = await self._client_reader.read(32768)
            if not chunk:
                ProxyLogger.d(f"[{self._conn_id}] Client closed TCP stream (EOF)")
                for tail in splitter.flush():
                    ws_writer.write(_build_ws_frame(self.OP_BINARY, tail, mask=True))
                    self._bytes_up += len(tail)
                await ws_writer.drain()
                break

            plain = crypto.clt_dec.update(chunk)
            reenc = crypto.tg_enc.update(plain)
            parts = splitter.split(reenc, plain)
            for part in parts:
                ws_writer.write(_build_ws_frame(self.OP_BINARY, part, mask=True))
                self._bytes_up += len(part)
            await ws_writer.drain()

    async def _pump_ws_to_client(self) -> None:
        crypto = self._handshake.crypto_ctx
        ws_reader = self._ws_reader
        ws_writer = self._ws_writer
        assert ws_reader is not None and ws_writer is not None

        while not self._closed:
            payload = await self._recv_ws_message(ws_reader, ws_writer)
            if payload is None:
                break
            plain = crypto.tg_dec.update(payload)
            client_enc = crypto.clt_enc.update(plain)
            self._bytes_down += len(client_enc)
            if not self._client_writer.is_closing():
                self._client_writer.write(client_enc)
                await self._client_writer.drain()

    async def _recv_ws_message(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> Optional[bytes]:
        while not self._closed:
            hdr = await reader.readexactly(2)
            fin = bool(hdr[0] & 0x80)
            opcode = hdr[0] & 0x0F
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack(">H", await reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", await reader.readexactly(8))[0]
            if length > self.MAX_MESSAGE_LEN:
                raise ConnectionError(f"WS frame too large: {length}")

            if hdr[1] & 0x80:
                mask_key = await reader.readexactly(4)
                raw_payload = await reader.readexactly(length)
                payload = _xor_mask(raw_payload, mask_key)
            else:
                payload = await reader.readexactly(length)

            if opcode == self.OP_CLOSE:
                try:
                    writer.write(_build_ws_frame(self.OP_CLOSE, payload[:2], mask=True))
                    await writer.drain()
                except Exception:
                    pass
                return None

            if opcode == self.OP_PING:
                try:
                    writer.write(_build_ws_frame(self.OP_PONG, payload, mask=True))
                    await writer.drain()
                except Exception:
                    pass
                continue

            if opcode == self.OP_PONG:
                continue

            if opcode in (self.OP_CONT, self.OP_TEXT, self.OP_BINARY):
                if fin and not self._frag:
                    return payload
                self._frag.extend(payload)
                if len(self._frag) > self.MAX_MESSAGE_LEN:
                    raise ConnectionError(f"WS fragmented message too large: {len(self._frag)}")
                if fin:
                    msg = bytes(self._frag)
                    self._frag.clear()
                    return msg
                continue

        return None

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        ProxyLogger.i(
            f"[{self._conn_id}] Connection closed. Total up: {self._bytes_up} B, "
            f"down: {self._bytes_down} B"
        )
        if self._ws_writer is not None:
            try:
                if not self._ws_writer.is_closing():
                    self._ws_writer.write(_build_ws_frame(self.OP_CLOSE, b"", mask=True))
                    self._ws_writer.close()
            except Exception:
                pass
        try:
            if not self._client_writer.is_closing():
                self._client_writer.close()
        except Exception:
            pass
        if self._on_closed:
            self._on_closed(self)
