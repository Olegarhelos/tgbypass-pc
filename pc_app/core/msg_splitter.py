from __future__ import annotations

import struct
from typing import List, Optional

from pc_app.core.mtproto_decryptor import (
    PROTO_TAG_ABRIDGED,
    PROTO_TAG_INTERMEDIATE,
    PROTO_TAG_SECURE,
)


class MsgSplitter:
    """Frames MTProto TCP stream (Abridged/Intermediate/Secure) into WebSocket packets."""

    def __init__(self, proto_tag: int) -> None:
        self._proto_tag = proto_tag
        self._cipher_buf = bytearray()
        self._plain_buf = bytearray()
        self._disabled = False

    def split(self, chunk: bytes, plain: bytes) -> List[bytes]:
        if not chunk:
            return []
        if self._disabled:
            return [chunk]

        self._cipher_buf.extend(chunk)
        self._plain_buf.extend(plain)

        parts: List[bytes] = []
        offset = 0
        buf_len = len(self._cipher_buf)

        while offset < buf_len:
            avail = buf_len - offset
            packet_len = self._next_packet_len(offset, avail)
            if packet_len is None:
                break
            if packet_len <= 0:
                parts.append(bytes(self._cipher_buf[offset:]))
                offset = buf_len
                self._disabled = True
                break
            parts.append(bytes(self._cipher_buf[offset : offset + packet_len]))
            offset += packet_len

        if offset > 0:
            del self._cipher_buf[:offset]
            del self._plain_buf[:offset]

        return parts

    def flush(self) -> List[bytes]:
        if not self._cipher_buf:
            return []
        tail = bytes(self._cipher_buf)
        self._cipher_buf.clear()
        self._plain_buf.clear()
        return [tail]

    def _next_packet_len(self, offset: int, avail: int) -> Optional[int]:
        if avail <= 0:
            return None
        if self._proto_tag == PROTO_TAG_ABRIDGED:
            return self._next_abridged_len(offset, avail)
        if self._proto_tag in (PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE):
            return self._next_intermediate_len(offset, avail)
        return self._next_intermediate_len(offset, avail)

    def _next_abridged_len(self, offset: int, avail: int) -> Optional[int]:
        first = self._plain_buf[offset]
        if first in (0x7F, 0xFF):
            if avail < 4:
                return None
            b1 = self._plain_buf[offset + 1]
            b2 = self._plain_buf[offset + 2]
            b3 = self._plain_buf[offset + 3]
            payload_len = (b1 | (b2 << 8) | (b3 << 16)) * 4
            header_len = 4
        else:
            payload_len = (first & 0x7F) * 4
            header_len = 1

        if payload_len <= 0:
            return 0
        packet_len = header_len + payload_len
        if avail < packet_len:
            return None
        return packet_len

    def _next_intermediate_len(self, offset: int, avail: int) -> Optional[int]:
        if avail < 4:
            return None
        raw_len = struct.unpack_from("<I", self._plain_buf, offset)[0]
        payload_len = raw_len & 0x7FFFFFFF
        if payload_len <= 0 or payload_len > 2 * 1024 * 1024:
            return 0
        packet_len = 4 + payload_len
        if avail < packet_len:
            return None
        return packet_len
