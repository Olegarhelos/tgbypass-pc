from __future__ import annotations

import os
import re
import struct
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pc_app.logger import ProxyLogger


HANDSHAKE_LEN = 64
KEY_START = 8
KEY_LEN = 32
IV_START = 40
IV_LEN = 16
PROTO_TAG_START = 56
DC_IDX_START = 60

PROTO_TAG_ABRIDGED = 0xEFEFEFEF
PROTO_TAG_INTERMEDIATE = 0xEEEEEEEE
PROTO_TAG_SECURE = 0xDDDDDDDD

_FORBIDDEN_FIRST_INTS = {
    0x44414548,  # HEAD
    0x54534F50,  # POST
    0x20544547,  # GET
    0x4954504F,  # OPTI
    0x02010316,  # TLS ClientHello
    PROTO_TAG_INTERMEDIATE,
    PROTO_TAG_SECURE,
}


def _make_aes_ctr(key: bytes, iv: bytes, encrypt: bool):
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    return cipher.encryptor() if encrypt else cipher.decryptor()


class CryptoCtx:
    """Bidirectional AES-256-CTR contexts between Telegram client and upstream."""

    def __init__(self, clt_dec, clt_enc, tg_enc, tg_dec) -> None:
        self.clt_dec = clt_dec
        self.clt_enc = clt_enc
        self.tg_enc = tg_enc
        self.tg_dec = tg_dec


@dataclass
class HandshakeResult:
    dc_id: int
    raw_dc_idx: int
    protocol_tag: int
    is_media: bool
    raw_handshake: bytes
    relay_init: bytes
    crypto_ctx: CryptoCtx


class MtProtoDecryptor:
    """Parses MTProto Obfuscated2 64-byte handshakes and builds re-encryption contexts."""

    HANDSHAKE_LEN = HANDSHAKE_LEN
    PROTO_TAG_ABRIDGED = PROTO_TAG_ABRIDGED
    PROTO_TAG_INTERMEDIATE = PROTO_TAG_INTERMEDIATE
    PROTO_TAG_SECURE = PROTO_TAG_SECURE

    @staticmethod
    def parse_handshake(handshake: bytes, dst_host: Optional[str] = None) -> Optional[HandshakeResult]:
        if len(handshake) != HANDSHAKE_LEN:
            return None

        key = handshake[KEY_START : KEY_START + KEY_LEN]
        iv = handshake[IV_START : IV_START + IV_LEN]
        decryptor = _make_aes_ctr(key, iv, encrypt=False)
        decrypted = decryptor.update(handshake) + decryptor.finalize()

        proto_tag = struct.unpack_from("<I", decrypted, PROTO_TAG_START)[0]
        dc_idx = struct.unpack_from("<h", decrypted, DC_IDX_START)[0]
        abs_dc = abs(dc_idx)
        host_is_media = MtProtoDecryptor.is_media_host(dst_host) if dst_host else False
        is_media = ((1 <= abs_dc <= 5) and (dc_idx < 0)) or host_is_media

        tail_hex = decrypted[56:64].hex()
        ProxyLogger.d(
            f"Handshake decrypted tail: {tail_hex} "
            f"(protoTag: 0x{proto_tag:08x}, dcIdx: {dc_idx}, host: {dst_host}, isMedia: {is_media})"
        )

        if proto_tag not in (PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE):
            ProxyLogger.d("Non-MTProto handshake detected, falling back to ByeDPI TCP")
            return None

        host_dc = MtProtoDecryptor.parse_dc_from_host(dst_host) if dst_host else None
        if 1 <= abs_dc <= 5:
            dc_id = abs_dc
            ProxyLogger.d(
                f"Extracted valid dcIdx={dc_idx} -> DC{dc_id} "
                f"(media={is_media}, proto=0x{proto_tag:08x})"
            )
        else:
            dc_id = host_dc if host_dc is not None else 2
            ProxyLogger.d(
                f"Extracted dcIdx={dc_idx} outside 1..5, resolved fallback dcId={dc_id} (from host={dst_host})"
            )

        target_dc_idx = -dc_id if is_media else dc_id
        relay_init = MtProtoDecryptor.generate_relay_init(proto_tag, target_dc_idx)
        crypto_ctx = MtProtoDecryptor.build_crypto_ctx(handshake, relay_init)

        return HandshakeResult(
            dc_id=dc_id,
            raw_dc_idx=dc_idx,
            protocol_tag=proto_tag,
            is_media=is_media,
            raw_handshake=handshake,
            relay_init=relay_init,
            crypto_ctx=crypto_ctx,
        )

    @staticmethod
    def generate_relay_init(proto_tag: int, dc_idx: int) -> bytes:
        while True:
            rnd = bytearray(os.urandom(HANDSHAKE_LEN))
            if rnd[0] == 0xEF:
                continue
            first_int = struct.unpack_from("<I", rnd, 0)[0]
            if first_int in _FORBIDDEN_FIRST_INTS:
                continue
            second_int = struct.unpack_from("<I", rnd, 4)[0]
            if second_int == 0:
                continue
            break

        enc_key = bytes(rnd[KEY_START : KEY_START + KEY_LEN])
        enc_iv = bytes(rnd[IV_START : IV_START + IV_LEN])
        encryptor = _make_aes_ctr(enc_key, enc_iv, encrypt=True)

        tail_plain = struct.pack("<Ih", proto_tag & 0xFFFFFFFF, dc_idx) + os.urandom(2)
        encrypted_full = encryptor.update(bytes(rnd)) + encryptor.finalize()
        for i in range(8):
            keystream_byte = encrypted_full[56 + i] ^ rnd[56 + i]
            rnd[56 + i] = tail_plain[i] ^ keystream_byte

        return bytes(rnd)

    @staticmethod
    def build_crypto_ctx(client_handshake: bytes, relay_init: bytes) -> CryptoCtx:
        clt_dec_key = client_handshake[KEY_START : KEY_START + KEY_LEN]
        clt_dec_iv = client_handshake[IV_START : IV_START + IV_LEN]
        clt_dec = _make_aes_ctr(clt_dec_key, clt_dec_iv, encrypt=False)
        clt_dec.update(b"\x00" * HANDSHAKE_LEN)

        clt_enc_rev = client_handshake[KEY_START : KEY_START + KEY_LEN + IV_LEN][::-1]
        clt_enc = _make_aes_ctr(clt_enc_rev[:KEY_LEN], clt_enc_rev[KEY_LEN:], encrypt=True)

        tg_enc_key = relay_init[KEY_START : KEY_START + KEY_LEN]
        tg_enc_iv = relay_init[IV_START : IV_START + IV_LEN]
        tg_enc = _make_aes_ctr(tg_enc_key, tg_enc_iv, encrypt=True)
        tg_enc.update(b"\x00" * HANDSHAKE_LEN)

        tg_dec_rev = relay_init[KEY_START : KEY_START + KEY_LEN + IV_LEN][::-1]
        tg_dec = _make_aes_ctr(tg_dec_rev[:KEY_LEN], tg_dec_rev[KEY_LEN:], encrypt=False)

        return CryptoCtx(clt_dec=clt_dec, clt_enc=clt_enc, tg_enc=tg_enc, tg_dec=tg_dec)

    @staticmethod
    def is_telegram_host(host: str) -> bool:
        clean = host.lower().strip()
        parts = clean.split(".")
        if len(parts) == 4:
            try:
                o1, o2, o3, _ = (int(p) for p in parts)
            except ValueError:
                return False
            if o1 == 149 and o2 == 154 and 160 <= o3 <= 175:
                return True
            if o1 == 91 and o2 == 108:
                return True
            if o1 == 91 and o2 == 105 and o3 in (192, 193):
                return True
            if o1 == 185 and o2 == 76 and o3 == 151:
                return True
        if "2001:67c:4e8:" in clean or "2001:b28:" in clean or "2a0a:f280:" in clean:
            return True
        return False

    @staticmethod
    def is_media_host(host: str) -> bool:
        clean = host.lower().strip()
        parts = clean.split(".")
        if len(parts) == 4:
            try:
                o1, o2, o3, o4 = (int(p) for p in parts)
            except ValueError:
                return False
            if o1 == 149 and o2 == 154:
                if o3 == 167 and (220 <= o4 <= 223 or o4 == 92):
                    return True
                if o3 == 175 and o4 in (100, 117):
                    return True
            if 220 <= o4 <= 223:
                return True
        return False

    @staticmethod
    def parse_dc_from_host(host: str) -> Optional[int]:
        clean = host.lower().strip()
        m = re.search(r"(?:kws|dc)(\d)", clean, re.IGNORECASE)
        if m:
            num = int(m.group(1))
            if 1 <= num <= 5:
                return num

        ipv6_m = re.search(r":f00([1-5]):", clean)
        if ipv6_m:
            return int(ipv6_m.group(1))

        if "2001:67c:4e8:" in clean or "2001:b28:" in clean:
            for dc in range(1, 6):
                if f"f00{dc}" in clean:
                    return dc

        parts = clean.split(".")
        if len(parts) == 4:
            try:
                o1, o2, o3, o4 = (int(p) for p in parts)
            except ValueError:
                return None

            if o1 == 149 and o2 == 154:
                if 160 <= o3 <= 163:
                    return 1
                if 164 <= o3 <= 166:
                    return 4
                if o3 == 167:
                    return 4 if o4 in (91, 92) else 2
                if 168 <= o3 <= 170:
                    return 2
                if o3 == 171:
                    return 5
                if 172 <= o3 <= 174:
                    return 4
                if o3 == 175:
                    return 3 if (o4 in (100, 117) or o4 > 90) else 1
                return 2

            if o1 == 91 and o2 == 108:
                if 4 <= o3 <= 7:
                    return 4
                if 8 <= o3 <= 11:
                    return 2
                if 12 <= o3 <= 15:
                    return 4
                if 16 <= o3 <= 19:
                    return 2
                if 20 <= o3 <= 23:
                    return 5
                if 56 <= o3 <= 59:
                    return 5
                return 2

            if o1 == 91 and o2 == 105 and o3 in (192, 193):
                return 2
            if o1 == 185 and o2 == 76 and o3 == 151:
                return 2
        return None
