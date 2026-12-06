from __future__ import annotations

import ipaddress
import json
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pc_app.core.byedpi_manager import ByeDpiManager, sanitize_windows_strategy
from pc_app.core.domain_balancer import DomainBalancer
from pc_app.core.msg_splitter import MsgSplitter
from pc_app.core.mtproto_decryptor import (
    MtProtoDecryptor,
    PROTO_TAG_ABRIDGED,
    PROTO_TAG_INTERMEDIATE,
)
from pc_app.core.proxifyre_manager import ProxiFyreManager
from pc_app.core.secure_dns import SecureDnsResolver
from pc_app.core.socks5_server import (
    MasterSocks5Server,
    extract_tls_sni,
    is_ru_bypass_host,
)


def _build_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack(">BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack(">H", len(ext_sni)) + ext_sni
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"  # session id len
        + struct.pack(">HH", 2, 0x1301)  # cipher suites
        + b"\x01\x00"  # compression
        + extensions
    )
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _socks5_udp_wrap(host_ip: str, port: int, payload: bytes) -> bytes:
    return b"\x00\x00\x00\x01" + socket.inet_aton(host_ip) + struct.pack(">H", port) + payload


class TestPcAppCore(unittest.TestCase):
    def test_mtproto_handshake_and_crypto_symmetry(self) -> None:
        raw_hs = MtProtoDecryptor.generate_relay_init(PROTO_TAG_INTERMEDIATE, -4)
        res = MtProtoDecryptor.parse_handshake(raw_hs, "149.154.167.91")
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.dc_id, 4)
        self.assertTrue(res.is_media)
        self.assertEqual(res.protocol_tag, PROTO_TAG_INTERMEDIATE)

        # Client encrypts with raw_hs[8:40]/iv[40:56] past 64 bytes -> proxy decrypts with clt_dec
        clt_send_cipher = Cipher(
            algorithms.AES(raw_hs[8:40]), modes.CTR(raw_hs[40:56])
        ).encryptor()
        clt_send_cipher.update(b"\x00" * 64)
        sample_plain = b"hello-mtproto-payload-123456"
        cipher_from_client = clt_send_cipher.update(sample_plain)
        recovered_plain = res.crypto_ctx.clt_dec.update(cipher_from_client)
        self.assertEqual(recovered_plain, sample_plain)

        # Proxy re-encrypts to TG -> TG decrypts using relay_init
        to_tg = res.crypto_ctx.tg_enc.update(recovered_plain)
        tg_recv_cipher = Cipher(
            algorithms.AES(res.relay_init[8:40]), modes.CTR(res.relay_init[40:56])
        ).decryptor()
        tg_recv_cipher.update(b"\x00" * 64)
        self.assertEqual(tg_recv_cipher.update(to_tg), sample_plain)

        # Non-MTProto random bytes -> None
        self.assertIsNone(MtProtoDecryptor.parse_handshake(b"\x16\x03\x01" + b"\x00" * 61))

    def test_msg_splitter_abridged_and_intermediate(self) -> None:
        # Intermediate: two frames split across partial reads
        splitter_int = MsgSplitter(PROTO_TAG_INTERMEDIATE)
        p1 = struct.pack("<I", 5) + b"ABCDE"
        p2 = struct.pack("<I", 4) + b"WXYZ"
        combined = p1 + p2
        out1 = splitter_int.split(combined[:6], combined[:6])
        self.assertEqual(out1, [])
        out2 = splitter_int.split(combined[6:], combined[6:])
        self.assertEqual(out2, [p1, p2])

        # Abridged: 1-byte length (val * 4)
        splitter_abr = MsgSplitter(PROTO_TAG_ABRIDGED)
        a1 = bytes([2]) + b"12345678"
        a2 = bytes([1]) + b"abcd"
        out_abr = splitter_abr.split(a1 + a2, a1 + a2)
        self.assertEqual(out_abr, [a1, a2])

    def test_domain_balancer_rotation_and_cooldown(self) -> None:
        c1 = DomainBalancer.get_candidate_domains(2)
        c2 = DomainBalancer.get_candidate_domains(2)
        self.assertEqual(len(c1), 20)
        self.assertNotEqual(c1[0], c2[0])

        failed = c1[0]
        DomainBalancer.mark_domain_failure(2, failed)
        c3 = DomainBalancer.get_candidate_domains(2)
        self.assertNotIn(failed, c3)
        DomainBalancer.mark_domain_success(2, failed)
        c4 = DomainBalancer.get_candidate_domains(2)
        self.assertIn(failed, c4)

    def test_secure_dns_live_and_aaaa_reject(self) -> None:
        ip = SecureDnsResolver.resolve_host("youtube.com")
        parsed = ipaddress.ip_address(ip)
        self.assertEqual(parsed.version, 4)

        aaaa_query = SecureDnsResolver.build_dns_query("youtube.com", qtype=28)
        aaaa_resp = SecureDnsResolver.resolve_dns_packet(aaaa_query)
        self.assertIsNotNone(aaaa_resp)
        assert aaaa_resp is not None
        an_count = struct.unpack_from(">H", aaaa_resp, 6)[0]
        self.assertEqual(an_count, 0)

    def test_byedpi_sanitize_and_proxifyre_config(self) -> None:
        clean, stripped = sanitize_windows_strategy(
            '-H ":youtube.com youtu.be" -d1 -S -F -a1 --md5sig'
        )
        self.assertEqual(clean, ["-H", ":youtube.com youtu.be", "-d1", "-a1"])
        self.assertEqual(stripped, ["-S", "-F", "--md5sig"])

        cfg = ProxiFyreManager.build_config(["Telegram", "chrome"], socks_port=1080, proxy_dns=True)
        self.assertEqual(cfg["logLevel"], "Info")
        self.assertTrue(cfg["bypassLan"])
        self.assertEqual(cfg["proxies"][0]["socks5ProxyEndpoint"], "127.0.0.1:1080")
        self.assertEqual(cfg["proxies"][0]["appNames"], ["Telegram", "chrome"])
        self.assertEqual(cfg["dns"]["mode"], "Proxy")
        self.assertEqual(cfg["dns"]["proxyId"], "master")
        # Ensure serializable JSON
        json.dumps(cfg)

    def test_live_byedpi_and_master_socks5_integration(self) -> None:
        bye_port = 11081
        socks_port = 11080

        bye = ByeDpiManager()
        started = bye.start(ip="127.0.0.1", port=bye_port)
        self.assertTrue(started, "ciadpi.exe failed to start on test port")

        socks = MasterSocks5Server(
            host="127.0.0.1", port=socks_port, byedpi_port=bye_port, bypass_ru=True
        )
        socks.start()

        # Start a local TCP echo server to test RU bypass & ByeDPI forwarding
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(4)
        echo_port = echo_srv.getsockname()[1]
        echo_stop = threading.Event()

        def echo_worker() -> None:
            echo_srv.settimeout(0.2)
            while not echo_stop.is_set():
                try:
                    conn, _ = echo_srv.accept()
                    data = conn.recv(4096)
                    if data:
                        conn.sendall(b"ECHO:" + data)
                    conn.close()
                except socket.timeout:
                    continue
                except Exception:
                    break

        echo_thread = threading.Thread(target=echo_worker, daemon=True)
        echo_thread.start()

        try:
            # 1. Verify SNI extraction & RU host detection
            ru_ch = _build_client_hello("online.sberbank.ru")
            self.assertEqual(extract_tls_sni(ru_ch), "online.sberbank.ru")
            self.assertTrue(is_ru_bypass_host("online.sberbank.ru"))
            self.assertFalse(is_ru_bypass_host("www.youtube.com"))

            # 2. TCP CONNECT through Master SOCKS5 -> local echo server (loopback direct bypass)
            with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as cli:
                cli.sendall(b"\x05\x01\x00")
                self.assertEqual(cli.recv(2), b"\x05\x00")
                req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", echo_port)
                cli.sendall(req)
                rep = cli.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00")
                cli.sendall(ru_ch)
                echo_back = cli.recv(4096)
                self.assertTrue(echo_back.startswith(b"ECHO:"))

            # 2b. Live TCP CONNECT through Master SOCKS5 -> ciadpi.exe -> example.com:80
            with socket.create_connection(("127.0.0.1", socks_port), timeout=6.0) as cli:
                cli.sendall(b"\x05\x01\x00")
                self.assertEqual(cli.recv(2), b"\x05\x00")
                domain = b"example.com"
                req = b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + struct.pack(">H", 80)
                cli.sendall(req)
                rep = cli.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00")
                cli.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                http_resp = cli.recv(4096)
                self.assertIn(b"HTTP/1.1 ", http_resp)

            # 2c. Live TCP DNS (port 53) through Master SOCKS5 -> SecureDnsResolver
            with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as cli:
                cli.sendall(b"\x05\x01\x00")
                self.assertEqual(cli.recv(2), b"\x05\x00")
                req = b"\x05\x01\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack(">H", 53)
                cli.sendall(req)
                rep = cli.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00")
                dns_q = SecureDnsResolver.build_dns_query("youtube.com", qtype=1)
                cli.sendall(struct.pack(">H", len(dns_q)) + dns_q)
                len_hdr = cli.recv(2)
                self.assertEqual(len(len_hdr), 2)
                rlen = struct.unpack(">H", len_hdr)[0]
                dns_resp = b""
                while len(dns_resp) < rlen:
                    chunk = cli.recv(rlen - len(dns_resp))
                    if not chunk:
                        break
                    dns_resp += chunk
                yt_ip = SecureDnsResolver.extract_first_ip_from_dns_response(dns_resp)
                self.assertIsNotNone(yt_ip)
                self.assertEqual(ipaddress.ip_address(yt_ip).version, 4)

            # 3. UDP ASSOCIATE: QUIC Fast-Reject on port 443 + Secure DNS on port 53
            with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as ctrl:
                ctrl.sendall(b"\x05\x01\x00")
                self.assertEqual(ctrl.recv(2), b"\x05\x00")
                ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                rep = ctrl.recv(10)
                self.assertEqual(rep[:4], b"\x05\x00\x00\x01")
                relay_port = struct.unpack(">H", rep[8:10])[0]

                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(4.0)

                    # 3a. Synthetic QUIC Initial Long Header packet -> expect RFC 9000 VN (0x0A1A2A3A)
                    dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
                    scid = b"\xaa\xbb\xcc\xdd"
                    quic_initial = (
                        bytes([0xC0])
                        + b"\x00\x00\x00\x01"
                        + bytes([len(dcid)])
                        + dcid
                        + bytes([len(scid)])
                        + scid
                        + b"\x00" * 16
                    )
                    udp.sendto(_socks5_udp_wrap("142.250.74.206", 443, quic_initial), ("127.0.0.1", relay_port))
                    vn_pkt, _ = udp.recvfrom(4096)
                    # Skip 10-byte SOCKS5 UDP header (RSV2 + FRAG1 + ATYP1 + IP4 + PORT2)
                    vn_payload = vn_pkt[10:]
                    self.assertEqual(vn_payload[0], 0xC0)
                    self.assertEqual(vn_payload[1:5], b"\x00\x00\x00\x00")
                    self.assertIn(b"\x0a\x1a\x2a\x3a", vn_payload)

                    # 3b. Real DNS Type A query over SOCKS5 UDP port 53 -> SecureDnsResolver
                    dns_q = SecureDnsResolver.build_dns_query("example.com", qtype=1)
                    udp.sendto(_socks5_udp_wrap("8.8.8.8", 53, dns_q), ("127.0.0.1", relay_port))
                    dns_pkt, _ = udp.recvfrom(4096)
                    dns_resp = dns_pkt[10:]
                    resolved_ip = SecureDnsResolver.extract_first_ip_from_dns_response(dns_resp)
                    self.assertIsNotNone(resolved_ip)
                    ipaddress.ip_address(resolved_ip)  # valid IPv4
        finally:
            echo_stop.set()
            echo_srv.close()
            socks.stop()
            bye.stop()
            time.sleep(0.2)
            self.assertFalse(bye.running)
            self.assertFalse(socks.running)


if __name__ == "__main__":
    unittest.main(verbosity=2)
