"""Tests for portscan.py. Run with: python -m pytest -q

Everything runs against 127.0.0.1 or synthetic data; no external hosts are touched.
"""
import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import portscan as ps  # noqa: E402


# --------------------------------------------------------------- parsing
class TestParsing(unittest.TestCase):
    def test_port_spec(self):
        self.assertEqual(ps.parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertEqual(ps.parse_ports("443,443"), [443])
        self.assertEqual(len(ps.parse_ports("top100")), len(set(ps.TOP_100)))

    def test_bad_ports_rejected(self):
        with self.assertRaises(ValueError):
            ps.parse_ports("0-10")
        with self.assertRaises(ValueError):
            ps.parse_ports("70000")

    def test_cidr_expansion(self):
        self.assertEqual(ps.expand_targets("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(ps.expand_targets("127.0.0.1"), ["127.0.0.1"])
        with self.assertRaises(ValueError):
            ps.expand_targets("10.0.0.0/16")  # too large


# ------------------------------------------------- service identification
class TestIdentify(unittest.TestCase):
    def test_signatures(self):
        cases = {
            b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n": "ssh",
            b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n": "http",
            b"220 (vsFTPd 3.0.5)\r\n": "ftp",
            b"220 mail.lab.local ESMTP Postfix\r\n": "smtp",
            b"+OK POP3 ready\r\n": "pop3",
            b"* OK IMAP4rev1 ready\r\n": "imap",
            b"+PONG\r\n": "redis",
            b"RFB 003.008\n": "vnc",
            b"J\x00\x00\x00\x0a8.0.45\x00rest": "mysql",
            b"H\x00\x00\x00\xffj\x04Host 'x' is not allowed to connect to this MySQL server": "mysql",
        }
        for banner, expected in cases.items():
            self.assertEqual(ps.identify(banner, 12345), expected, banner)

    def test_falls_back_to_port_name(self):
        self.assertEqual(ps.identify(b"", 22), "ssh")

    def test_clean_http_banner(self):
        raw = b"HTTP/1.0 200 OK\r\nDate: x\r\nServer: Boa/0.94.13\r\n\r\n<html>"
        self.assertEqual(ps.clean(raw), "HTTP/1.0 200 OK | Server: Boa/0.94.13")


# ---------------------------------------------------------- OS heuristics
class TestTTL(unittest.TestCase):
    def test_initial_ttl(self):
        self.assertEqual([ps.initial_ttl(t) for t in (30, 52, 64, 117, 128, 250)],
                         [32, 64, 64, 128, 128, 255])


class TestSynAck(unittest.TestCase):
    def top(self, fp):
        scores = {}
        for fam, pts, _ in ps.classify_synack(fp):
            scores[fam] = scores.get(fam, 0) + pts
        return max(scores, key=scores.get)

    def test_stacks(self):
        self.assertEqual(self.top({"ttl": 52, "window": 65160, "wscale": 7,
                                   "options": ["MSS", "SAckOK", "Timestamp", "NOP", "WScale"]}), ps.LINUX)
        self.assertEqual(self.top({"ttl": 117, "window": 65535, "wscale": 8,
                                   "options": ["MSS", "NOP", "WScale", "SAckOK", "Timestamp"]}), ps.WINDOWS)
        self.assertEqual(self.top({"ttl": 64, "window": 65535, "wscale": 6,
                                   "options": ["MSS", "NOP", "WScale", "NOP", "NOP",
                                               "Timestamp", "SAckOK", "EOL"]}), ps.BSD)
        self.assertEqual(self.top({"ttl": 250, "window": 4096, "wscale": None,
                                   "options": ["MSS"]}), ps.NETDEV)


class TestFingerprint(unittest.TestCase):
    def guess(self, ttl, results):
        async def fake_ping(host, timeout):
            return ttl
        orig, ps.ping_ttl = ps.ping_ttl, fake_ping
        try:
            return asyncio.run(ps.fingerprint_os("10.0.0.9", results, 1, False))
        finally:
            ps.ping_ttl = orig

    def test_ubuntu_server(self):
        g = self.guess(54, [
            ps.Result("x", 22, "open", "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
            ps.Result("x", 80, "open", "http", "HTTP/1.1 200 OK | Server: Apache/2.4.52 (Ubuntu)")])
        self.assertEqual((g.os, g.detail, g.confidence), (ps.LINUX, "Ubuntu", "high"))

    def test_windows_server(self):
        g = self.guess(113, [
            ps.Result("x", 80, "open", "http", "HTTP/1.1 200 OK | Server: Microsoft-IIS/10.0"),
            ps.Result("x", 3389, "open", "ms-wbt-server", "")])
        self.assertEqual((g.os, g.confidence), (ps.WINDOWS, "high"))

    def test_router_via_tls_cert(self):
        r = ps.Result("x", 443, "open", "https", "HTTP/1.0 302 | Server: Boa/0.94.13",
                      tls={"subject_cn": "econet"})
        g = self.guess(64, [r])
        self.assertEqual(g.os, ps.NETDEV)

    def test_ttl_only_is_ambiguous(self):
        g = self.guess(64, [ps.Result("x", 22, "open", "ssh", "SSH-2.0-OpenSSH_9.0")])
        self.assertIn("Unix-like", g.os)
        self.assertEqual(g.confidence, "low")

    def test_no_evidence(self):
        g = self.guess(None, [])
        self.assertEqual((g.os, g.confidence), ("unknown", "none"))


# ------------------------------------------------ live scan on localhost
class TestLiveScan(unittest.TestCase):
    """Starts throwaway banner services on 127.0.0.1 and scans them."""

    BANNERS = {
        "ssh": b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
        "ftp": b"220 (vsFTPd 3.0.5)\r\n",
        "smtp": b"220 mail.lab.local ESMTP Postfix\r\n",
    }

    def test_scan_and_grab(self):
        async def run():
            servers, ports = [], {}
            for name, banner in self.BANNERS.items():
                async def handler(r, w, banner=banner):
                    w.write(banner)
                    await w.drain()
                    await asyncio.sleep(0.2)
                    w.close()
                srv = await asyncio.start_server(handler, "127.0.0.1", 0)
                servers.append(srv)
                ports[name] = srv.sockets[0].getsockname()[1]

            # A port that was just bound and released is almost certainly closed.
            tmp = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
            closed = tmp.sockets[0].getsockname()[1]
            tmp.close()
            await tmp.wait_closed()

            sem = asyncio.Semaphore(50)
            results = await asyncio.gather(
                *(ps.scan_port("127.0.0.1", p, 3.0, True, sem) for p in ports.values()),
                ps.scan_port("127.0.0.1", closed, 3.0, True, sem))
            for s in servers:
                s.close()
            return ports, results

        ports, results = asyncio.run(run())
        by_port = {r.port: r for r in results}
        for name, port in ports.items():
            r = by_port[port]
            self.assertEqual(r.state, "open")
            self.assertEqual(r.service, name)
            self.assertTrue(r.banner)
        self.assertIn(results[-1].state, ("closed", "filtered"))


if __name__ == "__main__":
    unittest.main()
