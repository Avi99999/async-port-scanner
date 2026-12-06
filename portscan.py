#!/usr/bin/env python3
"""
portscan.py - async TCP connect scanner with service banner grabbing.

Only scan hosts you own or are explicitly authorized to test.

Examples:
  python portscan.py 127.0.0.1
  python portscan.py scanme.nmap.org -p 22,80,443
  python portscan.py 192.168.1.10 -p 1-65535 -c 1000 -t 0.5 --json out.json
  python portscan.py 10.0.0.0/30 -p top100
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, asdict, field

# ---------------------------------------------------------------- port lists
TOP_100 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
    5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379, 6646,
    7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000,
    27017, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
]

TLS_PORTS = {443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 5986, 8443, 9443}
HTTP_PORTS = {80, 81, 591, 3000, 5000, 7070, 8000, 8008, 8080, 8081, 8888, 9200}

# Probes sent when a service doesn't talk first.
def probe_for(port: int, host: str) -> bytes:
    if port in HTTP_PORTS or port in TLS_PORTS:
        return f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: portscan\r\n\r\n".encode()
    if port == 6379:
        return b"PING\r\n"
    return b"\r\n"  # generic nudge

# ------------------------------------------------- service fingerprinting
SIGNATURES: list[tuple[str, re.Pattern]] = [
    ("ssh",       re.compile(rb"^SSH-[\d.]+-", re.I)),
    ("http",      re.compile(rb"^HTTP/\d", re.I)),
    ("ftp",       re.compile(rb"^220[ -].*ftp", re.I | re.S)),
    ("smtp",      re.compile(rb"^220[ -].*(smtp|mail|esmtp|postfix|exim)", re.I | re.S)),
    ("pop3",      re.compile(rb"^\+OK", re.I)),
    ("imap",      re.compile(rb"^\* OK", re.I)),
    ("redis",     re.compile(rb"^(\+PONG|-NOAUTH|-ERR)", re.I)),
    ("mysql",     re.compile(rb"^.{4}\x0a[\d.]+.*?\x00", re.S)),
    ("mysql",     re.compile(rb"^.{4}\xff.*MySQL", re.S)),          # error greeting
    ("vnc",       re.compile(rb"^RFB \d{3}\.\d{3}")),
    ("telnet",    re.compile(rb"^\xff[\xfb-\xfe]")),
    ("ftp/smtp",  re.compile(rb"^220[ -]")),
]


def identify(banner: bytes, port: int) -> str:
    for name, sig in SIGNATURES:
        if sig.search(banner):
            return name
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def clean(banner: bytes, limit: int = 120) -> str:
    """Turn raw bytes into a one-line, printable summary."""
    text = banner.decode("utf-8", "replace")
    if text.startswith("HTTP/"):
        lines = text.splitlines()
        server = next((l for l in lines if l.lower().startswith("server:")), "")
        text = lines[0] + (f" | {server}" if server else "")
    text = re.sub(r"[^\x20-\x7e]+", " ", text).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


# ------------------------------------------------------------- scanning
@dataclass
class Result:
    host: str
    port: int
    state: str                  # open | closed | filtered
    service: str = ""
    banner: str = ""
    tls: dict = field(default_factory=dict)


async def read_some(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(1024), timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return b""


def tls_info(writer: asyncio.StreamWriter) -> dict:
    sslobj = writer.get_extra_info("ssl_object")
    if not sslobj:
        return {}
    info = {"version": sslobj.version(), "cipher": (sslobj.cipher() or [""])[0]}
    der = sslobj.getpeercert(binary_form=True)
    if der:
        # Decode subject/expiry without verifying the chain.
        try:
            import tempfile, os
            pem = ssl.DER_cert_to_PEM_cert(der)
            with tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem") as f:
                f.write(pem)
            try:
                cert = ssl._ssl._test_decode_cert(f.name)  # stdlib helper
            finally:
                os.unlink(f.name)
            info["subject_cn"] = next(
                (v for rdn in cert.get("subject", ()) for k, v in rdn if k == "commonName"), "")
            info["not_after"] = cert.get("notAfter", "")
        except Exception:
            pass
    return info


async def scan_port(host: str, port: int, timeout: float, grab: bool,
                    sem: asyncio.Semaphore) -> Result:
    async with sem:
        use_tls = grab and port in TLS_PORTS
        ctx = None
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx), timeout)
        except asyncio.TimeoutError:
            return Result(host, port, "filtered")
        except ConnectionRefusedError:
            return Result(host, port, "closed")
        except ssl.SSLError:
            # Either an old TLS stack (common on routers/IoT) or not TLS at all.
            # Try legacy TLS first, then plain TCP.
            reader = writer = None
            legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            legacy.check_hostname = False
            legacy.verify_mode = ssl.CERT_NONE
            legacy.set_ciphers("ALL:@SECLEVEL=0")
            for retry_ctx in (legacy, None):
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port, ssl=retry_ctx), timeout)
                    use_tls, legacy_tls = retry_ctx is not None, retry_ctx is not None
                    break
                except Exception:
                    continue
            if writer is None:
                return Result(host, port, "open", identify(b"", port))
        except OSError:
            return Result(host, port, "filtered")
        else:
            legacy_tls = False

        res = Result(host, port, "open")
        if grab:
            if use_tls:
                res.tls = tls_info(writer)
                if legacy_tls:
                    res.tls["weak"] = "only legacy ciphers accepted"
            # 1) passive: many services (SSH, FTP, SMTP...) speak first
            banner = b"" if port in HTTP_PORTS or use_tls else await read_some(reader, timeout)
            # 2) active: send a protocol-appropriate probe
            if not banner:
                try:
                    writer.write(probe_for(port, host))
                    await writer.drain()
                    banner = await read_some(reader, timeout)
                except (ConnectionError, OSError):
                    pass
            res.service = identify(banner, port)
            if use_tls and res.service == "http":
                res.service = "https"
            res.banner = clean(banner)
        else:
            res.service = identify(b"", port)

        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except Exception:
            pass
        return res


# ------------------------------------------------------------- CLI glue
def parse_ports(spec: str) -> list[int]:
    if spec == "top100":
        return sorted(TOP_100)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            ports.update(range(a, b + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"invalid port(s): {bad[:5]}")
    return sorted(ports)


def expand_targets(target: str) -> list[str]:
    try:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses > 1:
            hosts = list(net.hosts())
            if len(hosts) > 1024:
                raise ValueError("CIDR range too large (max 1024 hosts)")
            return [str(h) for h in hosts]
        return [str(net.network_address)]
    except ValueError as e:
        if "too large" in str(e):
            raise
    try:
        return [socket.gethostbyname(target)]
    except socket.gaierror:
        raise ValueError(f"cannot resolve {target!r}")


def print_results(results: list[Result], show_closed: bool) -> None:
    rows = [r for r in results if show_closed or r.state == "open"]
    if not rows:
        print("  no open ports found")
        return
    print(f"  {'PORT':<11}{'STATE':<10}{'SERVICE':<12}BANNER")
    for r in rows:
        extra = r.banner
        if r.tls:
            t = r.tls
            weak = f" {t.get('cipher','')} WEAK" if t.get("weak") else ""
            extra = f"[{t.get('version','')}{weak} CN={t.get('subject_cn','?')}] " + extra
        print(f"  {str(r.port) + '/tcp':<11}{r.state:<10}{r.service:<12}{extra}")


# ------------------------------------------------------- OS fingerprinting
# Evidence from several weak signals is scored per OS family; the highest
# score wins. Signals: ICMP TTL, service banners, open-port profile, and
# (optionally, with scapy + admin rights) the raw TCP SYN-ACK.

WINDOWS, LINUX, BSD, NETDEV = "Windows", "Linux", "macOS/BSD", "Network device"

# (regex over banners, family, points, detail label)
BANNER_HINTS: list[tuple[re.Pattern, str, float, str]] = [
    (re.compile(r"OpenSSH_for_Windows", re.I),            WINDOWS, 5, ""),
    (re.compile(r"Microsoft-(IIS|HTTPAPI)", re.I),        WINDOWS, 4, ""),
    (re.compile(r"Microsoft FTP|Microsoft ESMTP", re.I),  WINDOWS, 4, ""),
    (re.compile(r"\(Win(32|64)\)", re.I),                 WINDOWS, 3, ""),
    (re.compile(r"Ubuntu", re.I),                         LINUX, 5, "Ubuntu"),
    (re.compile(r"Debian|deb\d+u\d", re.I),               LINUX, 5, "Debian"),
    (re.compile(r"Raspbian", re.I),                       LINUX, 5, "Raspberry Pi OS"),
    (re.compile(r"CentOS|Red ?Hat|\.el\d", re.I),         LINUX, 5, "RHEL/CentOS"),
    (re.compile(r"Fedora", re.I),                         LINUX, 5, "Fedora"),
    (re.compile(r"Alpine", re.I),                         LINUX, 4, "Alpine"),
    (re.compile(r"\(Unix\)|Linux", re.I),                 LINUX, 2, ""),
    (re.compile(r"FreeBSD", re.I),                        BSD, 5, "FreeBSD"),
    (re.compile(r"OpenBSD", re.I),                        BSD, 5, "OpenBSD"),
    (re.compile(r"Darwin|macOS|Mac OS", re.I),            BSD, 5, "macOS"),
    (re.compile(r"Cisco|RouterOS|MikroTik|FortiGate|Juniper|ZyXEL|TP-LINK|NETGEAR", re.I),
                                                          NETDEV, 5, ""),
    (re.compile(r"dropbear|lighttpd|mini_httpd|GoAhead|Boa/|micro_httpd|uhttpd", re.I),
                                                          NETDEV, 3, "embedded Linux"),
    (re.compile(r"CN=(econet|airoha|routerlogin|fritz\.box)", re.I),
                                                          NETDEV, 3, "ISP/home router"),
]

# (port, family, points, why)
PORT_HINTS = [
    (135, WINDOWS, 1.5, "MSRPC"), (139, WINDOWS, 1, "NetBIOS"),
    (445, WINDOWS, 1.5, "SMB"), (3389, WINDOWS, 2, "RDP"),
    (5985, WINDOWS, 2, "WinRM"), (5357, WINDOWS, 1, "WSD"),
    (548, BSD, 2, "AFP"), (62078, BSD, 3, "iOS lockdownd"),
]


def initial_ttl(ttl: int) -> int:
    """Hosts start at 32/64/128/255 and each router hop subtracts one."""
    return next(t for t in (32, 64, 128, 255) if ttl <= t)


async def ping_ttl(host: str, timeout: float) -> int | None:
    """TTL of an ICMP echo reply, using the system ping (no admin needed)."""
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout))), host]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout + 3)
    except (OSError, asyncio.TimeoutError):
        return None
    m = re.search(rb"ttl[=:]\s*(\d+)", out, re.I)
    return int(m.group(1)) if m else None


def syn_probe(host: str, port: int, timeout: float) -> tuple[dict | None, str]:
    """Send one raw SYN and record how the SYN-ACK is built.
    Needs scapy, root/Administrator, and Npcap on Windows. Never raises."""
    try:
        import logging, random
        logging.getLogger("scapy").setLevel(logging.ERROR)
        from scapy.all import IP, TCP, sr1, send, conf  # type: ignore
    except ImportError:
        return None, "scapy not installed (pip install scapy)"
    except Exception as e:
        return None, f"scapy unavailable: {e}"
    try:
        conf.verb = 0
        sport = random.randint(40000, 60000)
        syn = IP(dst=host) / TCP(
            sport=sport, dport=port, flags="S", seq=random.getrandbits(32),
            options=[("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)),
                     ("NOP", None), ("WScale", 7)])
        resp = sr1(syn, timeout=timeout)
        if resp is None or not resp.haslayer(TCP) or (int(resp[TCP].flags) & 0x12) != 0x12:
            return None, f"no SYN-ACK from port {port}"
        # Tear down the half-open connection politely.
        send(IP(dst=host) / TCP(sport=sport, dport=port, flags="R", seq=resp[TCP].ack))
        opts = resp[TCP].options
        return {
            "port": port,
            "ttl": resp[IP].ttl,
            "df": bool(int(resp[IP].flags) & 0x2),
            "window": resp[TCP].window,
            "options": [o[0] for o in opts],
            "wscale": next((v for k, v in opts if k == "WScale"), None),
            "mss": next((v for k, v in opts if k == "MSS"), None),
        }, ""
    except PermissionError:
        return None, "raw sockets need root/Administrator"
    except Exception as e:
        return None, f"SYN probe failed: {e.__class__.__name__}: {e}"


def classify_synack(fp: dict) -> list[tuple[str, float, str]]:
    """Map a SYN-ACK's TCP option layout to OS families.
    The option *order* is set by each kernel's TCP stack and is hard to hide."""
    order = ",".join(o for o in fp["options"] if o != "EOL")
    ws, win, init = fp.get("wscale"), fp["window"], initial_ttl(fp["ttl"])
    out: list[tuple[str, float, str]] = []
    if order in ("MSS,SAckOK,Timestamp,NOP,WScale", "MSS,NOP,NOP,SAckOK,NOP,WScale"):
        out.append((LINUX, 5, f"SYN-ACK options {order} (Linux stack)"))
    elif order.startswith("MSS,NOP,WScale,NOP,NOP,Timestamp,SAckOK"):
        out.append((BSD, 5, f"SYN-ACK options {order} (BSD/Darwin stack)"))
        if ws == 6:
            out.append((BSD, 1, "WScale 6 (macOS default)"))
    elif order.startswith("MSS,NOP,WScale") and "SAckOK" in order and ws == 8:
        out.append((WINDOWS, 5, f"SYN-ACK options {order}, WScale 8 (Windows stack)"))
    elif order in ("MSS", ""):
        out.append((NETDEV, 2, "SYN-ACK with minimal options (embedded stack)"))
    if init == 128 and win in (8192, 64240, 65535):
        out.append((WINDOWS, 1, f"window {win} with TTL 128"))
    if init == 64 and win == 65535:
        out.append((BSD, 1, "window 65535 with TTL 64"))
    if init == 64 and win in (5792, 14480, 28960, 29200, 64240, 65160):
        out.append((LINUX, 1, f"window {win} typical of Linux"))
    return out


@dataclass
class OSGuess:
    os: str = "unknown"
    detail: str = ""
    confidence: str = "none"        # none | low | medium | high
    scores: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    ttl: int | None = None
    hops: int | None = None
    synack: dict | None = None
    notes: list = field(default_factory=list)


async def fingerprint_os(host: str, results: list[Result], timeout: float,
                         use_syn: bool) -> OSGuess:
    g = OSGuess()
    scores: dict[str, float] = {}
    details: list[tuple[float, str]] = []

    def add(fam: str, pts: float, why: str):
        scores[fam] = scores.get(fam, 0) + pts
        g.evidence.append(f"{why} -> {fam} +{pts:g}")

    # 1) ICMP TTL
    ttl = await ping_ttl(host, timeout)
    if ttl is not None:
        init = initial_ttl(ttl)
        g.ttl, g.hops = ttl, init - ttl
        why = f"ping TTL {ttl} (initial {init}, {g.hops} hop(s))"
        if init == 128:
            add(WINDOWS, 3, why)
        elif init == 64:
            add(LINUX, 2, why); add(BSD, 2, why)
        elif init == 255:
            add(NETDEV, 3, why)
    else:
        g.notes.append("no ICMP reply (ping blocked?)")

    # 2) banners
    open_ports = [r for r in results if r.state == "open"]
    for r in open_ports:
        # Banner plus TLS certificate name, so certs like CN=econet count too.
        text = r.banner + (f" CN={r.tls['subject_cn']}" if r.tls.get("subject_cn") else "")
        hits = 0
        for pat, fam, pts, label in BANNER_HINTS:
            m = pat.search(text) if text else None
            if m:
                add(fam, pts, f"port {r.port}: {m.group(0)!r}")
                if label:
                    details.append((pts, label))
                hits += 1
                if hits == 2:  # at most two hints per port
                    break

    # 3) open-port profile (capped so port lists can't outvote real evidence)
    port_pts: dict[str, float] = {}
    nums = {r.port for r in open_ports}
    for port, fam, pts, why in PORT_HINTS:
        if port in nums and port_pts.get(fam, 0) < 3:
            pts = min(pts, 3 - port_pts.get(fam, 0))
            port_pts[fam] = port_pts.get(fam, 0) + pts
            add(fam, pts, f"port {port} open ({why})")

    # 4) raw SYN-ACK (optional)
    if use_syn:
        if not open_ports:
            g.notes.append("SYN probe skipped: no open port")
        else:
            fp, err = await asyncio.to_thread(syn_probe, host, open_ports[0].port, timeout)
            if fp:
                g.synack = fp
                for fam, pts, why in classify_synack(fp):
                    add(fam, pts, why)
            else:
                g.notes.append(err)

    # verdict
    g.scores = {k: round(v, 1) for k, v in sorted(scores.items(), key=lambda kv: -kv[1])}
    if not scores:
        return g
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    best, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0
    if {best, ranked[1][0] if len(ranked) > 1 else ""} == {LINUX, BSD} and top == second:
        g.os = "Linux or macOS/BSD (Unix-like)"
    else:
        g.os = best
        fam_labels = [lbl for _, lbl in sorted(details, reverse=True)]
        g.detail = fam_labels[0] if fam_labels else ""
    margin = top - second
    g.confidence = ("high" if top >= 7 and margin >= 3 else
                    "medium" if top >= 4 and margin >= 2 else "low")
    return g


def print_os(g: OSGuess, verbose: bool) -> None:
    label = g.os + (f" ({g.detail})" if g.detail else "")
    print(f"  OS guess: {label}  [confidence: {g.confidence}]")
    if verbose or g.confidence in ("low", "none"):
        for e in g.evidence:
            print(f"    - {e}")
    for n in g.notes:
        print(f"    note: {n}")


def _quiet_resets(loop, context):
    # Windows' Proactor loop logs harmless resets when a peer RSTs during close.
    if isinstance(context.get("exception"), ConnectionResetError):
        return
    loop.default_exception_handler(context)


async def main_async(args) -> int:
    asyncio.get_running_loop().set_exception_handler(_quiet_resets)
    ports = parse_ports(args.ports)
    hosts = []
    for t in args.targets:
        hosts.extend(expand_targets(t))

    # Host discovery: with many targets, ping them all at once and only
    # port-scan the ones that answer. Hosts that block ICMP get skipped,
    # so --no-ping turns this off.
    if len(hosts) > 1 and not args.no_ping:
        print(f"Discovering live hosts among {len(hosts)} addresses...")
        psem = asyncio.Semaphore(64)

        async def alive(h):
            async with psem:
                return h, await ping_ttl(h, min(args.timeout, 1.0))
        found = await asyncio.gather(*(alive(h) for h in hosts))
        hosts = [h for h, ttl in found if ttl is not None]
        print(f"  {len(hosts)} host(s) up: {', '.join(hosts) or '-'}")

    sem = asyncio.Semaphore(args.concurrency)
    all_results: list[Result] = []
    report: list[dict] = []
    start = time.perf_counter()
    for host in hosts:
        print(f"\nScanning {host} ({len(ports)} ports)...")
        tasks = [scan_port(host, p, args.timeout, not args.no_banner, sem) for p in ports]
        results = []
        done = 0
        for coro in asyncio.as_completed(tasks):
            results.append(await coro)
            done += 1
            if sys.stderr.isatty() and done % 500 == 0:
                print(f"  {done}/{len(ports)}", end="\r", file=sys.stderr)
        results.sort(key=lambda r: r.port)
        print_results(results, args.show_closed)
        all_results.extend(results)
        entry = {"host": host,
                 "ports": [asdict(r) for r in results
                           if args.show_closed or r.state == "open"]}
        if args.os or args.syn:
            guess = await fingerprint_os(host, results, args.timeout, args.syn)
            print_os(guess, args.verbose)
            entry["os"] = asdict(guess)
        report.append(entry)

    elapsed = time.perf_counter() - start
    n_open = sum(r.state == "open" for r in all_results)
    print(f"\nDone: {len(hosts)} host(s), {n_open} open port(s) in {elapsed:.2f}s")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"Results written to {args.json}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Async TCP port scanner with banner grabbing. "
                    "Scan only systems you are authorized to test.")
    ap.add_argument("targets", nargs="+", help="hostname, IP, or CIDR (e.g. 192.168.1.0/28)")
    ap.add_argument("-p", "--ports", default="top100",
                    help="'top100' (default), '1-1024', '22,80,443', or a mix")
    ap.add_argument("-c", "--concurrency", type=int, default=500,
                    help="max simultaneous connections (default 500)")
    ap.add_argument("-t", "--timeout", type=float, default=2.5,
                    help="connect/read timeout in seconds (default 2.5; Windows takes ~2s to report a closed port)")
    ap.add_argument("--no-banner", action="store_true", help="skip banner grabbing")
    ap.add_argument("--show-closed", action="store_true", help="also list closed/filtered")
    ap.add_argument("--json", metavar="FILE", help="write results as JSON")
    ap.add_argument("--no-ping", action="store_true",
                    help="scan every address in a range, even ones that don't answer ping")
    ap.add_argument("-O", "--os", action="store_true",
                    help="guess the OS from ping TTL, banners and open ports")
    ap.add_argument("--syn", action="store_true",
                    help="also fingerprint the raw TCP SYN-ACK (implies -O; needs "
                         "scapy, admin rights, and Npcap on Windows)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show the evidence behind each OS guess")
    args = ap.parse_args()
    try:
        return asyncio.run(main_async(args))
    except ValueError as e:
        ap.error(str(e))
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
