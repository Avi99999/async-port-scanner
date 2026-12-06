# Async Port Scanner with Banner Grabbing & OS Fingerprinting

A fast TCP port scanner written in pure Python (`asyncio`, standard library only).
It finds open ports, grabs and identifies service banners, and makes an
evidence-based guess at the target's operating system.

> **Only scan systems you own or are explicitly authorized to test.**
> For a public practice target, the Nmap project permits scanning `scanme.nmap.org`.

## Features

- **Async TCP connect scanning:** hundreds of concurrent connections (default 500),
  with each port classified as `open`, `closed` or `filtered`.
- **Banner grabbing in two stages:**
  1. *Passive:* listen first, because SSH, FTP, SMTP, POP3 and similar services announce themselves.
  2. *Active:* send a probe that fits the port (HTTP `HEAD`, Redis `PING`, …).
- **Service identification** by matching banners against patterns for SSH, HTTP/S, FTP,
  SMTP, POP3, IMAP, MySQL, Redis, VNC and Telnet. If nothing matches, it uses the
  standard service name for that port.
- **TLS inspection:** reports the TLS version, cipher, certificate common name and expiry
  date. If the modern handshake fails it retries with legacy ciphers and marks the
  service `WEAK`, which catches old routers and IoT devices.
- **OS fingerprinting** (`-O`): scores several weak clues to reach one verdict
  with a confidence level (see below).
- **Host discovery:** for a CIDR range it pings every address at once and only
  port-scans the hosts that answer.
- **JSON output** grouped by host, for reports or pipelines.

## Usage

```bash
python portscan.py 127.0.0.1                         # top 100 ports
python portscan.py 192.168.1.10 -p 1-65535 -c 1000   # every port
python portscan.py 192.168.1.0/24 -O -v              # discover hosts + OS guess with evidence
python portscan.py host -p 22,80,443 --json out.json
```

| Flag | Meaning |
|---|---|
| `-p` | `top100` (default), ranges and lists such as `1-1024,8080` |
| `-c` | max simultaneous connections (default 500; use ~30 for fragile routers/IoT) |
| `-t` | connect/read timeout in seconds (default 2.5) |
| `-O` | OS fingerprinting |
| `--syn` | add a raw SYN-ACK fingerprint (needs Scapy, admin rights and Npcap on Windows) |
| `-v` | show the evidence behind each OS guess |
| `--no-ping` | scan every address in a range, even hosts that drop ICMP |
| `--no-banner` | port states only |
| `--show-closed` | also list closed and filtered ports |
| `--json FILE` | write results as JSON |

## Example

Against lab services running on localhost:

```
Scanning 127.0.0.1 (5 ports)...
  PORT       STATE     SERVICE     BANNER
  2121/tcp   open      ftp         220 (vsFTPd 3.0.5)
  2222/tcp   open      ssh         SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
  2525/tcp   open      smtp        220 mail.lab.local ESMTP Postfix
  8080/tcp   open      http        HTTP/1.0 200 OK | Server: SimpleHTTP/0.6 Python/3.12.4
  8443/tcp   open      https       [TLSv1.3 CN=lab.local] HTTP/1.0 200 OK | Server: SimpleHTTP/0.6 Python/3.12.4
```

An embedded router identified with `-O -v`:

```
  80/tcp     open      http        HTTP/1.0 302 Moved Temporarily | Server: Boa/0.94.13
  443/tcp    open      https       [TLSv1.2 AES256-GCM-SHA384 WEAK CN=econet] HTTP/1.0 302 ...
  OS guess: Network device (embedded Linux)  [confidence: high]
    - ping TTL 64 (initial 64, 0 hop(s)) -> Linux +2
    - ping TTL 64 (initial 64, 0 hop(s)) -> macOS/BSD +2
    - port 80: 'Boa/' -> Network device +3
    - port 443: 'CN=econet' -> Network device +3
```

## How OS fingerprinting works

Each clue adds points to an OS family (Windows, Linux, macOS/BSD or network device).
The highest total wins, and the gap to the runner-up sets the confidence level.

| Clue | What it shows | Admin needed? |
|---|---|---|
| **ICMP TTL** | Systems start at 64 (Linux/macOS), 128 (Windows) or 255 (network gear) and lose one per router hop | No |
| **Banners & TLS certificates** | Strings such as `Ubuntu`, `Microsoft-IIS`, `FreeBSD`, `Boa/`, `MikroTik`; the distro is reported when it shows up | No |
| **Open-port profile** | MSRPC/SMB/RDP point to Windows, AFP to Apple (capped so ports can't outweigh stronger clues) | No |
| **SYN-ACK layout** (`--syn`) | Order of the TCP options, window size and window scale in the reply to one raw SYN; each OS kernel builds this differently | Yes |

If the evidence can't tell two families apart (for example TTL 64 and nothing else),
the scanner reports `Linux or macOS/BSD (Unix-like)` with low confidence instead of guessing.

**Limitations:** these clues can be faked, firewalls that drop ICMP remove the TTL
clue, and NAT or load balancers can hide the real host. A TCP connect scan also shows
up in the target's logs; it is not a stealth scan.

## Tests

```bash
python -m pytest -q
```

The 14 tests cover port parsing, service signatures, the SYN-ACK classifier, OS scoring
on simulated hosts, and a live scan of throwaway banner services on `127.0.0.1`.

## Requirements

Python 3.10+. No third-party packages are needed. `--syn` optionally uses
[Scapy](https://scapy.net/) (plus [Npcap](https://npcap.com/) on Windows).
