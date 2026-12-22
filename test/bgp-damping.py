#!/usr/bin/env python3
"""Test BGP damping over loopback. Run the optional FIB test in a fresh Linux network namespace."""

import argparse
from contextlib import contextmanager
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

V4 = "198.51.100.0/24"
V6 = "2001:db8:1::/48"
OTHER6 = "2001:db8:2::/48"
OPTIONS = "half life 2; reuse 500; suppress 1600; max suppress time 4;"
DAMPING = "damping { " + OPTIONS + " };"
HOST = "127.0.0.1"


def wait_for(read, predicate, timeout=3):
    deadline = time.monotonic() + timeout
    while True:
        value = read()
        if predicate(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {predicate}, last result {str(value)[:2000]}")
        time.sleep(0.02)


def packet(kind, data=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(data), kind) + data


def attribute(flags, code, data):
    return bytes([flags, code, len(data)]) + data


def update(prefix, med=None, path=None, nexthop=None):
    """MED None denotes a withdrawal. Advertise two-octet ASNs and unicast NLRI."""
    net = ipaddress.ip_network(prefix)
    nlri = bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]
    if path is not None:
        nlri = struct.pack("!I", path) + nlri
    if med is None:
        if net.version == 4:
            return packet(2, struct.pack("!H", len(nlri)) + nlri + b"\0\0")
        attrs = attribute(128, 15, b"\0\2\1" + nlri)
        nlri = b""
    else:
        attrs = attribute(64, 1, b"\0") + attribute(64, 2, struct.pack("!BBH", 2, 1, 65001))
        attrs += attribute(128, 4, struct.pack("!I", med))
        if net.version == 4:
            attrs += attribute(64, 3, socket.inet_aton(nexthop or "192.0.2.1"))
        else:
            hop = socket.inet_pton(socket.AF_INET6, nexthop or "2001:db8:ffff::1")
            attrs += attribute(128, 14, b"\0\2\1\x10" + hop + b"\0" + nlri)
            nlri = b""
    return packet(2, struct.pack("!HH", 0, len(attrs)) + attrs + nlri)


def refresh(afi, subtype):
    return packet(5, struct.pack("!HBB", afi, subtype, 1))


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        assert chunk, "Unexpected peer disconnect"
        data += chunk
    return data


def receive(sock, kind):
    marker, length, received = struct.unpack("!16sHB", read_exact(sock, 19))
    data = read_exact(sock, length - 19)
    assert marker == b"\xff" * 16 and received == kind, (received, data.hex())
    return data


def peer(port, add_path=False, gr=False):
    def connect():
        try:
            return socket.create_connection((HOST, port), timeout=3)
        except ConnectionRefusedError:
            return None

    sock = wait_for(connect, bool)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    receive(sock, 1)
    # MP-BGP IPv4 and IPv6, route refresh and enhanced route refresh.
    caps = bytes.fromhex("01 04 0001 00 01 01 04 0002 00 01 02 00 46 00")
    if add_path:
        caps += bytes.fromhex("45 04 0001 01 02")
    if gr:
        caps += bytes.fromhex("40 0a 001e 0001 01 80 0002 01 80")
    options = bytes([2, len(caps)]) + caps
    body = struct.pack("!BHH4sB", 4, 65001, 90, socket.inet_aton("192.0.2.1"), len(options))
    sock.sendall(packet(1, body + options))
    receive(sock, 4)
    sock.sendall(packet(4))
    if gr:
        sock.sendall(packet(2, bytes(4)) + packet(2, bytes.fromhex("0000 0006 800f03 000201")))
    return sock


def read_reply(stream):
    result = []
    while True:
        line = stream.readline()
        assert line, "Unexpected control socket disconnect"
        result.append(line)
        if line[0:4].isdigit() and line[4:5] == b" ":
            return int(line[:4]), b"".join(result).decode()


class Router:
    def __init__(self, binary, work):
        self.binary = binary
        self.control = work / "bird.ctl"
        self.config = work / "bird.conf"
        self.ports = {}
        while len(self.ports) < 4:
            with socket.socket() as s:
                s.bind((HOST, 0))
                port = s.getsockname()[1]
                if port not in self.ports.values():
                    name = ("rfd", "plain", "observe", "multipath")[len(self.ports)]
                    self.ports[name] = port

    def session(self, name, opts, policy="all", v6=""):
        # BIRD's connection locks also include the remote port. Give each
        # passive session its own port pair on the same loopback address.
        return f"""
protocol bgp {name} {{
  local {HOST} port {self.ports[name]} as 65000;
  neighbor {HOST} port {self.ports[name]} as 65001;
  multihop 2;
  strict bind;
  passive;
  error wait time 1, 2;
  ipv4 {{ import {policy}; export none; {opts} }};
  {v6}
}}
"""

    def write(self, policy="all", monitor=False, limit=100000):
        options = OPTIONS + f" limit {limit};" + (" monitor on;" if monitor else "")
        v6 = "ipv6 { next hop address 2001:db8::9; import all; export none; import table on;" \
             " damping { " + options + " change penalty 1000; }; };"
        self.config.write_text(
            "router id 192.0.2.9;\nprotocol device {}\n"
            + self.session("rfd", "damping { " + options + " };", policy, v6)
            + self.session("plain", "")
            + self.session("observe", "damping { " + OPTIONS + " monitor on; limit 1; };")
            + self.session("multipath", "add paths rx; " + DAMPING)
        )

    def check_config(self):
        cases = [
            ("damping on;", ""),
            ("import table on; damping { change penalty 0; };", ""),
            ("damping off; import table off;", ""),
            ("damping on; import table off;", "requires an import table"),
            ("damping { half life 0; };", "half life"),
            ("damping { reuse 12000; };", "thresholds"),
            ("damping { max suppress time 60; };", "too short"),
            ("damping { withdraw penalty 0; };", "withdrawal penalty"),
            ("damping { change penalty 1000001; };", "change penalty"),
            ("damping { limit 0; };", "history limit"),
        ]
        configs = [(self.session("rfd", opts), error) for opts, error in cases]
        enabled = self.session("rfd", DAMPING)
        configs += [(enabled.replace("as 65001", "as 65000"), "external BGP"),
                    (enabled.replace("ipv4 {", "ipv4 multicast {"), "unicast")]
        template = enabled.replace("protocol bgp rfd", "template bgp rfd_base")
        configs.append((template + "protocol bgp child from rfd_base {"
                        " ipv4 { damping off; import table off; }; }", ""))
        for body, error in configs:
            self.config.write_text("router id 192.0.2.9;\n" + body)
            r = subprocess.run([self.binary, "-p", "-c", self.config], timeout=5,
                               text=True, capture_output=True)
            assert (r.returncode != 0) == bool(error) and error in r.stderr, (body, r)
        print("Configuration defaults, limits, incompatible peers and channels passed")

    def cli(self, command, restricted=False, expected_error=None):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(str(self.control))
            with s.makefile("rb") as stream:
                assert read_reply(stream)[0] == 1
                if restricted:
                    s.sendall(b"restrict\n")
                    assert read_reply(stream)[0] == 16
                s.sendall(command.encode() + b"\n")
                code, reply = read_reply(stream)
                if expected_error:
                    assert code == expected_error, (command, code, reply)
                else:
                    assert code < 8000, (command, code, reply)
                return reply

    def expect(self, command, text, timeout=3):
        try:
            return wait_for(lambda: self.cli(command), lambda out: text in out, timeout)
        except AssertionError as ex:
            raise AssertionError((command, text, str(ex))) from ex

    @contextmanager
    def daemon(self):
        proc = subprocess.Popen([self.binary, "-d", "-c", self.config, "-s", self.control])
        try:
            wait_for(self.control.exists, bool)
            yield
        finally:
            proc.terminate()
            try:
                status = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            assert status == 0, status

    def run(self):
        self.check_config()
        self.write()
        with self.daemon(), peer(self.ports["rfd"], gr=True) as source, peer(self.ports["plain"]) as plain, \
                peer(self.ports["observe"]) as observe, peer(self.ports["multipath"], add_path=True) as paths:
            for name in self.ports:
                self.expect(f"show protocols {name}", "Established")
            check_damping(self, source, plain, observe)
            check_monitor_switch(self, source)
            check_clear_during_refresh(self, source)
            check_policy_during_refresh(self, source)
            check_live_limit(self, source)
            check_paths(self, paths)
            check_walk(self, paths)
            check_restart(self, source)


def check_damping(r, source, plain, observe):
    main4 = "show route table master4 protocol rfd all"
    main6 = "show route table master6 protocol rfd all"
    raw4 = "show route import table rfd.ipv4 all"
    raw6 = "show route import table rfd.ipv6 all"
    show = "show bgp damping rfd"
    source.sendall(update(V4) + update(V4, 11) * 2)
    r.expect(main4, "BGP.med: 11")
    assert V4 not in r.cli(show)
    source.sendall(update(V4) * 2 + update(V4, 12))
    r.expect(main4, "BGP.med: 12")
    assert "history" in r.cli(show)
    source.sendall(update(V4) + update(V4, 13))
    r.expect(raw4, "BGP.med: 13")
    assert V4 not in r.cli(main4)
    assert "suppressed" in r.cli(show, restricted=True)
    r.cli("clear bgp damping rfd " + V4, restricted=True, expected_error=8007)
    assert "suppressed" in r.cli(show + " " + V4)

    # A replacement while suppressed extends the penalty and replaces the raw path.
    source.sendall(update(V4, 14))
    r.expect(raw4, "BGP.med: 14")
    start = time.monotonic()
    r.cli("reload in rfd")
    r.write("filter { bgp_local_pref = 321; accept; }")
    r.cli("configure")
    r.expect("show protocols rfd", "Established")
    assert V4 not in r.cli(main4)

    # The same prefix from other neighbors stays usable. Monitor mode records
    # a suppression but never removes it. A full history still passes withdrawals.
    for s in (plain, observe):
        s.sendall((update(V4, 31) + update(V4)) * 3 + update(V4, 32))
    r.expect("show route protocol plain all", "BGP.med: 32")
    r.expect("show route protocol observe all", "BGP.med: 32")
    assert "Route damping:" not in r.cli("show protocols all plain")
    assert "would suppress" in r.cli("show bgp damping observe")
    second = "203.0.113.0/24"
    observe.sendall(update(second, 32) + update(second))
    r.expect("show protocols all observe", "1 skipped")
    assert second not in r.cli("show route protocol observe")

    # Full IPv6 import table, implicit withdrawals and enhanced route refresh.
    source.sendall(b"".join(update(V6, med) for med in (21, 22, 23)))
    r.expect(raw6, "BGP.med: 23")
    assert V6 not in r.cli(main6)
    assert "suppressed" in r.cli(show + " " + V6)
    source.sendall(refresh(2, 1) + update(V6, 23) + refresh(2, 2) + update(OTHER6, 24))
    r.expect(main6, "BGP.med: 24")
    assert V6 not in r.cli(main6)
    assert "Cleared 1" in r.cli("clear bgp damping rfd " + V6)
    r.expect(main6, "BGP.med: 23")
    assert V4 not in r.cli(main4)

    source.sendall((update(V6) + update(V6, 23)) * 2 + update(V6))
    source.sendall(b"".join(update(OTHER6, med) for med in (25, 26)))
    r.expect(raw6, "BGP.med: 26")
    assert V6 not in r.cli(raw6)
    source.sendall(refresh(2, 1) + refresh(2, 2))
    wait_for(lambda: r.cli(raw6), lambda out: OTHER6 not in out)
    result = r.expect(main4, "BGP.local_pref: 321", timeout=6)
    elapsed = time.monotonic() - start
    assert "BGP.med: 14" in result and 3.5 < elapsed < 6, (elapsed, result)
    assert "history" in r.cli(show + " " + V4)
    wait_for(lambda: r.cli(show), lambda out: V6 not in out and OTHER6 not in out, 4)
    assert V6 not in r.cli(main6) and OTHER6 not in r.cli(main6)
    print(f"Dual-stack suppression, policy reload, refresh, latest path reuse ({elapsed:.3f}s) passed")


def check_monitor_switch(r, source):
    show = "show bgp damping rfd"
    main4 = "show route table master4 protocol rfd all"
    main6 = "show route table master6 protocol rfd all"
    source.sendall((update(V4) + update(V4, 61)) * 3 + (update(V6) + update(V6, 62)) * 3)
    r.expect("show route import table rfd.ipv6 all", "BGP.med: 62")
    assert r.cli(show).count("suppressed") == 2
    assert V4 not in r.cli(main4) and V6 not in r.cli(main6)

    # Both modes use the same penalty history. No new UPDATE or session
    # establishment is needed to apply the new mode in either direction.
    r.write(monitor=True)
    r.cli("configure")
    assert r.cli(show).count("would suppress") == 2
    r.expect(main4, "BGP.med: 61")
    r.expect(main6, "BGP.med: 62")
    r.write()
    r.cli("configure")
    wait_for(lambda: r.cli(main4), lambda out: V4 not in out)
    wait_for(lambda: r.cli(main6), lambda out: V6 not in out)
    result = r.cli(show)
    assert "would suppress" not in result and result.count("suppressed") == 2
    source.sendall(update(V6, 63))
    r.expect("show route import table rfd.ipv6 all", "BGP.med: 63")
    assert V6 not in r.cli(main6)
    r.cli("clear bgp damping rfd", expected_error=9001)
    r.cli("clear bgp damping rfd all path 0", expected_error=9001)
    r.cli("clear bgp damping rfd all", restricted=True, expected_error=8007)
    assert r.cli(show + " all").count("suppressed") == 2
    assert "Cleared 2" in r.cli("clear bgp damping rfd all")
    # birdc and birdcl hide text on the terminating 0000 line.
    assert r.cli(show).startswith("1029-No damping history\n")
    r.expect(main4, "BGP.med: 61")
    r.expect(main6, "BGP.med: 63")
    print("Live monitoring changes preserved both histories and the original TCP session")


def check_clear_during_refresh(r, source):
    main4 = "show route table master4 protocol rfd all"
    main6 = "show route table master6 protocol rfd all"
    raw4 = "show route import table rfd.ipv4 all"
    source.sendall((update(V4) + update(V4, 71)) * 3 + (update(V6) + update(V6, 72)) * 3)
    r.expect("show route import table rfd.ipv6 all", "BGP.med: 72")
    assert r.cli("show bgp damping rfd").count("suppressed") == 2

    # Neither a new policy nor a pending refresh may be bypassed by a
    # manual clear. The other prefix is a barrier for the beginning of RR.
    r.write("none")
    r.cli("configure")
    source.sendall(refresh(2, 1) + update(OTHER6, 73))
    r.expect(main6, "BGP.med: 73")
    assert "Cleared 2" in r.cli("clear bgp damping rfd all")
    assert V4 not in r.cli(main4) and V6 not in r.cli(main6)
    assert "BGP.med: 71" in r.cli(raw4)
    source.sendall(update(V6, 72) + refresh(2, 2))
    r.expect(main6, "BGP.med: 72")
    r.write()
    r.cli("configure")
    r.expect(main4, "BGP.med: 71")
    assert "No damping history" in r.cli("show bgp damping rfd")
    print("Manual clearing honored a rejecting filter and a pending refresh")


def check_policy_during_refresh(r, source):
    main = "show route table master4 protocol rfd all"
    raw = "show route import table rfd.ipv4 all"
    omitted = "198.51.101.0/24"
    marker = "203.0.113.0/24"
    source.sendall(update(omitted, 81) + refresh(1, 1) + update(marker, 82))
    r.expect(main, "BGP.med: 82")

    # The peer has confirmed only the marker. Reapply policy to the other
    # two active paths without treating that reload as a confirmation.
    r.write(f"filter {{ if net = {V4} then reject; bgp_local_pref = 456; accept; }}")
    r.cli("configure")
    result = wait_for(lambda: r.cli(main),
                      lambda out: V4 not in out and out.count("BGP.local_pref: 456") == 2)
    assert omitted in result and marker in result and V4 in r.cli(raw)
    r.write()
    r.cli("configure")
    result = wait_for(lambda: r.cli(main), lambda out: "BGP.local_pref: 456" not in out)
    assert V4 not in result and omitted in result
    source.sendall(update(V4, 71) + refresh(1, 2))
    result = wait_for(lambda: r.cli(main), lambda out: V4 in out and omitted not in out)
    assert marker in result and omitted not in r.cli(raw)
    assert "No damping history" in r.cli("show bgp damping rfd")
    print("Policy reload during refresh rejected, updated and pruned stale paths correctly")


def check_live_limit(r, source):
    show = "show bgp damping rfd"
    stats = "show protocols all rfd"
    main = "show route table master4 protocol rfd all"
    second = "203.0.113.0/24"
    r.write(limit=1)
    r.cli("configure")
    source.sendall((update(V4) + update(V4, 91)) * 2 + update(second) + update(second, 92))
    r.expect(main, "BGP.med: 92")
    assert "1/1 paths, 1 suppressed" in r.cli(stats) and second not in r.cli(show)
    r.write(limit=2)
    r.cli("configure")
    source.sendall((update(second) + update(second, 93)) * 2)
    r.expect(stats, "2/2 paths, 2 suppressed")
    r.write(limit=1)
    r.cli("configure")
    assert "2/1 paths, 2 suppressed" in r.cli(stats)
    assert V4 not in r.cli(main) and second not in r.cli(main)
    assert "Cleared 2" in r.cli("clear bgp damping rfd all")
    source.sendall(update(second, 94))
    r.expect(main, "BGP.med: 94")
    assert "1/1 paths, 0 suppressed" in r.cli(stats)
    r.cli("clear bgp damping rfd all")
    r.write()
    r.cli("configure")
    print("Live history limit changes preserved the session and existing holds")


def check_paths(r, sock):
    main = "show route protocol multipath all"
    show = "show bgp damping multipath " + V4
    sock.sendall(update(V4, 41, 101) + update(V4, 42, 202))
    r.expect(main, "BGP.med: 42")
    sock.sendall((update(V4, path=101) + update(V4, 43, 101)) * 2)
    r.expect(show, "path 101")
    assert "BGP.med: 43" not in r.cli(main) and "BGP.med: 42" in r.cli(main)
    sock.sendall((update(V4, path=202) + update(V4, 44, 202)) * 2)
    r.expect(show, "path 202")
    assert V4 not in r.cli(main)
    assert "Cleared 1" in r.cli("clear bgp damping multipath " + V4 + " path 101")
    assert "BGP.med: 43" in r.cli(main) and "BGP.med: 44" not in r.cli(main)
    assert "path 101" not in r.cli(show) and "path 202" in r.cli(show + " path 202")
    assert "Cleared 1" in r.cli("clear bgp damping multipath " + V4)
    r.expect(main, "BGP.med: 44")
    # Both endpoints of the unsigned path ID range are valid on the wire.
    for path in (0, 0xffffffff):
        sock.sendall(update(V4, 45, path) + (update(V4, path=path) + update(V4, 46, path)) * 2)
        r.expect(f"{show} path {path}", "suppressed")
    assert "Cleared 1" in r.cli(f"clear bgp damping multipath {V4} path 4294967295")
    assert "path 0 " in r.cli(show) and "path 4294967295 " not in r.cli(show)
    assert "Cleared 1" in r.cli(f"clear bgp damping multipath {V4} path 0")
    print("ADD-PATH isolation, unsigned path IDs, restricted CLI and selective clearing passed")


def check_walk(r, sock):
    # Exceed the CLI write budget and force history hash growth. Keep a slow
    # reader around during shutdown and abandon another in mid-command.
    size = 4096
    prefixes = [f"100.64.{i // 256}.{i % 256}/32" for i in range(size)]
    churn = b"".join(update(n, 45, 1) + update(n, path=1) for n in prefixes)
    sock.sendall(churn)
    r.expect("show protocols all multipath", f"{size}/100000 paths")
    result = r.cli("show bgp damping multipath")
    records = re.findall(r"ipv4 (\S+) path 1 penalty", result)
    assert len(records) == size and set(records) == set(prefixes)
    assert "No damping history" in r.cli("show bgp damping multipath " + V4)
    assert f"Cleared {size} damping records" in r.cli("clear bgp damping multipath all")
    assert "Cleared 0 damping records" in r.cli("clear bgp damping multipath all")
    assert "No damping history" in r.cli("show bgp damping multipath")
    sock.sendall(churn)
    r.expect("show protocols all multipath", f"{size}/100000 paths")
    for abandon in (True, False):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(str(r.control))
            with client.makefile("rb") as stream:
                assert read_reply(stream)[0] == 1
                client.sendall(b"show bgp damping multipath\n")
                assert stream.readline().startswith(b"1029-")
                if abandon:
                    continue
                r.cli("disable multipath")
                r.expect("show protocols multipath", "down")
                assert read_reply(stream)[0] in (0, 8004)
    print("Paginated 4096 histories, client disconnect and channel shutdown passed")


def check_restart(r, source):
    source.sendall((update(V4) + update(V4, 51)) * 3)
    r.expect("show bgp damping rfd", "suppressed")
    source.close()
    r.expect("show protocols all rfd", "Neighbor GR:")
    with peer(r.ports["rfd"], gr=True) as new:
        r.expect("show protocols rfd", "Established")
        assert V4 not in r.cli("show bgp damping rfd")
        new.sendall(update(V4, 52))
        r.expect("show route protocol rfd all", "BGP.med: 52")
    print("Graceful session restart reset the old history and pending releases")


def check_defaults(r):
    """Run with the real BGP defaults until the last penalty is forgotten."""
    v6 = "ipv6 { next hop address 2001:db8::9; import all; export none; import table on; damping on; };"
    r.config.write_text("router id 192.0.2.9;\nprotocol device {}\n"
                        + r.session("rfd", "damping on;", v6=v6))
    show = "show bgp damping rfd"
    main4 = "show route table master4 protocol rfd all"
    main6 = "show route table master6 protocol rfd all"
    once = "203.0.113.0/24"
    with r.daemon(), peer(r.ports["rfd"]) as source:
        r.expect("show protocols rfd", "Established")
        source.sendall(update(V4, 1) + update(V6, 2) + update(OTHER6, 3) + update(once, 4))
        r.expect(main4, "BGP.med: 4")
        assert "No damping history" in r.cli(show)
        start = time.monotonic()
        # Leave one path withdrawn, two announced and a fourth below the
        # suppress threshold. Exercise both capped and uncapped decay.
        source.sendall((update(V4) + update(V4, 11)) * 15 + (update(V6) + update(V6, 12)) * 15
                       + (update(OTHER6) + update(OTHER6, 13)) * 15 + update(OTHER6)
                       + update(once) + update(once, 14))
        r.expect(main4, "BGP.med: 14")
        stats = r.cli("show protocols all rfd")
        assert stats.count("suppress 12000, reuse 750") == 2
        assert stats.count("half life 900 s, max suppress time 3600 s") == 2

        def elapsed():
            return time.monotonic() - start

        def until(target):
            while elapsed() < target:
                source.sendall(packet(4))
                time.sleep(max(0, min(20, target - elapsed())))

        # The default history floor is 250. The single withdrawal reaches
        # it at 1800 s, the saturated paths after another log2(3) half-lives
        # following reuse. Check both sides of each transition.
        expiry = 3600 + 900 * math.log2(3)
        for target in (0, 60, 300, 600, 900, 1200, 1500, 1799, 1801, 2100, 2400,
                       2700, 3000, 3300, 3599, 3601, 3900, 4200, 4500, 4800, expiry - 1, expiry + 1):
            if target == 3601:
                r.expect(main4, "BGP.med: 11", timeout=5)
                r.expect(main6, "BGP.med: 12", timeout=5)
                print(f"Dual-stack automatic reuse at {elapsed():.3f} s", flush=True)
                assert 3599.9 <= elapsed() < 3604
            until(target)
            history = r.cli(show)
            t = elapsed()
            received4, received6 = r.cli(main4), r.cli(main6)
            assert "BGP.med: 14" in received4 and OTHER6 not in received6
            assert (V4 in received4) == (target > 3600)
            assert (V6 in received6) == (target > 3600)
            assert (once in history) == (target < 1800)
            for prefix in (V4, V6, OTHER6):
                if target > expiry:
                    assert prefix not in history
                    continue
                line = next(line for line in history.splitlines() if prefix + " path " in line)
                penalty = int(re.search(r"penalty (\d+)", line)[1])
                assert abs(penalty - 12000 * 2 ** (-t / 900)) <= 2, (line, t)
                assert ("suppressed" in line) == (target < 3600)
            print(f"{t:.3f} s  {history.strip()}", flush=True)
    print("Default decay, maximum hold, dual-stack reuse and history collection passed")


def bmp_event(station):
    """Read one pre- or post-policy UPDATE from the local BMP collector."""
    while True:
        version, size, kind = struct.unpack("!BIB", read_exact(station, 6))
        assert version == 3 and size >= 6
        if kind in (3, 4):  # Peer Up and Initiation
            read_exact(station, size - 6)
            continue
        assert kind == 0
        peer_header = read_exact(station, 42)
        policy = "post" if peer_header[1] & 0x40 else "pre"
        data = receive(station, 2)
        assert size == 6 + 42 + 19 + len(data)
        length = int.from_bytes(data[:2], "big")
        withdrawn, data = data[2:2 + length], data[2 + length:]
        length = int.from_bytes(data[:2], "big")
        attrs, nlri = data[2:2 + length], data[2 + length:]
        med = None
        prefix = V4
        while attrs:
            flags, code = attrs[:2]
            pos = 4 if flags & 16 else 3
            end = pos + int.from_bytes(attrs[2:pos], "big")
            value, attrs = attrs[pos:end], attrs[end:]
            if code == 4:
                med = int.from_bytes(value, "big")
            elif code == 14:  # MP_REACH_NLRI
                prefix, nlri = V6, value[5 + value[3]:]
            elif code == 15:  # MP_UNREACH_NLRI
                prefix, withdrawn = V6, value[3:]
        if not nlri and not withdrawn:  # End-of-RIB
            return policy, prefix, "eor"
        net = ipaddress.ip_network(prefix)
        assert (nlri or withdrawn) == bytes([net.prefixlen]) + net.network_address.packed[:net.prefixlen // 8]
        assert bool(withdrawn) == (med is None)
        return policy, prefix, med


def check_bmp(r):
    damping = "damping { half life 60; reuse 500; suppress 1600; max suppress time 120; change penalty 2000; };"
    v6 = ("ipv6 { next hop address 2001:db8::9; import all; export none; import table on; "
          + damping + " };")
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(5)
        bmp = f"""
protocol bmp collector {{
  station address ip {HOST} port {listener.getsockname()[1]};
  monitoring rib in pre_policy;
  monitoring rib in post_policy;
}}
"""
        r.config.write_text("router id 192.0.2.9;\nprotocol device {}\n" + bmp + r.session("rfd", damping, v6=v6))
        with r.daemon(), listener.accept()[0] as station, peer(r.ports["rfd"]) as source:
            station.settimeout(5)

            def expect(views):
                # One path per family, MED None denotes a withdrawal.
                wanted = {(view, n, med) for view, med in views.items() for n in (V4, V6)}
                actual = {bmp_event(station) for _ in wanted}
                assert actual == wanted, (actual, wanted)

            def send(med):
                source.sendall(update(V4, med) + update(V6, med))

            # Finish the initial empty table feeds before announcing paths.
            expect({"pre": "eor", "post": "eor"})
            r.expect("show protocols rfd", "Established")
            send(1)
            expect({"pre": 1, "post": 1})
            send(2)
            expect({"pre": 2, "post": None})
            send(3)
            expect({"pre": 3})
            r.cli("clear bgp damping rfd all")
            expect({"post": 3})
            send(4)
            expect({"pre": 4, "post": None})
            source.sendall(refresh(1, 1) + refresh(1, 2) + refresh(2, 1) + refresh(2, 2))
            expect({"pre": None})
            assert "Cleared 2" in r.cli("clear bgp damping rfd all")
            send(5)
            expect({"pre": 5, "post": 5})
            send(None)
            expect({"pre": None, "post": None})
    print("BMP pre-policy and post-policy updates, holds, release and refresh pruning passed")


def check_fib(r, work):
    """Two eBGP sources, an iBGP receiver and an isolated Linux kernel table."""
    if sys.platform != "linux" or socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("Run the FIB test in a fresh Linux network namespace using unshare -n")

    def ip(*args):
        return subprocess.check_output(["ip", *args], text=True, timeout=5)

    ip("link", "set", "lo", "up")
    ip("link", "add", "rfdhop", "type", "dummy")
    ip("link", "set", "rfdhop", "up")
    ip("addr", "add", "192.0.2.254/24", "dev", "rfdhop")
    ip("-6", "addr", "add", "2001:db8:ffff::fe/64", "dev", "rfdhop", "nodad")

    def fib():
        routes = [route for af in ("-4", "-6")
                  for route in json.loads(ip(af, "-j", "route", "show", "table", "all", "proto", "bird"))
                  if str(route.get("table")) == "209"]
        return {route["dst"]: route.get("gateway") for route in routes}

    def link(local, remote, sending):
        mode = "passive;" if sending else "connect delay time 1; connect retry time 1;"
        policy = ("import none; export where source = RTS_BGP; next hop keep on;"
                  if sending else "import all; export none;")
        return f"""
protocol bgp linkpeer {{
  local {HOST} port {local} as 65000;
  neighbor {HOST} port {remote} as 65000;
  strict bind;
  {mode}
  ipv4 {{ {policy} }};
  ipv6 {{ next hop address 2001:db8:ffff::fe; {policy} }};
}}
"""

    work.mkdir()
    receiver = Router(r.binary, work)
    a, b = r.ports["observe"], r.ports["multipath"]
    common = """
protocol device {}
protocol direct connected { ipv4; ipv6; interface "rfdhop"; }
"""
    kernel = """
protocol kernel k4 { kernel table 209; ipv4 { import none; export where source = RTS_BGP; }; }
protocol kernel k6 { kernel table 209; ipv6 { import none; export where source = RTS_BGP; }; }
"""
    damping = ("damping { half life 3; reuse 500; suppress 1600; max suppress time 6;"
               " withdraw penalty 2000; change penalty 1600; };")
    policy = "filter { bgp_local_pref = 200; accept; }"
    v6 = ("ipv6 { next hop address 2001:db8:ffff::fe; import table on; import "
          + policy + "; export none; " + damping + " };")
    config = ("router id 192.0.2.9;\n" + common + kernel + link(a, b, True)
              + r.session("rfd", damping, policy, v6) + r.session("plain", ""))
    r.config.write_text(config)
    receiver.config.write_text("router id 192.0.2.10;\n" + common + link(b, a, False))
    remote4 = "show route table master4 protocol linkpeer all"
    remote6 = "show route table master6 protocol linkpeer all"

    with r.daemon(), receiver.daemon(), peer(r.ports["rfd"]) as source, peer(r.ports["plain"]) as backup:
        r.expect("show protocols linkpeer", "Established", timeout=8)
        backup.sendall(update(V4, 3, nexthop="192.0.2.2"))
        source.sendall(update(V4, 1) + update(V6, 2))
        receiver.expect(remote4, "BGP.next_hop: 192.0.2.1")
        receiver.expect(remote6, "BGP.next_hop: 2001:db8:ffff::1")
        wait_for(fib, lambda routes: routes == {V4: "192.0.2.1", V6: "2001:db8:ffff::1"})

        # Suppress a replacement and a re-announcement. Only IPv4 has a backup.
        source.sendall(update(V4, 4, nexthop="192.0.2.3") + update(V6)
                       + update(V6, 5, nexthop="2001:db8:ffff::3"))
        r.expect("show route import table rfd.ipv6 all", "BGP.med: 5")
        assert r.cli("show bgp damping rfd").count("suppressed") == 2
        receiver.expect(remote4, "BGP.next_hop: 192.0.2.2")
        wait_for(lambda: receiver.cli(remote6), lambda out: V6 not in out)
        wait_for(fib, lambda routes: routes == {V4: "192.0.2.2"})

        # Change recursive resolution during the hold. On reuse the receiver
        # sees the peer's NEXT_HOP while the FIB needs the new immediate gateway.
        r.config.write_text(config + "protocol static resolver { ipv4; route 192.0.2.3/32 via 192.0.2.4; }\n")
        r.cli("configure")
        r.expect("show route protocol resolver", "via 192.0.2.4")
        assert fib() == {V4: "192.0.2.2"}
        receiver.expect(remote4, "BGP.next_hop: 192.0.2.3", timeout=8)
        receiver.expect(remote6, "BGP.next_hop: 2001:db8:ffff::3", timeout=8)
        wait_for(fib, lambda routes: routes == {V4: "192.0.2.4", V6: "2001:db8:ffff::3"})

    assert not fib()
    print("Kernel and iBGP failover, withdrawal, recursive next hop, automatic reuse and shutdown passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="BIRD build directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--fib", action="store_true", help="run the Linux FIB test under unshare -n")
    mode.add_argument("--bmp", action="store_true", help="verify both BMP views with a loopback collector")
    mode.add_argument("--defaults", action="store_true", help="run the 84-minute default timer test")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bird-rfd-") as directory:
        router = Router(args.build.resolve() / "bird", Path(directory))
        if args.fib:
            check_fib(router, Path(directory) / "receiver")
        elif args.bmp:
            check_bmp(router)
        elif args.defaults:
            check_defaults(router)
        else:
            router.run()
