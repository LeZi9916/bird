#!/usr/bin/env python3
"""Run against a BIRD build with BGP enabled. Uses only loopback and a private control socket."""

import ipaddress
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


def update(prefix, med=None, path=None):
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
            attrs += attribute(64, 3, socket.inet_aton("192.0.2.1"))
        else:
            hop = socket.inet_pton(socket.AF_INET6, "2001:db8:ffff::1")
            attrs += attribute(128, 14, b"\0\2\1\x10" + hop + b"\0" + nlri)
            nlri = b""
    return packet(2, struct.pack("!HH", 0, len(attrs)) + attrs + nlri)


def refresh(afi, subtype):
    return packet(5, struct.pack("!HBB", afi, subtype, 1))


def receive(sock, kind):
    def read(n):
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            assert chunk, "Unexpected BGP disconnect"
            data += chunk
        return data

    marker, length, received = struct.unpack("!16sHB", read(19))
    data = read(length - 19)
    assert marker == b"\xff" * 16 and received == kind, (received, data.hex())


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

    def write(self, policy="all"):
        v6 = "ipv6 { next hop address 2001:db8::9; import all; export none; import table on;" \
             " damping { " + OPTIONS + " change penalty 1000; }; };"
        self.config.write_text(
            "router id 192.0.2.9;\nlog stderr all;\nprotocol device {}\n"
            + self.session("rfd", DAMPING, policy, v6)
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

    def run(self):
        self.check_config()
        self.write()
        proc = subprocess.Popen([self.binary, "-f", "-c", self.config, "-s", self.control])
        try:
            wait_for(self.control.exists, bool)
            with peer(self.ports["rfd"], gr=True) as source, peer(self.ports["plain"]) as plain, \
                    peer(self.ports["observe"]) as observe, peer(self.ports["multipath"], add_path=True) as paths:
                for name in self.ports:
                    self.expect(f"show protocols {name}", "Established")
                check_damping(self, source, plain, observe)
                check_paths(self, paths)
                check_walk(self, paths)
                check_restart(self, source)
        finally:
            proc.terminate()
            try:
                assert proc.wait(timeout=5) == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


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
    print("ADD-PATH isolation, restricted CLI and selective clearing passed")


def check_walk(r, sock):
    # Exceed the CLI write budget and force history hash growth. Keep a slow
    # reader around during shutdown and abandon another in mid-command.
    size = 4096
    prefixes = [f"100.64.{i // 256}.{i % 256}/32" for i in range(size)]
    sock.sendall(b"".join(update(n, 45, 1) + update(n, path=1) for n in prefixes))
    r.expect("show protocols all multipath", f"{size}/100000 paths")
    result = r.cli("show bgp damping multipath")
    records = re.findall(r"ipv4 (\S+) path 1 penalty", result)
    assert len(records) == size and set(records) == set(prefixes)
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


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="bird-rfd-") as directory:
        Router(Path(sys.argv[1]).resolve() / "bird", Path(directory)).run()
