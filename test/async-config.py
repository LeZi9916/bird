#!/usr/bin/env python3
"""Check control-socket responsiveness during slow configuration and include reads.

Usage: python3 test/async-config.py <build-directory>
"""

from contextlib import ExitStack, contextmanager
import errno
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


CONF = """router id 192.0.2.1;
log stderr all;
protocol static test_routes {
  ipv4;
  route 192.0.2.0/24 blackhole;
}
"""


def read_until(stream, *markers):
    output = b""
    while True:
        line = stream.readline()
        if not line:
            raise AssertionError(output)
        output += line
        if any(marker in output for marker in markers):
            return output
        if line.startswith(b"8002 "):
            raise AssertionError(output)


@contextmanager
def load_config(control, config, check=True):
    with socket.socket(socket.AF_UNIX) as connection, connection.makefile("rb") as stream:
        connection.settimeout(2)
        connection.connect(str(control))
        operation = "configure check" if check else "configure"
        connection.sendall(f'{operation} "{config}"\n'.encode())
        read_until(stream, b"Reading configuration")
        yield connection, stream


def open_fifo_writer(path):
    end = time.monotonic() + 2
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            return os.fdopen(fd, "w")
        except OSError as error:
            if error.errno != errno.ENXIO or time.monotonic() >= end:
                raise
            time.sleep(0.02)


def check_slow_config(control, client, config, fifo_path, contents):
    with load_config(control, config) as (_, check):
        samples = []
        end = time.monotonic() + 4
        while time.monotonic() < end:
            start = time.monotonic()
            response = subprocess.check_output([*client, "show status"], timeout=0.5)
            samples.append(time.monotonic() - start)
            assert b"Daemon is up and running" in response, response
            time.sleep(0.1)

        p99 = sorted(samples)[(99 * len(samples) + 99) // 100 - 1]
        assert p99 < 0.2, f"show status p99 exceeded 200 ms: {p99:.3f} s"

        with open_fifo_writer(fifo_path) as fifo:
            fifo.write(contents)
        read_until(check, b"Configuration OK")
        print(f"{config.name}: show status p99 {p99 * 1000:.1f} ms")


def check_interleaved_parser(control, client, work):
    paused = work / "paused.conf"
    fifo_path = work / "condition.fifo"
    os.mkfifo(fifo_path)
    depth = 300
    paused.write_text(
        "router id 192.0.2.1;\n"
        "log stderr all;\n"
        "protocol static { ipv4; }\n"
        "filter probe { if " + "(" * depth + "(net = 192.0.2.0/24) &&\n"
        'include "condition.fifo";\n'
        + ")" * depth + " then accept; reject; }\n"
        "protocol static {\n"
        "  ipv4 { import filter probe; };\n"
        "  route 192.0.2.0/24 blackhole;\n"
        "  route 198.51.100.0/24 blackhole;\n"
        "}\n"
    )
    other = work / "other.conf"
    other.write_text(CONF + "protocol static { ipv4; }\n")

    with load_config(control, paused, check=False) as (_, reconfigure):
        with open_fifo_writer(fifo_path) as fifo:
            with load_config(control, other) as (_, check):
                read_until(check, b"Configuration OK")
            result = subprocess.check_output(
                [*client, "show route where net = 192.0.2.0/24"], timeout=2
            )
            assert b"192.0.2.0/24" in result, result
            fifo.write("true\n")
        read_until(reconfigure, b"Reconfigured", b"Reconfiguration in progress")

    result = subprocess.check_output([*client, "show protocols"], timeout=2)
    names = {line.split()[0] for line in result.splitlines() if line.startswith(b"static")}
    assert names == {b"static1", b"static2"}, result
    result = subprocess.check_output([*client, "show route"], timeout=2)
    assert b"192.0.2.0/24" in result and b"198.51.100.0/24" not in result, result
    print("Suspended filter and automatic protocol names survived interleaved CLI and file parsing")


def check_cancelled_loads(control, work, valid):
    first = work / "cancel-first.fifo"
    second = work / "cancel-second.fifo"
    os.mkfifo(first)
    os.mkfifo(second)
    with ExitStack() as checks:
        checks.enter_context(load_config(control, first))
        with open_fifo_writer(first):
            checks.enter_context(load_config(control, second))
            with open_fifo_writer(second):
                checks.close()
                with load_config(control, valid) as (_, check):
                    read_until(check, b"Configuration OK")
    print("Disconnected checks released both configuration workers")


def check_superseded_load(control, work, valid):
    pending = work / "superseded.fifo"
    os.mkfifo(pending)
    with load_config(control, pending, check=False) as (_, earlier), open_fifo_writer(pending):
        with load_config(control, valid, check=False) as (_, later):
            read_until(earlier, b"Reconfiguration superseded")
            read_until(later, b"Reconfigured", b"Reconfiguration in progress")
    print("A newer reconfiguration cancelled the pending load")


def check_load_timeout(control, work, valid):
    pending = work / "timeout.fifo"
    os.mkfifo(pending)
    with load_config(control, pending) as (connection, check), open_fifo_writer(pending):
        connection.settimeout(35)
        result = read_until(check, b"8002 ")
        assert b"timed out" in result.lower(), result
    with load_config(control, valid) as (_, check):
        read_until(check, b"Configuration OK")
    print("An idle FIFO timed out and regular configuration loading recovered")


def check_bad_syntax(control, work):
    invalid = work / "invalid.conf"
    invalid.write_text(CONF + "router id ;\n")
    with load_config(control, invalid) as (_, check):
        read_until(check, b"syntax error")


def main():
    binaries = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="bird-async-") as directory:
        work = Path(directory) / "[config]"
        work.mkdir()
        config = work / "bird.conf"
        delayed = work / "delayed.conf"
        control = work / "bird.ctl"
        startup = work / "startup"
        startup.mkdir()
        (startup / "base.conf").write_text(CONF)
        config.write_text('include "startup/*.conf";\n')
        os.mkfifo(delayed)
        includes = work / "includes"
        includes.mkdir()
        (includes / "10.conf").write_text('include "slow.fifo";\n')
        (includes / "20.conf").write_text("protocol device { scan time INCLUDED; } # No trailing newline")
        (includes / "skip.conf").mkdir()
        nested = includes / "slow.fifo"
        os.mkfifo(nested)
        with_include = work / "with-include.conf"
        with_include.write_text('include "includes/*.missing";\ninclude "includes/*.conf";\n')

        client = [binaries / "birdcl", "-s", control]
        bird = subprocess.Popen(
            [binaries / "bird", "-f", "-c", config, "-s", control],
            stdout=subprocess.DEVNULL,
        )
        try:
            end = time.monotonic() + 3
            while not control.exists():
                if bird.poll() is not None or time.monotonic() >= end:
                    raise AssertionError("BIRD did not start")
                time.sleep(0.02)

            check_slow_config(control, client, delayed, delayed, CONF)
            check_slow_config(control, client, with_include, nested, CONF + "define INCLUDED = 120;\n")
            check_interleaved_parser(control, client, work)
            check_bad_syntax(control, work)
            check_cancelled_loads(control, work, config)
            check_superseded_load(control, work, config)
            check_load_timeout(control, work, config)

            subprocess.check_call([*client, "down"], timeout=1)
            assert bird.wait(timeout=3) == 0
        finally:
            if bird.poll() is None:
                bird.kill()
                bird.wait()


if __name__ == "__main__":
    main()
