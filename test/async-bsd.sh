#!/bin/sh
# Run with the native build directory on an isolated BSD guest as root.
# On FreeBSD a second argument selects the test FIB.
set -eu
build=$(cd "${1:?usage: async-bsd.sh BUILD-DIRECTORY [FIB]}" && pwd)
fib=${2:-0}
case "$(uname -s)" in
  FreeBSD) set -- -F "$fib"; ktable="kernel table $fib;" ;;
  OpenBSD|NetBSD) test "$fib" = 0; set --; ktable="" ;;
  *) echo "This test requires a BSD routing socket" >&2; exit 1 ;;
esac
netstat4=$(netstat "$@" -rn -f inet)
netstat6=$(netstat "$@" -rn -f inet6)
ipv4='^(192\.0\.2|198\.51\.100)(\.0)?/24[[:space:]]'
ipv6='^2001:db8:(12|13)::/64[[:space:]]'
if echo "$netstat4" | grep -Eq "$ipv4" || echo "$netstat6" | grep -Eq "$ipv6"; then
  echo "Test prefixes are already in use in FIB $fib" >&2
  exit 1
fi

work=$(mktemp -d)
daemon=
cleanup() {
  if test -n "$daemon" && kill -0 "$daemon" 2>/dev/null; then
    kill -TERM "$daemon"
    wait "$daemon" || :
  fi
  if test "${success:-0}" = 1; then
    rm -r "$work"
  else
    echo "Test files and daemon log retained in $work" >&2
  fi
}
trap cleanup EXIT
ctl() { "$build/birdcl" -s "$work/bird.ctl" "$@"; }
until_ready() {
  attempt=0
  until "$@"; do
    attempt=$((attempt + 1))
    if test "$attempt" -ge 15; then return 1; fi
    sleep 1
  done
}
check_routes() {
  v4=$(netstat "$@" -rn -f inet | awk -v pat="$ipv4" '$0 ~ pat {print $1}')
  v6=$(netstat "$@" -rn -f inet6 | awk -v pat="$ipv6" '$0 ~ pat {print $1}')
  test "$v6" = "$want6" && { test "$v4" = "$want4" || test "$v4" = "${want4%/24}.0/24"; }
}
cat > "$work/bird.conf" <<CONF
router id 192.0.2.1;
log stderr all;
protocol device {}
protocol static v4 { ipv4; route 192.0.2.0/24 blackhole; }
protocol static v6 { ipv6; route 2001:db8:12::/64 blackhole; }
protocol kernel k4 { ipv4 { export all; }; $ktable scan time 1; }
protocol kernel k6 { ipv6 { export all; }; $ktable scan time 1; }
CONF
"$build/bird" -d -s "$work/bird.ctl" -c "$work/bird.conf" > "$work/bird.log" 2>&1 &
daemon=$!
want4=192.0.2/24
want6=2001:db8:12::/64
until_ready check_routes "$@"
ctl 'show status' | grep -q 'Daemon is up'
sed -e 's/192\.0\.2\.0\/24/198.51.100.0\/24/' -e 's/db8:12/db8:13/' "$work/bird.conf" > "$work/new.conf"
ctl "configure check \"$work/new.conf\"" | grep -q 'Configuration OK'
ctl "configure \"$work/new.conf\"" | grep -q 'Reconfigured'
want4=198.51.100/24
want6=2001:db8:13::/64
until_ready check_routes "$@"
ctl down | grep -q 'Shutdown requested'
exited() { ! kill -0 "$daemon" 2>/dev/null; }
until_ready exited
wait "$daemon"
daemon=
want4=
want6=
check_routes "$@"
success=1
echo "$(uname -sr): IPv4/IPv6 install, reload, replacement and shutdown cleanup passed"
