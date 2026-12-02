# BIRD 2 asynchronous I/O validation

Linux, FreeBSD 14.4, OpenBSD 7.9 and NetBSD 10.2 ran native arm64 builds in isolated virtual machines. The existing test suite passed on all four systems. The BSD route test installed IPv4 and IPv6 prefixes, replaced them through a live reconfiguration, and checked the kernel tables again after daemon exit. FreeBSD used FIB 1. To repeat the route test, run `sh test/async-bsd.sh BUILD-DIRECTORY [FIB]` as root in a disposable BSD guest. Run `python3 test/async-config.py BUILD-DIRECTORY` to exercise concurrent parsing, nested wildcard includes, cancellation and timeouts.

## Injected delays

Each BSD fixture delayed one operation by four seconds and ran 40 separate `birdcl show status` commands. Values include client process startup.

| Native guest | Kernel scan p99 | Nested include p99 | Diagnostic file publication p99 |
| --- | ---: | ---: | ---: |
| OpenBSD 7.9 | 5.02 ms | 5.10 ms | 5.38 ms |
| NetBSD 10.2 | 3.81 ms | 3.64 ms | 3.50 ms |

On Linux, independent BGP peers with a three-second hold time stayed Established during four-second stalls in Netlink receive, configuration reads, log writes and SSH host-key verification. The slowest control-socket request across these four runs took 2.19 ms. A separate delayed nexthop-object read retained the learned IPv6 route and yielded a maximum of 2.38 ms over 72 requests. A delayed BFD thread handled removal and recreation of a session, with CLI p99 of 2.18 ms and both BGP peers still Established.

## Reconciliation and shutdown

- A failed send, a dump interrupted by the kernel and a missing ACK each recovered. A burst of 700 prefixes and 20 dual-stack reloads during a pending ACK converged to the last requested route types and prefixes.
- Linux installed an FDB entry and a VLAN/VNI mapping, changed the VNI on reload, and removed the mapping on EVPN withdrawal. Normal shutdown removed the FDB entry. IPv6 nexthop objects were removed after their referencing routes.
- The control socket answered 107 status requests while a shutdown deletion was delayed. Its p99 was 0.58 ms. Both address families retained their routes for `persist` and graceful restart and removed them on ordinary shutdown without `persist`.
- Manual MRT output completed with a nonempty file. Diagnostic tests checked route, protocol, resource, filter-bytecode and socket dumps. On OpenBSD, a 33-second file-operation delay produced an explicit timeout. The late write cleaned its temporary file and left the requested output path absent.

## Full-table replay and baseline

The Linux comparison used the same two-vCPU, 1280 MiB guest, dual-stack BGP replay and `-O2 -g` compiler flags for baseline `174d9a6ba` and the modified daemon. Cold FIB time runs from the start of the feed to verification of both kernel tables. The loop probe measured time from returning from the main poll to entering the next main poll, with one-millisecond histogram buckets. Each result is one complete run.

Both builds verified 1,075,771 IPv4 and 257,880 IPv6 prefixes on cold import and after each of two peer reconnects. All 257,880 IPv6 FIB routes referenced 81 distinct nexthop objects. The final downstream IPv4 and IPv6 route digests matched across builds.

| Measurement | Baseline | Modified |
| --- | ---: | ---: |
| Main-loop processing time, p99 upper bound | 5 ms | 1 ms |
| Longest measured loop processing interval | 4,908.27 ms | 827.03 ms |
| Cold dual-stack FIB verification | 19.92 s | 40.18 s |
| Peak daemon RSS | 490,228 KiB | 491,124 KiB |

The earlier debug baseline recorded a failure in BGP `pace_test:t_compact_prepolicy`. Full-table reconnection also exposed an uninitialized compact-table iterator list node. The modified daemon initializes the whole iterator, and `pace_test` passed in the final suites.
