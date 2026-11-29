# Custom C TCP scanner (no Nmap)

`host_discovery.h` discovers responsive hosts via ICMP.
`port_scan.h` scans TCP ports using only C/POSIX sockets and poll. No Nmap executable, libxml2, shell command,
UDP scan, service detection, or version probes are used.

## Build and run

```
make
./myscan 192.168.2
./myscan 192.168.2 1 10
make test
```

Only scan networks you own or are authorized to test. The arguments are a
three-octet prefix and optional inclusive host range, NOT CIDR. Ping discovery
runs first; only its live IPs are passed to the TCP stage. Existing ping settings
remain batch 128 / timeout 1000 ms.

TCP defaults: ports 1..65535, concurrency 128, per-port monotonic deadline
300 ms. Each host is processed sequentially; ports within that host are checked
concurrently. Full scans can take time, especially with filtered ports. Live
ports are printed as found and a final summary is printed afterward.

Reverse names use synchronous getnameinfo(NI_NAMEREQD), not NetBIOS or mDNS
device discovery. Missing names print `unknown`. DNS lookup duration is controlled
by the system resolver, NOT the per-port timeout, and can delay the scan.

## API in port_scan.h

```
struct tcp_scan_options opts = tcp_scan_options_default();
struct tcp_scan_results inventory = {0};
int status = tcp_scan(results.live_ips, results.live_count, &opts, &inventory);
tcp_scan_print_results(&inventory);
/* Use inventory here before freeing it. */
tcp_scan_results_free(&inventory);
```

Adjust `opts.first_port`, `last_port`, `timeout_ms`, `concurrency` (1..128),
`resolve_names`, and `print_progress` before scanning. Compile-time
TCP_SCAN_FIRST_PORT and TCP_SCAN_LAST_PORT override default bounds for tests.

`inventory.hosts[i]` contains `ip`, `hostname`, a dynamically allocated
`open_ports` array of uint16_t, `open_count`, and counts of closed, timeout,
error, attempted, and unscanned ports. Open ports are sorted after the host
finishes. Global totals are also available on inventory. Free before reuse;
repeated calls to the cleanup function are safe.

connect success (including poll + SO_ERROR == 0) means open. ECONNREFUSED is
classified as closed. Application deadlines are timeouts, NOT closed ports;
other network/local failures are errors. Resource failures stop scheduling
that host and report unscanned ports. Partial valid results survive scan errors.
The function returns -1 on errors, 0 otherwise; timeouts have their own counter.
No hosts means no DNS lookup or socket activity in the TCP scanner.

## Scan.txt report

At the end of each run, report.h appends a dated report to `Scan.txt` beside
the running executable (resolved through Linux /proc/self/exe), regardless of
the current working directory. It preserves previous reports and records scan
start/end times, target range, live IPs, ping errors/status, TCP options,
hostnames, open ports, per-host and total outcome counts, and stage status.
It saves partial results even when a scan stage reports failure. If the process
is interrupted before reporting, that run is not saved; this is not a live log.
Saving errors are printed and cause a nonzero exit status. The file is created
owner-only, does not follow symlinks, and uses an advisory lock while appending.
The tests verify executable-relative paths from another cwd, appending without
overwriting previous results, and write-failure reporting. No prior LAN scans
are reconstructed or fabricated.

## Verification

`make test` compiles harnesses and a limited-port real main.c with -Werror.
Real integration tests use controlled listeners/non-listening bound ports on
127.0.0.1 and 127.0.0.2, never the LAN or all 65535 ports. They cover open and
closed ports, multiple hosts/ports, real reverse DNS, unknown names with lookup
disabled, invalid inputs, empty targets, and end-to-end ping/TCP orchestration.

Explicitly labeled fault-injection tests cover missing DNS, application
timeouts, poll EINTR/failure, socket descriptor exhaustion, calloc/realloc
failure, accounting, and descriptor cleanup. Those injected outcomes are not
presented as network measurements. Production binaries retain the full range.
