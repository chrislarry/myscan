#ifndef MYSCAN_TCP_SCAN_H
#define MYSCAN_TCP_SCAN_H

/* Historical filename only: this is a custom C TCP connect scanner, NOT
 * Nmap. No external executable, XML library, UDP, or version detection.
 * Compile with -D_POSIX_C_SOURCE=200809L. Initialize results to {0}, and
 * free before reuse. Partial valid results remain available on scan errors.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TCP_SCAN_MAX_CONCURRENCY 128
#define TCP_SCAN_DEFAULT_TIMEOUT_MS 300
#ifndef TCP_SCAN_FIRST_PORT
#define TCP_SCAN_FIRST_PORT 1
#endif
#ifndef TCP_SCAN_LAST_PORT
#define TCP_SCAN_LAST_PORT 10000 // 65535
#endif

/* Narrow syscall substitutions are for explicitly labeled fault tests only. */
#ifndef TCP_SCAN_SOCKET
#define TCP_SCAN_SOCKET socket
#endif
#ifndef TCP_SCAN_CONNECT
#define TCP_SCAN_CONNECT connect
#endif
#ifndef TCP_SCAN_POLL
#define TCP_SCAN_POLL poll
#endif
#ifndef TCP_SCAN_GETSOCKOPT
#define TCP_SCAN_GETSOCKOPT getsockopt
#endif
#ifndef TCP_SCAN_GETNAMEINFO
#define TCP_SCAN_GETNAMEINFO getnameinfo
#endif
#ifndef TCP_SCAN_REALLOC
#define TCP_SCAN_REALLOC realloc
#endif
#ifndef TCP_SCAN_CALLOC
#define TCP_SCAN_CALLOC calloc
#endif
#ifndef TCP_SCAN_CLOCK
#define TCP_SCAN_CLOCK clock_gettime
#endif

struct tcp_scan_options {
    unsigned first_port, last_port;
    unsigned timeout_ms;
    unsigned concurrency; /* 1..128, independently pending connects. */
    int resolve_names;
    int print_progress;
};
struct tcp_scan_host {
    char ip[INET_ADDRSTRLEN];
    char hostname[1025]; /* Reverse DNS, not necessarily a device's name. */
    uint16_t *open_ports;
    size_t open_count, open_capacity;
    size_t closed_count, timeout_count, error_count;
    size_t attempted_count, unscanned_count;
};
struct tcp_scan_results {
    struct tcp_scan_host *hosts;
    size_t host_count;
    size_t open_count, closed_count, timeout_count, error_count;
    size_t attempted_count, unscanned_count;
};

static inline struct tcp_scan_options tcp_scan_options_default(void)
{
    return (struct tcp_scan_options){
        .first_port = TCP_SCAN_FIRST_PORT, .last_port = TCP_SCAN_LAST_PORT,
        .timeout_ms = TCP_SCAN_DEFAULT_TIMEOUT_MS,
        .concurrency = TCP_SCAN_MAX_CONCURRENCY,
        .resolve_names = 1, .print_progress = 1
    };
}

static inline void tcp_scan_results_free(struct tcp_scan_results *results)
{
    if (!results) return;
    for (size_t i = 0; i < results->host_count; ++i)
        free(results->hosts[i].open_ports);
    free(results->hosts);
    memset(results, 0, sizeof(*results));
}

static inline int64_t tcp_scan_now_ms(void)
{
    struct timespec ts;
    if (TCP_SCAN_CLOCK(CLOCK_MONOTONIC, &ts) < 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static inline int tcp_scan_add_open(struct tcp_scan_host *host, uint16_t port,
                                     const struct tcp_scan_options *options)
{
    if (host->open_count == host->open_capacity) {
        size_t capacity = host->open_capacity ? host->open_capacity * 2 : 16;
        if (capacity > 65535) capacity = 65535;
        if (host->open_count >= capacity) { errno = EOVERFLOW; return -1; }
        uint16_t *ports = TCP_SCAN_REALLOC(host->open_ports, capacity * sizeof(*ports));
        if (!ports) return -1;
        host->open_ports = ports;
        host->open_capacity = capacity;
    }
    host->open_ports[host->open_count++] = port;
    if (options->print_progress) {
        printf("Found: %s %u/tcp open\n", host->ip, (unsigned)port);
        fflush(stdout);
    }
    return 0;
}

static inline int tcp_scan_port_compare(const void *left, const void *right)
{
    uint16_t a = *(const uint16_t *)left, b = *(const uint16_t *)right;
    return (a > b) - (a < b);
}

static inline void tcp_scan_close_slot(struct pollfd *slot, size_t *pending)
{
    close(slot->fd);
    slot->fd = -1;
    --*pending;
}

/* Every attempted port gets exactly one outcome: open, refused/closed,
 * expired application deadline, or error. Other SO_ERROR values, including
 * routing errors, are NOT classified as closed. Local resource failures stop
 * scheduling this host; already pending connects still finish and close.
 */
static inline void tcp_scan_host_ports(struct tcp_scan_host *host,
                                        const struct tcp_scan_options *options)
{
    struct pollfd fds[TCP_SCAN_MAX_CONCURRENCY];
    uint16_t ports[TCP_SCAN_MAX_CONCURRENCY];
    int64_t deadlines[TCP_SCAN_MAX_CONCURRENCY];
    for (unsigned i = 0; i < options->concurrency; ++i)
        fds[i] = (struct pollfd){ .fd = -1, .events = POLLOUT };
    struct sockaddr_in address = { .sin_family = AF_INET };
    (void)inet_pton(AF_INET, host->ip, &address.sin_addr);
    unsigned next = options->first_port;
    size_t pending = 0;
    int stopped = 0;
    while ((!stopped && next <= options->last_port) || pending) {
        for (unsigned i = 0; i < options->concurrency && !stopped &&
             next <= options->last_port; ++i) {
            if (fds[i].fd >= 0) continue;
            uint16_t port = (uint16_t)next++;
            ++host->attempted_count;
            int fd = TCP_SCAN_SOCKET(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) { ++host->error_count; stopped = 1; break; }
            int flags = fcntl(fd, F_GETFL, 0);
            if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
                close(fd); ++host->error_count; stopped = 1; break;
            }
            int64_t start = tcp_scan_now_ms();
            if (start < 0) { close(fd); ++host->error_count; stopped = 1; break; }
            address.sin_port = htons(port);
            int connected = TCP_SCAN_CONNECT(fd, (struct sockaddr *)&address, sizeof(address));
            int error = connected == 0 ? 0 : errno;
            if (connected == 0) {
                if (tcp_scan_add_open(host, port, options) < 0) {
                    ++host->error_count; stopped = 1;
                }
                close(fd);
            } else if (error == EINPROGRESS || error == EALREADY || error == EINTR) {
                fds[i].fd = fd;
                ports[i] = port;
                deadlines[i] = start + options->timeout_ms;
                ++pending;
            } else {
                if (error == ECONNREFUSED) ++host->closed_count;
                else ++host->error_count;
                if (error == ENOMEM || error == ENOBUFS || error == EMFILE || error == ENFILE)
                    stopped = 1;
                close(fd);
            }
        }
        if (!pending) continue;
        int64_t now = tcp_scan_now_ms();
        int wait_ms = INT_MAX;
        for (unsigned i = 0; i < options->concurrency; ++i) {
            if (fds[i].fd < 0) continue;
            int64_t remaining = deadlines[i] - now;
            if (remaining < 0) remaining = 0;
            if (remaining < wait_ms) wait_ms = (int)remaining;
            fds[i].revents = 0;
        }
        int ready = now < 0 ? -1 : TCP_SCAN_POLL(fds, options->concurrency, wait_ms);
        if (now >= 0 && ready < 0 && errno == EINTR) continue;
        if (ready < 0 || (now = tcp_scan_now_ms()) < 0) {
            for (unsigned i = 0; i < options->concurrency; ++i) {
                if (fds[i].fd < 0) continue;
                ++host->error_count;
                tcp_scan_close_slot(&fds[i], &pending);
            }
            stopped = 1;
            continue;
        }
        for (unsigned i = 0; i < options->concurrency; ++i) {
            if (fds[i].fd < 0) continue;
            if (fds[i].revents) {
                int error = 0;
                socklen_t length = sizeof(error);
                if ((fds[i].revents & POLLNVAL) ||
                    TCP_SCAN_GETSOCKOPT(fds[i].fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0 ||
                    length != sizeof(error)) {
                    ++host->error_count;
                } else if (error == 0) {
                    if (tcp_scan_add_open(host, ports[i], options) < 0) {
                        ++host->error_count; stopped = 1;
                    }
                } else if (error == ECONNREFUSED) ++host->closed_count;
                else ++host->error_count;
                tcp_scan_close_slot(&fds[i], &pending);
            } else if (now >= deadlines[i]) {
                ++host->timeout_count;
                tcp_scan_close_slot(&fds[i], &pending);
            }
        }
    }
    host->unscanned_count = (size_t)(options->last_port - options->first_port + 1) -
                            host->attempted_count;
    if (host->open_count > 1)
        qsort(host->open_ports, host->open_count, sizeof(*host->open_ports), tcp_scan_port_compare);
}

/* Returns -1 on invalid input or local/connect errors, preserving partial
 * valid results. Timeouts have their own counter, never imply a closed port,
 * and do not alone change the return status. All descriptors are closed.
 */
static inline int tcp_scan(char ips[][INET_ADDRSTRLEN], size_t count,
                            const struct tcp_scan_options *options,
                            struct tcp_scan_results *results)
{
    if (!results) { errno = EINVAL; return -1; }
    memset(results, 0, sizeof(*results));
    if (!options || options->first_port < 1 || options->last_port > 65535 ||
        options->first_port > options->last_port || !options->timeout_ms ||
        options->timeout_ms > INT_MAX || !options->concurrency ||
        options->concurrency > TCP_SCAN_MAX_CONCURRENCY ||
        (count && !ips) || count > SIZE_MAX / sizeof(struct tcp_scan_host)) {
        errno = EINVAL; results->error_count = 1; return -1;
    }
    for (size_t i = 0; i < count; ++i) {
        struct in_addr address;
        if (!memchr(ips[i], '\0', INET_ADDRSTRLEN) ||
            inet_pton(AF_INET, ips[i], &address) != 1) {
            errno = EINVAL; results->error_count = 1; return -1;
        }
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(ips[i], ips[j])) { errno = EINVAL; results->error_count = 1; return -1; }
    }
    if (!count) return 0;
    results->hosts = TCP_SCAN_CALLOC(count, sizeof(*results->hosts));
    if (!results->hosts) { results->error_count = 1; return -1; }
    results->host_count = count;
    for (size_t i = 0; i < count; ++i) {
        struct tcp_scan_host *host = &results->hosts[i];
        memcpy(host->ip, ips[i], INET_ADDRSTRLEN);
        strcpy(host->hostname, "unknown");
        if (options->resolve_names) {
            struct sockaddr_in address = { .sin_family = AF_INET };
            (void)inet_pton(AF_INET, host->ip, &address.sin_addr);
            if (TCP_SCAN_GETNAMEINFO((struct sockaddr *)&address, sizeof(address),
                                    host->hostname, sizeof(host->hostname),
                                    NULL, 0, NI_NAMEREQD) != 0 || !host->hostname[0])
                strcpy(host->hostname, "unknown");
        }
        if (options->print_progress) {
            printf("Scanning: %s (%s) TCP %u-%u\n", host->ip, host->hostname,
                   options->first_port, options->last_port);
            fflush(stdout);
        }
        tcp_scan_host_ports(host, options);
        results->open_count += host->open_count;
        results->closed_count += host->closed_count;
        results->timeout_count += host->timeout_count;
        results->error_count += host->error_count;
        results->attempted_count += host->attempted_count;
        results->unscanned_count += host->unscanned_count;
    }
    return results->error_count ? -1 : 0;
}

static inline void tcp_scan_print_results(const struct tcp_scan_results *results)
{
    printf("\n--- Custom TCP hosts: %zu ---\n", results->host_count);
    for (size_t i = 0; i < results->host_count; ++i) {
        const struct tcp_scan_host *host = &results->hosts[i];
        printf("%s (%s)\n", host->ip, host->hostname);
        for (size_t j = 0; j < host->open_count; ++j)
            printf("  %u/tcp open\n", (unsigned)host->open_ports[j]);
        printf("  Summary: open=%zu closed=%zu timeout=%zu errors=%zu unscanned=%zu\n",
               host->open_count, host->closed_count, host->timeout_count,
               host->error_count, host->unscanned_count);
    }
    printf("Total: open=%zu closed=%zu timeout=%zu errors=%zu unscanned=%zu\n",
           results->open_count, results->closed_count, results->timeout_count,
           results->error_count, results->unscanned_count);
}
#endif /* MYSCAN_TCP_SCAN_H */
