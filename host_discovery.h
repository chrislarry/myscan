#ifndef MYSCAN_HOST_DISCOVERY_H
#define MYSCAN_HOST_DISCOVERY_H

/* Linux ICMP ping implementation. Compile with -D_POSIX_C_SOURCE=200809L.
 * No-reply is not proof that a device is offline.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PING_MAX_HOSTS 254
#define PING_TIMEOUT_MS 1000
#define PING_BATCH_SIZE 128

struct ping_probe {
    struct sockaddr_in dest;
    char ip[INET_ADDRSTRLEN];
    int64_t deadline;
    uint16_t sequence;
};

static inline int64_t ping_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Return a non-blocking socket, or -1 on error. No waiting here. */
static inline int ping_start(struct ping_probe *p, const char *prefix, int host)
{
    int length = snprintf(p->ip, sizeof(p->ip), "%s.%d", prefix, host);
    if (length < 0 || (size_t)length >= sizeof(p->ip)) {
        errno = EINVAL;
        return -1;
    }
    p->dest = (struct sockaddr_in){ .sin_family = AF_INET };
    if (inet_pton(AF_INET, p->ip, &p->dest.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMP);
    if (fd < 0)
        return -1;

    /* Linux ping sockets manage the ICMP identifier and checksum. */
    p->sequence = htons((uint16_t)host);
    struct icmphdr request = {0};
    request.type = ICMP_ECHO;
    request.un.echo.sequence = p->sequence;
    ssize_t sent = sendto(fd, &request, sizeof(request), 0,
                          (struct sockaddr *)&p->dest, sizeof(p->dest));
    if (sent != (ssize_t)sizeof(request)) {
        int saved = sent < 0 ? errno : EIO;
        close(fd);
        errno = saved;
        return -1;
    }
    p->deadline = ping_now_ms() + PING_TIMEOUT_MS;
    return fd;
}

static inline void ping_finish(struct pollfd *fd, int *pending)
{
    close(fd->fd);
    fd->fd = -1; /* poll ignores negative descriptors. */
    --*pending;
}

static inline int ping_scan_batch(const char *prefix, int first, int last,
                      char live_ips[PING_MAX_HOSTS][INET_ADDRSTRLEN], int *live_count)
{
    struct ping_probe probes[PING_BATCH_SIZE];
    struct pollfd fds[PING_BATCH_SIZE];
    int count = last - first + 1;
    int pending = 0;
    int errors = 0;

    /* Send the whole batch BEFORE waiting for any replies. */
    for (int i = 0; i < count; ++i) {
        fds[i] = (struct pollfd){ .fd = -1, .events = POLLIN };
        fds[i].fd = ping_start(&probes[i], prefix, first + i);
        if (fds[i].fd < 0) {
            fprintf(stderr, "%s.%d: %s\n", prefix, first + i, strerror(errno));
            ++errors;
        } else {
            ++pending;
        }
    }

    while (pending > 0) {
        int wait_ms = INT_MAX;
        int64_t now = ping_now_ms();
        for (int i = 0; i < count; ++i) {
            if (fds[i].fd < 0)
                continue;
            int64_t remaining = probes[i].deadline - now;
            if (remaining < 0)
                remaining = 0;
            if (remaining < wait_ms)
                wait_ms = (int)remaining;
        }

        int ready = poll(fds, (nfds_t)count, wait_ms);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            for (int i = 0; i < count; ++i)
                if (fds[i].fd >= 0)
                    ping_finish(&fds[i], &pending);
            return errors + 1;
        }

        for (int i = 0; i < count; ++i) {
            if (fds[i].fd < 0)
                continue;
            if (fds[i].revents & POLLIN) {
                unsigned char buffer[2048];
                struct sockaddr_in sender = {0};
                socklen_t sender_len = sizeof(sender);
                ssize_t n = recvfrom(fds[i].fd, buffer, sizeof(buffer), 0,
                                     (struct sockaddr *)&sender, &sender_len);
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    fprintf(stderr, "%s: recvfrom: %s\n", probes[i].ip, strerror(errno));
                    ++errors;
                    ping_finish(&fds[i], &pending);
                    continue;
                }
                if (n >= (ssize_t)sizeof(struct icmphdr)) {
                    struct icmphdr reply;
                    memcpy(&reply, buffer, sizeof(reply));
                    if (sender.sin_family == AF_INET &&
                        sender.sin_addr.s_addr == probes[i].dest.sin_addr.s_addr &&
                        reply.type == ICMP_ECHOREPLY && reply.code == 0 &&
                        reply.un.echo.sequence == probes[i].sequence) {
                        printf("Live: %s\n", probes[i].ip);
                        fflush(stdout);
                        strcpy(live_ips[*live_count], probes[i].ip);
                        ++*live_count;
                        ping_finish(&fds[i], &pending);
                        continue;
                    }
                }
            }
            if (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                fprintf(stderr, "%s: socket error (revents=%d)\n",
                        probes[i].ip, fds[i].revents);
                ++errors;
                ping_finish(&fds[i], &pending);
                continue;
            }
            if (ping_now_ms() >= probes[i].deadline)
                ping_finish(&fds[i], &pending); /* No reply, not a confirmed dead host. */
        }
    }
    return errors;
}

static inline int ping_parse_host(const char *text)
{
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno || end == text || *end || value < 1 || value > 254)
        return -1;
    return (int)value;
}


struct ping_options {
    char prefix[12];
    int first;
    int last;
};

struct ping_results {
    char live_ips[PING_MAX_HOSTS][INET_ADDRSTRLEN];
    int live_count;
    int errors;
};

/* Parse a three-octet prefix and an optional host range; no CIDR parsing. */
static inline int ping_parse_args(int argc, char **argv, struct ping_options *options)
{
    if (argc != 2 && argc != 4) {
        fprintf(stderr, "Usage: %s <prefix> [first last]\nExample: %s 192.168.2\n",
                argv[0], argv[0]);
        return -1;
    }
    unsigned a, b, c;
    int used = 0;
    if (strlen(argv[1]) > 11 ||
        sscanf(argv[1], "%3u.%3u.%3u%n", &a, &b, &c, &used) != 3 ||
        argv[1][used] != '\0' || a > 255 || b > 255 || c > 255) {
        fprintf(stderr, "Expected an IPv4 prefix such as 192.168.2 (no /24).\n");
        return -1;
    }
    snprintf(options->prefix, sizeof(options->prefix), "%u.%u.%u", a, b, c);
    options->first = argc == 4 ? ping_parse_host(argv[2]) : 1;
    options->last = argc == 4 ? ping_parse_host(argv[3]) : PING_MAX_HOSTS;
    if (options->first < 0 || options->last < options->first) {
        fprintf(stderr, "Host range must satisfy 1 <= first <= last <= 254.\n");
        return -1;
    }
    return 0;
}

/* Live results are printed immediately and retained for the caller.
 * Return 0 if no probe errors occurred, -1 otherwise. */
static inline int ping_scan(const struct ping_options *options, struct ping_results *results)
{
    memset(results, 0, sizeof(*results));
    if (options->first < 1 || options->last > PING_MAX_HOSTS ||
        options->last < options->first) {
        errno = EINVAL;
        return -1;
    }
    for (int start = options->first; start <= options->last; start += PING_BATCH_SIZE) {
        int end = start + PING_BATCH_SIZE - 1;
        if (end > options->last)
            end = options->last;
        results->errors += ping_scan_batch(options->prefix, start, end,
                                          results->live_ips, &results->live_count);
    }
    if (results->errors)
        fprintf(stderr, "Probe errors: %d (not counted as no-reply).\n", results->errors);
    return results->errors ? -1 : 0;
}

static inline void ping_print_results(const struct ping_results *results)
{
    printf("\n--- Live IPs: %d ---\n", results->live_count);
    for (int i = 0; i < results->live_count; ++i)
        puts(results->live_ips[i]);
}

#endif /* MYSCAN_HOST_DISCOVERY_H */
