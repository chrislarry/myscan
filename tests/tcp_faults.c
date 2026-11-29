/* Labeled fault injection: these tests are NOT network measurements. */
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static const char *mode;
static int interrupted;
static int fault_socket(int domain, int type, int protocol)
{
    if (!strcmp(mode, "socket")) { errno = EMFILE; return -1; }
    return socket(domain, type, protocol);
}
static int fault_connect(int fd, const struct sockaddr *addr, socklen_t size)
{
    (void)fd; (void)addr; (void)size;
    errno = EINPROGRESS; /* No packet sent; poll behavior supplied below. */
    return -1;
}
static int fault_poll(struct pollfd *fds, nfds_t count, int timeout)
{
    if (!strcmp(mode, "poll")) { errno = EIO; return -1; }
    if (!strcmp(mode, "eintr") && !interrupted++) { errno = EINTR; return -1; }
    if (!strcmp(mode, "realloc")) {
        for (nfds_t i = 0; i < count; ++i)
            if (fds[i].fd >= 0) fds[i].revents = POLLOUT;
        return (int)count;
    }
    return poll(NULL, 0, timeout);
}
static int fault_getsockopt(int fd, int level, int option, void *value, socklen_t *size)
{
    (void)fd; (void)level; (void)option;
    *(int *)value = 0;
    *size = sizeof(int);
    return 0;
}
static void *fault_calloc(size_t count, size_t size)
{
    if (!strcmp(mode, "calloc")) { errno = ENOMEM; return NULL; }
    return calloc(count, size);
}
static void *fault_realloc(void *ptr, size_t size)
{
    if (!strcmp(mode, "realloc")) { errno = ENOMEM; return NULL; }
    return realloc(ptr, size);
}
static int fault_name(const struct sockaddr *addr, socklen_t size, char *host,
                      socklen_t hostlen, char *service, socklen_t servicelen, int flags)
{
    (void)addr; (void)size; (void)host; (void)hostlen;
    (void)service; (void)servicelen; (void)flags;
    return EAI_NONAME;
}
#define TCP_SCAN_SOCKET fault_socket
#define TCP_SCAN_CONNECT fault_connect
#define TCP_SCAN_POLL fault_poll
#define TCP_SCAN_GETSOCKOPT fault_getsockopt
#define TCP_SCAN_CALLOC fault_calloc
#define TCP_SCAN_REALLOC fault_realloc
#define TCP_SCAN_GETNAMEINFO fault_name
#include "port_scan.h"

static int descriptors(void)
{
    DIR *directory = opendir("/proc/self/fd");
    assert(directory);
    int count = 0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}
int main(int argc, char **argv)
{
    assert(argc == 2);
    mode = argv[1];
    int before = descriptors();
    struct tcp_scan_options options = tcp_scan_options_default();
    options.first_port = 10000; options.last_port = 10002;
    options.timeout_ms = 30; options.concurrency = 2; options.print_progress = 0;
    char ips[1][INET_ADDRSTRLEN] = {"127.0.0.1"};
    struct tcp_scan_results results = {0};
    int64_t start = tcp_scan_now_ms();
    int status = tcp_scan(ips, 1, &options, &results);
    int64_t elapsed = tcp_scan_now_ms() - start;
    if (!strcmp(mode, "timeout") || !strcmp(mode, "eintr")) {
        assert(status == 0 && results.timeout_count == 3);
        assert(results.closed_count == 0 && results.open_count == 0);
        assert(elapsed >= 50 && elapsed < 1000);
    } else {
        assert(status == -1 && results.error_count > 0);
    }
    if (results.host_count) {
        assert(!strcmp(results.hosts[0].hostname, "unknown"));
        assert(results.attempted_count == results.open_count + results.closed_count +
               results.timeout_count + results.error_count);
        assert(results.attempted_count + results.unscanned_count == 3);
    }
    tcp_scan_results_free(&results);
    assert(descriptors() == before);
    printf("PASS fault=%s elapsed=%lldms no descriptor leak\n", mode, (long long)elapsed);
    return 0;
}
