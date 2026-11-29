#ifndef MYSCAN_REPORT_H
#define MYSCAN_REPORT_H

#include "host_discovery.h"
#include "port_scan.h"
#include <fcntl.h>
#include <sys/stat.h>

/* Linux: locate the executable, NOT the shell's current directory. */
static inline int scan_report_path(char path[PATH_MAX])
{
    ssize_t length = readlink("/proc/self/exe", path, PATH_MAX - 1);
    if (length < 0) return -1;
    if (length >= PATH_MAX - 1) { errno = ENAMETOOLONG; return -1; }
    path[length] = '\0';
    char *slash = strrchr(path, '/');
    if (!slash || (size_t)(slash - path + 1) + sizeof("Scan.txt") > PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    strcpy(slash + 1, "Scan.txt");
    return 0;
}

static inline void scan_report_time(time_t value, char text[64])
{
    struct tm local;
    if (!localtime_r(&value, &local) ||
        !strftime(text, 64, "%Y-%m-%d %H:%M:%S %z", &local))
        strcpy(text, "unknown");
}

/* Append one completed/partially failed run. A failing save is never success.
 * POSIX advisory write lock prevents cooperating scanner instances from mixing
 * their reports. No symlink following; newly created reports are owner-only.
 */
static inline int scan_report_save(const struct ping_options *options,
                                   const struct ping_results *ping,
                                   const struct tcp_scan_options *tcp_options,
                                   const struct tcp_scan_results *tcp,
                                   int ping_status, int tcp_status, time_t started)
{
    char path[PATH_MAX];
    if (scan_report_path(path) < 0) { perror("Scan.txt path"); return -1; }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { perror(path); return -1; }
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode)) {
        fprintf(stderr, "%s: not a regular writable report\n", path);
        close(fd);
        return -1;
    }
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    while (fcntl(fd, F_SETLKW, &lock) < 0) {
        if (errno == EINTR) continue;
        perror(path); close(fd); return -1;
    }
    FILE *file = fdopen(fd, "a");
    if (!file) { perror(path); close(fd); return -1; }
    char start_text[64], end_text[64];
    scan_report_time(started, start_text);
    scan_report_time(time(NULL), end_text);
    fprintf(file, "\n========== MYSCAN ==========\nScan started: %s\nScan finished: %s\n",
            start_text, end_text);
    fprintf(file, "Host range: %s.%d - %s.%d\n", options->prefix, options->first,
            options->prefix, options->last);
    fprintf(file, "Ping status: %s\nPing errors: %d\nLive IPs: %d\n",
            ping_status == 0 ? "OK" : "ERROR (partial results)", ping->errors, ping->live_count);
    for (int i = 0; i < ping->live_count; ++i)
        fprintf(file, "  %s\n", ping->live_ips[i]);
    fprintf(file, "TCP ports: %u-%u; concurrency: %u; timeout: %u ms\n",
            tcp_options->first_port, tcp_options->last_port,
            tcp_options->concurrency, tcp_options->timeout_ms);
    fprintf(file, "TCP status: %s\n", tcp_status == 0 ? "OK" : "ERROR (partial results)");
    for (size_t i = 0; i < tcp->host_count; ++i) {
        const struct tcp_scan_host *host = &tcp->hosts[i];
        fprintf(file, "\nIP: %s\nHostname: %s\nOpen TCP ports:\n", host->ip, host->hostname);
        if (!host->open_count) fprintf(file, "  None found\n");
        for (size_t j = 0; j < host->open_count; ++j)
            fprintf(file, "  %u/tcp open\n", (unsigned)host->open_ports[j]);
        fprintf(file, "Summary: open=%zu closed=%zu timeout=%zu errors=%zu attempted=%zu unscanned=%zu\n",
                host->open_count, host->closed_count, host->timeout_count,
                host->error_count, host->attempted_count, host->unscanned_count);
    }
    fprintf(file, "\nTotal: open=%zu closed=%zu timeout=%zu errors=%zu attempted=%zu unscanned=%zu\n",
            tcp->open_count, tcp->closed_count, tcp->timeout_count, tcp->error_count,
            tcp->attempted_count, tcp->unscanned_count);
    fprintf(file, "Note: ping no-reply is not proof of an offline host; TCP timeout is not closed.\n"
                  "========== END SCAN ==========\n");
    int failed = ferror(file);
    if (fflush(file) != 0) failed = 1;
    if (!failed && fsync(fd) < 0) failed = 1;
    if (fclose(file) != 0) failed = 1;
    if (failed) { fprintf(stderr, "%s: could not save complete report\n", path); return -1; }
    printf("Saved report: %s\n", path);
    return 0;
}
#endif /* MYSCAN_REPORT_H */
