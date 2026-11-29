#include "port_scan.h"

int main(int argc, char **argv)
{
    if (argc < 5) return 2;
    struct tcp_scan_options options = tcp_scan_options_default();
    options.first_port = (unsigned)strtoul(argv[1], NULL, 10);
    options.last_port = (unsigned)strtoul(argv[2], NULL, 10);
    options.timeout_ms = (unsigned)strtoul(argv[3], NULL, 10);
    options.resolve_names = atoi(argv[4]);
    options.print_progress = 0;
    size_t count = (size_t)(argc - 5);
    char (*ips)[INET_ADDRSTRLEN] = calloc(count ? count : 1, sizeof(*ips));
    if (!ips) return 2;
    for (size_t i = 0; i < count; ++i) {
        if (strlen(argv[i + 5]) >= INET_ADDRSTRLEN) { free(ips); return 1; }
        strcpy(ips[i], argv[i + 5]);
    }
    struct tcp_scan_results results = {0};
    int status = tcp_scan(ips, count, &options, &results);
    tcp_scan_print_results(&results);
    for (size_t i = 0; i < results.host_count; ++i) {
        const struct tcp_scan_host *host = &results.hosts[i];
        printf("COUNTS %s open=%zu closed=%zu timeout=%zu errors=%zu attempted=%zu unscanned=%zu\n",
               host->ip, host->open_count, host->closed_count, host->timeout_count,
               host->error_count, host->attempted_count, host->unscanned_count);
    }
    tcp_scan_results_free(&results);
    tcp_scan_results_free(&results);
    free(ips);
    return status == 0 ? 0 : 1;
}
