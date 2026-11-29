#include "host_discovery.h"
#include "port_scan.h"
#include "report.h"
#include <stdlib.h>

int main(int argc, char **argv)
{
    struct ping_options options;
    struct ping_results results;
    struct tcp_scan_results inventory = {0};
    struct tcp_scan_options scan_options = tcp_scan_options_default();

    if (ping_parse_args(argc, argv, &options) < 0)
        return EXIT_FAILURE;

    time_t started = time(NULL);
    int status = ping_scan(&options, &results);
    ping_print_results(&results);
    int scan_status = tcp_scan(results.live_ips, (size_t)results.live_count, &scan_options, &inventory);
    tcp_scan_print_results(&inventory);
    int save_status = scan_report_save(&options, &results, &scan_options, &inventory,
                                       status, scan_status, started);
    tcp_scan_results_free(&inventory);
    return status == 0 && scan_status == 0 && save_status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

