/*
 * process.c — EVENT_PROCESS handleri (process boshlandi / tugadi).
 */
#include "handlers.h"

#include <stdio.h>

void on_process(const void *data)
{
    const struct process_event *e = data;

    // if (e->is_start == LIFECYCLE_START) {
    //     print_event_prefix("PROCESS_START", &e->hdr, &e->task);
    //     /* path_len haqiqatan event ichiga sig'ishini tekshiramiz */
    //     if (sizeof(*e) + (size_t)e->path_len + e->cmdline_len > e->hdr.size) {
    //         printf("<buzilgan event>\n");
    //         return;
    //     }
    //     printf("%.*s", (int)e->path_len, e->path);

    //     /* cmdline: argumentlar '\0' bilan ajratilgan -> bo'shliq bilan chiqaramiz */
    //     if (e->cmdline_len) {
    //         const char *cmd = e->path + e->path_len;
    //         size_t n = e->cmdline_len;
    //         while (n && cmd[n - 1] == '\0') /* oxirgi '\0' ni tashlaymiz */
    //             n--;
    //         printf("  cmdline=\"");
    //         for (size_t i = 0; i < n; i++)
    //             putchar(cmd[i] ? cmd[i] : ' ');
    //         printf("\"");
    //     }
    //     putchar('\n');
    // } else {
    //     print_event_prefix("PROCESS_STOP", &e->hdr, &e->task);
    //     printf("code=%d\n", e->exit_code);
    // }
}
