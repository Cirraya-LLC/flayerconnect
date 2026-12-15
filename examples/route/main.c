#include <flayer/route.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    flayer_path paths[] = {
        {.id = 1, .domain = 1, .flags = FLAYER_UP, .rtt_us = 12000, .capacity_kbps = 5000},
        {.id = 2, .domain = 2, .flags = FLAYER_UP, .rtt_us = 70000, .capacity_kbps = 100000}};
    const uint32_t allowed = flayer_path_bit(1) | flayer_path_bit(2);
    flayer_table* table = flayer_table_create();
    flayer_flow* flow = flayer_flow_create(FLAYER_AUTO);
    flayer_decision result;
    int status = EXIT_FAILURE;
    if (!table || !flow || flayer_table_replace(table, paths, 2) != FLAYER_OK)
        goto done;

    /* Replay a small request, four large chunks and a path withdrawal. */
    for (uint32_t i = 0; i < 6; ++i) {
        if (i == 5) {
            paths[1].flags = 0;
            if (flayer_table_replace(table, paths, 2) != FLAYER_OK)
                goto done;
        }
        const uint32_t size = i == 0 ? 64 : 16384;
        if (flayer_flow_select(flow, table, i * 10, allowed, 0, size, size + 96, &result) !=
            FLAYER_OK)
            goto done;
        printf("frame=%" PRIu32 " primary=%" PRIu32 " send_mask=0x%" PRIx32 "\n", i, result.primary,
               result.transmit_mask);
        if ((i == 0 || i == 5) && result.primary != 1)
            goto done;
        if (i == 4 && result.primary != 2)
            goto done;
    }
    status = EXIT_SUCCESS;
done:
    flayer_flow_destroy(flow);
    flayer_table_destroy(table);
    return status;
}
