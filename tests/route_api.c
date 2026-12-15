#include <flayer/route.h>

#include <stdio.h>
#include <stdlib.h>

#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            fprintf(stderr, "route API check failed at line %d: %s\n", __LINE__, #c);              \
            exit(EXIT_FAILURE);                                                                    \
        }                                                                                          \
    } while (0)

static flayer_decision choose(flayer_table* t, flayer_flow* f, uint64_t now, uint32_t allowed) {
    flayer_decision result;
    CHECK(flayer_flow_select(f, t, now, allowed, 0, 72, 100, &result) == FLAYER_OK);
    CHECK(result.transmit_mask != 0 && (result.transmit_mask & ~allowed) == 0);
    CHECK(flayer_path_bit(result.primary) & allowed);
    CHECK(!result.reserve || (flayer_path_bit(result.reserve) & allowed));
    return result;
}

static void validation(flayer_table* t) {
    const flayer_path p = {.id = 32, .domain = 42, .flags = FLAYER_UP};
    flayer_flow* f = flayer_flow_create(FLAYER_BEST);
    flayer_decision out;
    CHECK(f && flayer_route_abi() == FLAYER_ROUTE_ABI);
    CHECK(!flayer_flow_create(0) && !flayer_flow_create(11));
    CHECK(!flayer_path_bit(0) && !flayer_path_bit(33) && !flayer_path_bit(UINT32_MAX));
    CHECK(flayer_path_bit(32) == UINT32_C(0x80000000));
    CHECK(flayer_table_replace(NULL, &p, 1) == FLAYER_INVALID);
    CHECK(flayer_table_replace(t, NULL, 1) == FLAYER_INVALID);
    CHECK(flayer_table_replace(t, &p, 33) == FLAYER_INVALID);
    CHECK(flayer_table_replace(t, &p, 1) == FLAYER_OK);
    flayer_path bad[] = {p, p};
    CHECK(flayer_table_replace(t, bad, 2) == FLAYER_INVALID);
    bad[0].id = 256;
    CHECK(flayer_table_replace(t, bad, 1) == FLAYER_INVALID);
    bad[0] = p;
    bad[0].loss_ppm = 1000001;
    CHECK(flayer_table_replace(t, bad, 1) == FLAYER_INVALID);
    bad[0] = p;
    bad[0].flags |= 4;
    CHECK(flayer_table_replace(t, bad, 1) == FLAYER_INVALID);
    bad[0] = p;
    bad[0].weight = 1001;
    CHECK(flayer_table_replace(t, bad, 1) == FLAYER_INVALID);
    CHECK(choose(t, f, 2, UINT32_MAX).primary == 32);
    CHECK(flayer_flow_select(f, t, 2, 1, 0, 0, 1, NULL) == FLAYER_INVALID);
    CHECK(flayer_flow_select(NULL, t, 2, 1, 0, 0, 1, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_select(f, NULL, 2, 1, 0, 0, 1, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_select(f, t, UINT64_MAX, 1, 0, 0, 1, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_select(f, t, 1, 1, 0, 0, 1, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_select(f, t, 2, 1, 0, 1, 0, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_select(f, t, 2, 1, 0, 0, 1048577, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_select(f, t, 2, 1, 0, 10, 9, &out) == FLAYER_INVALID);
    CHECK(flayer_flow_feedback(f, 3, 32, 0) == FLAYER_INVALID);
    out = choose(t, f, 3, UINT32_MAX);
    CHECK(flayer_flow_select(f, t, 4, 0, 0, 0, 1, &out) == FLAYER_NO_ROUTE);
    CHECK(!out.transmit_mask && !out.primary && !out.reserve && !out.stripe_mask && !out.demand);
    CHECK(flayer_table_replace(t, NULL, 0) == FLAYER_OK);
    CHECK(flayer_flow_select(f, t, 5, UINT32_MAX, 0, 0, 1, &out) == FLAYER_NO_ROUTE);
    flayer_flow_destroy(f);
}

static void policies(flayer_table* t) {
    flayer_path paths[] = {
        {.id = 1,
         .domain = 1,
         .flags = FLAYER_UP,
         .rtt_us = 30000,
         .capacity_kbps = 5000,
         .cost = 8},
        {.id = 2,
         .domain = 1,
         .flags = FLAYER_UP,
         .rtt_us = 40000,
         .capacity_kbps = 50000,
         .cost = 2},
        {.id = 3,
         .domain = 2,
         .flags = FLAYER_UP,
         .rtt_us = 300000,
         .capacity_kbps = 2000,
         .cost = 1},
        {.id = 4, .domain = 3, .flags = FLAYER_UP | FLAYER_STANDBY, .rtt_us = 1}};
    const uint32_t preferred[] = {1, 1, 1, 1, 1, 1, 1, 2, 1, 3};
    CHECK(flayer_table_replace(t, paths, 4) == FLAYER_OK);
    for (uint32_t mode = FLAYER_BEST; mode <= FLAYER_COST; ++mode) {
        flayer_flow* flow = flayer_flow_create(mode);
        CHECK(flow);
        const flayer_decision first = choose(t, flow, 0, 15);
        CHECK(first.primary == preferred[mode - 1]);
        CHECK(!(first.transmit_mask & 8));
        if (mode == FLAYER_DUPLICATE || mode == FLAYER_STABLE || mode == FLAYER_ADAPTIVE)
            CHECK(first.transmit_mask == 5); /* path 2 shares a domain with path 1 */
        if (mode == FLAYER_ADAPTIVE)
            CHECK(choose(t, flow, 1500, 15).transmit_mask == 1);
        CHECK(choose(t, flow, 1501, 3).transmit_mask != 3);
        CHECK(choose(t, flow, 1502, 8).transmit_mask == 8);
        CHECK(choose(t, flow, 1503, 2).transmit_mask == 2);
        flayer_flow_destroy(flow);
    }
    flayer_flow* f = flayer_flow_create(FLAYER_ECONOMY);
    flayer_decision out = choose(t, f, 0, 15);
    CHECK(out.transmit_mask == 1 && out.reserve == 3);
    CHECK(flayer_flow_feedback(f, 5, 1, 100) == FLAYER_OK);
    CHECK(choose(t, f, 6, 15).transmit_mask == 4);
    CHECK(flayer_flow_feedback(f, 7, 1, 0) == FLAYER_OK);
    CHECK(flayer_flow_feedback(f, 6, 1, 20) == FLAYER_INVALID);
    CHECK(flayer_flow_feedback(f, 8, 33, 20) == FLAYER_INVALID);
    CHECK(flayer_flow_feedback(f, 8, 1, 30001) == FLAYER_INVALID);
    CHECK(choose(t, f, 2000, 15).transmit_mask == 1);
    paths[0].flags = paths[1].flags = paths[2].flags = 0;
    CHECK(flayer_table_replace(t, paths, 4) == FLAYER_OK);
    CHECK(choose(t, f, 2001, 15).transmit_mask == 8);
    CHECK(flayer_flow_select(f, t, 2002, 7, 0, 2, 2, &out) == FLAYER_NO_ROUTE);
    paths[1].flags = FLAYER_UP;
    CHECK(flayer_table_replace(t, paths, 4) == FLAYER_OK);
    CHECK(choose(t, f, 2003, 15).transmit_mask == 2);
    flayer_flow_destroy(f);
}

static void stripes(flayer_table* t) {
    flayer_path paths[] = {{.id = 1, .flags = FLAYER_UP, .weight = 3},
                           {.id = 2, .flags = FLAYER_UP, .weight = 1}};
    CHECK(flayer_table_replace(t, paths, 2) == FLAYER_OK);
    flayer_flow* f = flayer_flow_create(FLAYER_STRIPE);
    int ones = 0;
    for (uint32_t i = 0; i < 80; ++i) {
        const flayer_decision d = choose(t, f, i, 3);
        CHECK(d.stripe_mask == 3 && (d.transmit_mask == 1 || d.transmit_mask == 2));
        ones += d.transmit_mask == 1;
    }
    CHECK(ones == 60);
    flayer_flow_destroy(f);
    // Changing the numeric scale of weights must preserve byte fairness.
    // Replacing the same telemetry repeatedly must not restart the stripe.
    paths[0].weight = paths[1].weight = 1000;
    f = flayer_flow_create(FLAYER_STRIPE);
    for (uint32_t frame = 0; frame < 10; ++frame) {
        flayer_decision d;
        CHECK(flayer_table_replace(t, paths, 2) == FLAYER_OK);
        CHECK(flayer_flow_select(f, t, frame, 3, 0, 1048576, 1048576, &d) == FLAYER_OK);
        CHECK(d.transmit_mask == (frame % 2 == 0 ? 1u : 2u));
        paths[0].weight = paths[1].weight = 1;
    }
    flayer_flow_destroy(f);
    f = flayer_flow_create(FLAYER_STABLE);
    CHECK(choose(t, f, 1, 3).transmit_mask == 1);
    paths[1].domain = 1;
    CHECK(flayer_table_replace(t, paths, 2) == FLAYER_OK);
    CHECK(choose(t, f, 2, 3).transmit_mask == 3);
    flayer_flow_destroy(f);
}

/* Exercise all mask widths, including bit 31, with changing eligibility. */
static void selection_bounds(flayer_table* table) {
    flayer_path paths[FLAYER_MAX_PATHS] = {0};
    uint32_t up = 0, regular = 0;
    for (uint32_t i = 0; i < FLAYER_MAX_PATHS; ++i) {
        const uint32_t id = FLAYER_MAX_PATHS - i;
        paths[i].id = id;
        paths[i].domain = id % 5;
        paths[i].weight = 1 + id;
        paths[i].capacity_kbps = id * 8000;
        paths[i].rtt_us = id * 1000;
        if (id % 3 == 0)
            continue;
        paths[i].flags = FLAYER_UP;
        up |= flayer_path_bit(id);
        if (id % 2 == 0)
            paths[i].flags |= FLAYER_STANDBY;
        else
            regular |= flayer_path_bit(id);
    }
    CHECK(flayer_table_replace(table, paths, FLAYER_MAX_PATHS) == FLAYER_OK);
    uint32_t seed = 7;
    for (uint32_t mode = FLAYER_BEST; mode <= FLAYER_COST; ++mode) {
        flayer_flow* flow = flayer_flow_create(mode);
        CHECK(flow);
        for (uint32_t i = 0; i < 1024; ++i) {
            seed = seed * 1664525u + 1013904223u;
            const uint32_t allowed =
                i < 32 ? flayer_path_bit(i + 1) : (i % 2 ? seed : seed & ~regular);
            uint32_t valid = allowed & regular;
            if (!valid)
                valid = allowed & up;
            flayer_decision d;
            const int result =
                flayer_flow_select(flow, table, i, allowed, seed >> 16, 1200, 1294, &d);
            if (!valid) {
                CHECK(result == FLAYER_NO_ROUTE && !d.transmit_mask);
                continue;
            }
            CHECK(result == FLAYER_OK && d.transmit_mask);
            CHECK((d.transmit_mask & ~valid) == 0 && (d.stripe_mask & ~valid) == 0);
            CHECK(flayer_path_bit(d.primary) & valid);
            CHECK(!d.reserve || (flayer_path_bit(d.reserve) & valid));
            if (d.stripe_mask)
                CHECK((d.transmit_mask & (d.transmit_mask - 1)) == 0);
        }
        flayer_flow_destroy(flow);
    }
}

int main(void) {
    flayer_table* table = flayer_table_create();
    CHECK(table);
    validation(table);
    policies(table);
    stripes(table);
    selection_bounds(table);
    flayer_table_destroy(table);
    flayer_table_destroy(NULL);
    flayer_flow_destroy(NULL);
    return EXIT_SUCCESS;
}
