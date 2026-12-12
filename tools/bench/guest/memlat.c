/* Random pointer-chase memory latency (TLB/page-walk sensitive -> shows host THP/hugepage effect).
 * Built on the host by bench.py (`cc -O2`), copied into the guest via qemu-guest-agent.
 * usage: memlat <MiB> <steps>   -> prints {"MiB":..,"ns_per_access":..}
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>

static uint64_t s = 88172645463325252ull;
static uint64_t xr(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }

int main(int argc, char **argv) {
    size_t mib = argc > 1 ? strtoull(argv[1], 0, 10) : 1024;
    size_t steps = argc > 2 ? strtoull(argv[2], 0, 10) : 20000000;
    size_t line = 64, n = mib * 1024 * 1024 / line;
    char *mem = aligned_alloc(4096, n * line);
    if (!mem) return 1;
    size_t *perm = malloc(n * sizeof *perm);
    if (!perm) return 1;
    for (size_t i = 0; i < n; i++) perm[i] = i;
    for (size_t i = n - 1; i > 0; i--) { /* Sattolo: one cycle through all lines */
        size_t j = xr() % i, t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    for (size_t i = 0; i < n; i++) *(char **)(mem + perm[i] * line) = mem + perm[(i + 1) % n] * line;
    free(perm);
    char *p = mem;
    for (size_t i = 0; i < n; i++) p = *(char **)p; /* warm-up: touch everything once */
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (size_t i = 0; i < steps; i++) p = *(char **)p;
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ns = (b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec);
    printf("{\"MiB\": %zu, \"steps\": %zu, \"ns_per_access\": %.2f, \"sink\": %d}\n", mib, steps, ns / steps, (int)((uintptr_t)p & 1));
    return 0;
}
