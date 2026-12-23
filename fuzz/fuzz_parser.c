#include "rbp/parser.h"
#include "rbp/types.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rbp_record_t rec;
    rbp_record_init(&rec);
    (void)rbp_parse_buffer(data, size, "S-1-5-21-0-0-0-1001/$IFUZZ01.bin", &rec);
    rbp_record_free(&rec);
    return 0;
}

#if defined(RBP_FUZZ_STANDALONE)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Deterministic standalone fuzz driver for CI and environments without libFuzzer.
 * Feeds structured mutations and pseudo-random byte streams into rbp_parse_buffer()
 * to exercise boundary checks under ASan/UBSan.
 */
static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13U;
    x ^= x >> 7U;
    x ^= x << 17U;
    *state = x;
    return x;
}

int main(int argc, char **argv) {
    size_t iterations = 25000U;
    if (argc > 1) {
        unsigned long parsed = strtoul(argv[1], NULL, 10);
        if (parsed > 0UL && parsed <= 1000000UL) {
            iterations = (size_t)parsed;
        }
    }

    uint64_t rng = 0x5242505F46555A5AULL;
    uint8_t buf[2048];

    /* Seed edge cases: sizes 0..64 */
    for (size_t sz = 0U; sz <= 64U; ++sz) {
        memset(buf, 0, sz);
        LLVMFuzzerTestOneInput(buf, sz);
        memset(buf, 0xFF, sz);
        LLVMFuzzerTestOneInput(buf, sz);
    }

    for (size_t iter = 0U; iter < iterations; ++iter) {
        size_t sz = (size_t)(xorshift64(&rng) % sizeof(buf));
        for (size_t i = 0U; i < sz; ++i) {
            buf[i] = (uint8_t)(xorshift64(&rng) & 0xFFU);
        }

        /* Bias 75% of inputs toward valid Version 1 or Version 2 headers to reach deep paths */
        uint64_t mode = xorshift64(&rng) % 4U;
        if (sz >= 8U && (mode == 1U || mode == 2U)) {
            memset(buf, 0, 8U);
            buf[0] = (uint8_t)mode;
        } else if (sz >= 28U && mode == 3U) {
            memset(buf, 0, 8U);
            buf[0] = 2U;
            uint32_t max_chars = (uint32_t)((sz - 28U) / 2U);
            uint32_t chosen = (max_chars > 0U) ? (uint32_t)(xorshift64(&rng) % (max_chars + 4U)) : 0U;
            buf[24] = (uint8_t)(chosen & 0xFFU);
            buf[25] = (uint8_t)((chosen >> 8U) & 0xFFU);
            buf[26] = (uint8_t)((chosen >> 16U) & 0xFFU);
            buf[27] = (uint8_t)((chosen >> 24U) & 0xFFU);
        }

        LLVMFuzzerTestOneInput(buf, sz);
    }

    printf("Standalone fuzzer completed %zu iterations with 0 crashes.\n", iterations);
    return 0;
}
#endif
