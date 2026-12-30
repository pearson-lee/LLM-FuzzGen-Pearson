#include <stddef.h>
#include <stdint.h>

#include "demo.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    demo_ctx ctx = {DEMO_MODE_BASIC};
    demo_parse(&ctx, data, size);
    return 0;
}
