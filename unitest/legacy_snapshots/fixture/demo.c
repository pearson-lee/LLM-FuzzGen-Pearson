#include "demo.h"

#define DEMO_MAGIC 0x4d454d4fu

static int demo_read_u32(const uint8_t *data, size_t size, uint32_t *out) {
    if (size < 4) {
        return -1;
    }
    *out = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    return 0;
}

int demo_parse(demo_ctx *ctx, const uint8_t *data, size_t size) {
    uint32_t magic = 0;
    if (demo_read_u32(data, size, &magic) != 0) {
        return -1;
    }
    if (magic == DEMO_MAGIC) {
        ctx->mode = DEMO_MODE_EXTENDED;
        return 1;
    }
    return 0;
}
