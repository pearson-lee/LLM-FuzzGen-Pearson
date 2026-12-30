#ifndef DEMO_H
#define DEMO_H

#include <stddef.h>
#include <stdint.h>

typedef enum { DEMO_MODE_BASIC, DEMO_MODE_EXTENDED } demo_mode;

typedef struct {
    demo_mode mode;
} demo_ctx;

int demo_parse(demo_ctx *ctx, const uint8_t *data, size_t size);

#endif
