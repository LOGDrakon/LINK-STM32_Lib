/*
 * Tampon circulaire mono-producteur / mono-consommateur, sûr entre une
 * interruption (producteur) et la boucle principale (consommateur).
 */
#ifndef LINK_STM32_RINGBUF_H
#define LINK_STM32_RINGBUF_H

#include <stddef.h>
#include <stdint.h>

#ifndef LINK_RING_SIZE
#define LINK_RING_SIZE 1024u /* puissance de 2 */
#endif

typedef struct {
    uint8_t data[LINK_RING_SIZE];
    volatile uint32_t head; /* écrit par le producteur */
    volatile uint32_t tail; /* écrit par le consommateur */
    volatile uint32_t dropped;
} link_ring_t;

static inline void link_ring_push(link_ring_t *r, const uint8_t *src, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint32_t h = r->head;
        if (h - r->tail >= LINK_RING_SIZE) {
            r->dropped++;
            return;
        }
        r->data[h & (LINK_RING_SIZE - 1u)] = src[i];
        r->head = h + 1u;
    }
}

static inline size_t link_ring_pop(link_ring_t *r, uint8_t *dst, size_t cap)
{
    size_t n = 0;
    uint32_t t = r->tail;
    while (n < cap && t != r->head) {
        dst[n++] = r->data[t & (LINK_RING_SIZE - 1u)];
        t++;
    }
    r->tail = t;
    return n;
}

#endif
