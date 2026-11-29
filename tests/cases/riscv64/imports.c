/* A shared object without symbols for its own code: the imported functions
 * are reached through linkage stubs, and the static ones only by calls and
 * tail calls. */
#include <stddef.h>

extern int puts(const char *);
extern size_t strlen(const char *);
extern void *memcpy(void *, const void *, size_t);

volatile int sink;

__attribute__((noinline)) static int weigh(const char *text, int scale) {
    int total = 0;
    for (size_t i = 0; text[i] != 0; i++) {
        total += text[i] * scale;
        sink = total;
    }
    return total;
}

__attribute__((noinline)) static int last(int value) {
    sink = value;
    return value + 1;
}

int report(const char *text) {
    puts(text);
    return (int)strlen(text) + weigh(text, 3);
}

int forward(const char *text) { return puts(text); }

int chain(int value) { return last(value * 2); }

int copy(char *to, const char *from) {
    memcpy(to, from, strlen(from) + 1);
    return weigh(to, 1);
}
