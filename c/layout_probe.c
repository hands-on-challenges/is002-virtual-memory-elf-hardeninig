#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void sample_text_fn(void) {
    /* Funcao de referencia para observar o endereco da secao .text */
}

int main(void) {
    int stack_var = 0x1337;
    void *heap_ptr = malloc(64);
    if (!heap_ptr) {
        perror("malloc");
        return 1;
    }

    printf("text  (sample_text_fn): %p\n", (void *)(uintptr_t)sample_text_fn);
    printf("stack (&stack_var):     %p\n", (void *)&stack_var);
    printf("heap  (heap_ptr):       %p\n", heap_ptr);
    printf("libc  (printf):         %p\n", (void *)(uintptr_t)&printf);

    free(heap_ptr);
    return 0;
}
