#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void inspect_buffer(const char *label) {
    char buf[32];
    memset(buf, 0, sizeof(buf));
    strncpy(buf, label, sizeof(buf) - 1);
    printf("[hardening_probe] buf=%s (addr=%p)\n", buf, (void *)buf);
}

int main(void) {
    inspect_buffer("verificacao-mitigacoes-elf");
    return 0;
}
