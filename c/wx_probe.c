#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void dump_line_for_addr(uintptr_t target) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) {
        perror("fopen(/proc/self/maps)");
        return;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long start = 0;
        unsigned long end = 0;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
            if (target >= start && target < end) {
                printf("  /proc/self/maps: %s", line);
                break;
            }
        }
    }
    fclose(fp);
}

int main(int argc, char **argv) {
    const uint8_t stub[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 }; /* mov eax, 42; ret */
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    int skip_mprotect = (argc > 1 && strcmp(argv[1], "--sem-mprotect") == 0);
    int pause_mode = (argc > 1 && strcmp(argv[1], "--pause") == 0);

    printf("[wx_probe] PID = %d | page_size = %zu bytes\n", getpid(), page_size);

    void *mem = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    printf("[1] mmap(PROT_READ | PROT_WRITE, MAP_ANONYMOUS) -> %p\n", mem);
    dump_line_for_addr((uintptr_t)mem);

    memcpy(mem, stub, sizeof(stub));
    printf("[2] Stub benigno copiado (%zu bytes: mov eax, 42; ret)\n", sizeof(stub));

    if (skip_mprotect) {
        printf("[3] Modo --sem-mprotect: tentando executar pagina rw-p (esperado: SIGSEGV por NX)...\n");
        fflush(stdout);
    } else {
        if (mprotect(mem, page_size, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect");
            munmap(mem, page_size);
            return 1;
        }
        printf("[3] mprotect(PROT_READ | PROT_EXEC) concluido\n");
        dump_line_for_addr((uintptr_t)mem);
    }

    if (pause_mode) {
        printf("[*] Pausado para inspecao externa em /proc/%d/maps. Pressione Enter para continuar...", getpid());
        fflush(stdout);
        (void)getchar();
    }

    int (*fn)(void) = (int (*)(void))mem;
    int result = fn();
    printf("[4] Execucao concluida: retorno = %d\n", result);

    if (munmap(mem, page_size) != 0) {
        perror("munmap");
        return 1;
    }
    printf("[5] munmap() concluido: pagina removida do espaco de enderecamento\n");
    return 0;
}
