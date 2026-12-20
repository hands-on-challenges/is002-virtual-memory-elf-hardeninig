#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int install_mprotect_exec_filter(void) {
    /*
     * Filtro seccomp-bpf (x86-64):
     * - Valida arquitetura AUDIT_ARCH_X86_64
     * - Se syscall == SYS_mprotect e (arg2 & PROT_EXEC) != 0, retorna EPERM
     * - Caso contrario, permite a syscall
     */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 0, 3),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[2]))),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
        return -1;
    }

    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
        perror("seccomp(SECCOMP_SET_MODE_FILTER)");
        return -1;
    }

    return 0;
}

int main(void) {
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    void *mem = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    printf("[seccomp_guard] Instalando filtro seccomp-bpf para bloquear mprotect(..., PROT_EXEC)\n");
    if (install_mprotect_exec_filter() != 0) {
        munmap(mem, page_size);
        return 1;
    }

    printf("[1] Testando mprotect(PROT_READ) [sem PROT_EXEC]...\n");
    if (mprotect(mem, page_size, PROT_READ) == 0) {
        printf("    OK: permitido pelo filtro\n");
    } else {
        printf("    FALHA inesperada: %s\n", strerror(errno));
    }

    printf("[2] Testando mprotect(PROT_READ | PROT_EXEC) [com PROT_EXEC]...\n");
    if (mprotect(mem, page_size, PROT_READ | PROT_EXEC) != 0) {
        printf("    BLOQUEADO conforme esperado: errno=%d (%s)\n", errno, strerror(errno));
    } else {
        printf("    ERRO: filtro nao bloqueou PROT_EXEC\n");
    }

    munmap(mem, page_size);
    return 0;
}
