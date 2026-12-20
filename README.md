# Laboratório: Memória Virtual, Hardening ELF e Contenção com seccomp-bpf

Conjunto de quatro experimentos autocontidos em C para inspecionar, em Linux x86-64, como o kernel e o processador aplicam permissões de página, como flags de compilação alteram a eficácia do ASLR e do hardening ELF, e como filtros `seccomp-bpf` restringem transições executáveis em tempo de execução.

Todos os binários são sintéticos e benignos, voltados exclusivamente à inspeção arquitetural, verificação de mitigações e telemetria defensiva.

## Estrutura dos arquivos

- `c/wx_probe.c`: demonstra o bloqueio de execução em página `rw-p` pelo bit NX (`--sem-mprotect`) e o ciclo benigno `W^X` (`mmap` -> `mprotect` -> `munmap`) com um stub de dois opcodes (`mov eax, 42; ret`).
- `c/layout_probe.c`: imprime endereços reais de `.text`, stack, heap e `libc` em execuções seguidas, comparando um build `-no-pie` (`EXEC`) com um build `-fPIE -pie` (`DYN`).
- `c/hardening_probe.c`: permite comparar cabeçalhos ELF (`Type`, `GNU_STACK`, `GNU_RELRO`, `BIND_NOW`) e presença de *stack canary* (`__stack_chk_fail`) entre builds sem e com hardening.
- `c/seccomp_guard.c`: instala um filtro `seccomp-bpf` no próprio processo que bloqueia `mprotect` quando o bit `PROT_EXEC` (`0x4`) está ativado, mantendo permitidas chamadas sem `PROT_EXEC`.
- `Containerfile` e `compose.yml`: ambiente reproduzível em Podman com `gcc`, `binutils`, `strace`, `gdb` e `procps`.
- `Makefile`: automação de build, execução, inspeção e limpeza.

## Execução rápida

### Localmente (Linux x86-64 com `gcc` e `binutils`)

```bash
make help
make build
make test-all
```

### Em container Podman

```bash
make image
make shell
# dentro do container:
make test-all
```

## Roteiro dos experimentos

1. **Ciclo W^X e NX**
   ```bash
   make run-wx
   make run-wx-nx
   strace -e trace=mmap,mprotect,munmap ./out/wx_probe
   ```
   Para observar a página anônima ao vivo em `/proc/<pid>/maps`, execute `./out/wx_probe --pause` em um terminal e leia o mapa do PID exibido em outro terminal antes de pressionar Enter.

2. **ASLR com `-no-pie` vs. `-fPIE -pie`**
   ```bash
   make run-layout
   ```
   Compare os endereços impressos nas duas execuções de cada binário e verifique `Type: EXEC` versus `Type: DYN` sob `kernel.randomize_va_space`.

3. **Mitigações ELF no compilador**
   ```bash
   make run-hardening
   objdump -d ./out/hardening_probe-hardened | grep -A 25 "<inspect_buffer>:"
   ```
   Observe a leitura do *stack canary* (`__stack_chk_fail`) e a presença de `GNU_RELRO` com `BIND_NOW` (`Full RELRO`) no binário endurecido.

4. **Contenção de `mprotect(..., PROT_EXEC)` com `seccomp-bpf`**
   ```bash
   make run-seccomp
   strace -e trace=mmap,mprotect,seccomp,prctl ./out/seccomp_guard
   ```
   Confirme que `mprotect(PROT_READ)` é aceito enquanto `mprotect(PROT_READ | PROT_EXEC)` retorna `EPERM` diretamente do kernel.

## Telemetria complementar (`auditd`)

Em um host Linux com privilégios administrativos e `auditd` ativo, é possível registrar qualquer tentativa de tornar uma página executável testando o bit `PROT_EXEC` (`0x4`) no terceiro argumento (`a2`) da syscall `mprotect`:

```bash
auditctl -a always,exit -F arch=b64 -S mprotect -F a2\&0x4 -k exec_mem
ausearch -k exec_mem
```

## Limpeza

```bash
make clean      # remove artefatos de build e arquivos temporarios
make distclean  # tambem remove a imagem Podman local
```
