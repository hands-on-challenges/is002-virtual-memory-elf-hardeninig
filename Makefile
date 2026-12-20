CC      := gcc
OUT     := out
RUNTIME := podman
COMPOSE := podman compose
IMAGE   := localhost/lab-02-memoria-elf-seccomp:latest

BINS := $(OUT)/wx_probe \
        $(OUT)/layout_probe-nopie \
        $(OUT)/layout_probe-pie \
        $(OUT)/hardening_probe-plain \
        $(OUT)/hardening_probe-hardened \
        $(OUT)/seccomp_guard

.PHONY: help build run-wx run-wx-nx run-layout run-hardening run-seccomp test-all \
        image shell clean distclean

help: ## Mostra os alvos disponiveis
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(OUT):
	mkdir -p $(OUT)

build: $(BINS) ## Compila todos os experimentos comparativos

$(OUT)/wx_probe: c/wx_probe.c | $(OUT)
	$(CC) -O2 -Wall -Wextra -fPIE -pie $< -o $@

$(OUT)/layout_probe-nopie: c/layout_probe.c | $(OUT)
	$(CC) -O0 -g -Wall -Wextra -fno-stack-protector -no-pie $< -o $@

$(OUT)/layout_probe-pie: c/layout_probe.c | $(OUT)
	$(CC) -O2 -g -Wall -Wextra -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now $< -o $@

$(OUT)/hardening_probe-plain: c/hardening_probe.c | $(OUT)
	$(CC) -O0 -g -Wall -Wextra -fno-stack-protector -no-pie -Wl,-z,norelro $< -o $@

$(OUT)/hardening_probe-hardened: c/hardening_probe.c | $(OUT)
	$(CC) -O2 -g -Wall -Wextra -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now $< -o $@

$(OUT)/seccomp_guard: c/seccomp_guard.c | $(OUT)
	$(CC) -O2 -Wall -Wextra -fPIE -pie $< -o $@

run-wx: build ## Executa o ciclo W^X benigno (mmap rw-p -> mprotect r-xp -> munmap)
	@echo "=== Ciclo W^X benigno ==="
	./$(OUT)/wx_probe

run-wx-nx: build ## Testa o bloqueio por NX tentando executar pagina rw-p (esperado: SIGSEGV)
	@echo "=== Teste de bloqueio NX (SIGSEGV esperado) ==="
	-./$(OUT)/wx_probe --sem-mprotect

run-layout: build ## Compara enderecos .text/stack/heap/libc entre -no-pie e -fPIE -pie
	@echo "=== ASLR/PIE: readelf Type ==="
	readelf -h $(OUT)/layout_probe-nopie | grep -E "Type:"
	readelf -h $(OUT)/layout_probe-pie | grep -E "Type:"
	@echo "=== randomize_va_space ==="
	@cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo "indisponivel"
	@echo "=== Execucoes -no-pie (2x) ==="
	./$(OUT)/layout_probe-nopie
	@echo "---"
	./$(OUT)/layout_probe-nopie
	@echo "=== Execucoes -fPIE -pie (2x) ==="
	./$(OUT)/layout_probe-pie
	@echo "---"
	./$(OUT)/layout_probe-pie

run-hardening: build ## Compara GNU_STACK, RELRO/BIND_NOW e Stack Canary entre builds
	@echo "=== Cabecalhos ELF: plain ==="
	readelf -h -lW -d $(OUT)/hardening_probe-plain | grep -E "Type:|GNU_STACK|GNU_RELRO|BIND_NOW" || true
	@echo "=== Cabecalhos ELF: hardened ==="
	readelf -h -lW -d $(OUT)/hardening_probe-hardened | grep -E "Type:|GNU_STACK|GNU_RELRO|BIND_NOW" || true
	@echo "=== Referencia a __stack_chk_fail ==="
	nm -u $(OUT)/hardening_probe-plain | grep stack_chk || echo "plain: sem stack canary"
	nm -u $(OUT)/hardening_probe-hardened | grep stack_chk || echo "hardened: sem stack canary"
	./$(OUT)/hardening_probe-hardened

run-seccomp: build ## Executa o filtro seccomp-bpf que bloqueia mprotect(..., PROT_EXEC)
	@echo "=== Teste seccomp-bpf ==="
	./$(OUT)/seccomp_guard

test-all: run-wx run-layout run-hardening run-seccomp ## Executa todas as verificacoes nao-destrutivas

image: ## Constroi a imagem Podman do laboratorio
	$(RUNTIME) build -f Containerfile -t $(IMAGE) .

shell: image ## Abre um shell interativo dentro do container Podman
	$(RUNTIME) run --rm -it -v "$$(pwd):/lab:Z" $(IMAGE) /bin/bash

clean: ## Remove artefatos de build e temporarios
	rm -rf $(OUT) *.o *.out maps_*.txt strace_*.txt

distclean: clean ## Remove artefatos locais e imagem Podman do laboratorio
	-$(RUNTIME) rmi -f $(IMAGE)
