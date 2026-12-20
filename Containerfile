FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        binutils \
        file \
        strace \
        gdb \
        procps \
        python3 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY c/ ./c/
COPY Makefile ./

RUN make build

CMD ["/bin/bash"]
