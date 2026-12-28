FROM n132/arvo:65383-vul
RUN cd /src/htslib && git checkout -f 61b037bb881e85259f8df30c78d99ad3a357ed52 && (git submodule update --init --recursive 2>&1 | tail -3 || true) && git rev-parse HEAD && git status --short | wc -l
