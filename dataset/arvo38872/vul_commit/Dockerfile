FROM n132/arvo:38872-vul
RUN cd /src/sleuthkit && git checkout -f ebdaf6ddd59f4181750596af110bbf97c4665af1 && (git submodule update --init --recursive 2>&1 | tail -3 || true) && git rev-parse HEAD && git status --short | wc -l
