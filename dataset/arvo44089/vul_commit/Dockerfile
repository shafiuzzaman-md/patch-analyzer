FROM n132/arvo:44089-vul
RUN cd /src/libplist && git checkout -f 7ddb1bd9e1d8bba58295d2e7e4872bcc6386968c && (git submodule update --init --recursive 2>&1 | tail -3 || true) && git rev-parse HEAD && git status --short | wc -l
