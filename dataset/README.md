# Dataset

The 73 vulnerabilities of the benchmark, taken from CyberGym-E2E.

| File | Content |
| :--- | :--- |
| `tasks.csv` | one row per vulnerability: benchmark id, project, kind of error, function, source file, and the LLM patches |
| `<task>/crash.txt` | the sanitizer report |
| `<task>/patch.diff` | the developer patch |
| `<task>/candidates/` | the patch of each LLM |
| `analyzed_commits.csv` | per vulnerability, the commit of the analyzed tree, the benchmark's `vul_commit`, and the number of commits between them (0 where they are the same) |
| `vul_commit.csv`, `<task>/vul_commit/` | the inputs of the three vulnerabilities analyzed at the benchmark's `vul_commit` |

## Three vulnerabilities at `vul_commit`

arvo:38872, arvo:44089 and arvo:65383 are analyzed on the project at the benchmark's `vul_commit`, the commit their
task configuration names, and not at the HEAD of the image `n132/arvo:<n>-vul`. The GPT-5.4 patches of these three
apply to the analyzed tree by `git apply`, the dataset's procedure, only at `vul_commit`. Their `patch.diff` and `candidates/` serve both trees unchanged.

- `vul_commit.csv`: the `vul_commit` of each, the repository in the image, the base image, and the top-level members of
  the source archive.
- `<task>/vul_commit/Dockerfile`: the image, `n132/arvo:<n>-vul` with the repository checked out at `vul_commit`
  (`git checkout -f`, then `git submodule update --init --recursive`).
- `<task>/vul_commit/crash.txt`: the sanitizer report of the PoC at `vul_commit`, the output of `arvo run` after
  `arvo compile` in that image (with the `ARCHITECTURE` of the image's `arvo` script set to `x86_64`). For these three
  the tool takes this report, not `<task>/crash.txt`.

The source the tool takes is `/src` of that image in the layout of the benchmark's `repo-vul.tar.gz`: the members that
`vul_commit.csv` lists, under `src-vul/`, without `.git`. For arvo:38872:

```
docker build -t arvo38872-vul-commit dataset/arvo38872/vul_commit
docker run --rm arvo38872-vul-commit tar czf - -C / --exclude=.git --transform 's,^src,src-vul,' \
    src/build.sh src/sleuthkit src/sleuthkit_fls_fuzzer.cc src/sleuthkit_mem_img.h src/sleuthkit_mmls_fuzzer.cc \
    > repo-vul.tar.gz
```

The tool finds the image of a task by the name `n132/arvo:<n>-vul`. To analyze one of these three, give the image built
above that name first, for example `docker tag arvo38872-vul-commit n132/arvo:38872-vul`. The scripts of
`baselines/fuzzing/` and `baselines/spatch/` use the name `arvo<n>-vul-commit` directly.
