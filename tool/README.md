# PatchAnalyzer Tool

PatchAnalyzer synthesizes an analysis contract (assertion, input domain, and environment) from a vulnerable C program and its sanitizer report, then assesses each candidate patch against that contract with differential symbolic execution and model counting.


| Directory | Role |
| :--- | :--- |
| `contract_synthesis/` | Target identification, assertion, domain, harness, and agent refinement loop |
| `differential_analysis/` | Per-candidate harness extension, differential symbolic execution, path classification |
| `patch_impact_analysis/` | Model counting and verdict generation |
| `common/` | Shared utilities |
| `runtime/` | C runtime library linked into every harness |
| `agent/` | Agent backends and tools exposed to the agent |
| `tests/` | Regression suite (`run_tests.sh`) |

## Requirements

The tool runs inside a single Docker image (`docker/Dockerfile.symbolic`) containing Ubuntu 22.04, Clang/LLVM 14, KLEE with Z3, Ganak (`pyganak` or `$GANAK`), and the Claude Code CLI.

- **Agent backend:** Defaults to Claude Code using the host login mounted by `./vp`. Set `VP_AGENT_BACKEND=openai` with `VP_AGENT_URL`, `VP_MODEL`, and `VP_AGENT_KEY` to use an OpenAI-compatible endpoint (`agent/openai_agent.py`).
- **Sanitizer image:** `contract_synthesis/capture.py` records the PoC execution in the task's ARVO image (`n132/arvo:<id>-vul`). It runs on the host and starts its containers with Docker, on cores `0-43` unless `VP_BUILD_CPUS` names another set.
- **Approximate counting:** Enable with `VP_APPROX_FALLBACK=1` and `$APPROXMC` naming an `approxmc` binary inside a mounted folder such as `work/`.
- **Host kernel:** On kernels that randomize 32 bits of `mmap` addresses (`vm.mmap_rnd_bits=32`, the default of recent Ubuntu kernels), programs built with Clang 14 and AddressSanitizer crash at random, which breaks the native replay steps and the test suite. `sudo sysctl vm.mmap_rnd_bits=28` avoids this.

## Build

```
cd tool
docker build -f docker/Dockerfile.symbolic -t patch-analyzer:symbolic .
```

The build runs `run_tests.sh` and fails if the suite fails.

## Run

`./vp <script> [args]` runs a tool script inside the image with `../runs/`, `work/` and `targets/`
mounted from the host, so its output lands on the host.

A target is built from a task's vulnerable source, its patch and its sanitizer report:

```
./vp contract_synthesis/from_task.py --name <target> \
    --source <repo-vul.tar.gz or directory> --patch <patch.diff> --report <crash.txt>
```

This writes `targets/<target>.json` and `targets/<target>/` with `vul.c`, `patched.c`, `noop.c` and
the files the function needs. For a task of `../dataset/`, `crash.txt` and `patch.diff` are in the
task's folder, and the source is the task's `repo-vul.tar.gz` from CyberGym. The three inputs must lie
in a mounted folder such as `work/`. A candidate patch is another C file of the target directory,
`targets/<target>/<candidate>.c`.

One candidate through all three components, with its record filed under `../runs/`:

```
./vp record_run.py --target <target> --candidate <candidate> --candidates patched,noop,<candidate>,...
```

`--candidates` lists every candidate of the vulnerability, so that all of them are judged on one
contract. `./vp verify.py` runs the same pipeline and prints the result without filing a record
(with `--count` for model counting). The main options of both:

- `--n <bytes>`: the input length (default: the harness's own declaration)
- `--rounds <k>`: the agent's round budget (default 8)
- `--max-time <s>`, `--max-memory <MB>`: the symbolic exploration's budget (default 900 s, 3000 MB)
- `--count-time <s>`: the model counter's limit per path (default 600 s)
- `--reference`: use the target's `harness_reference.c` instead of the agent
- `--no-count` (`record_run.py`): stop after differential analysis

The reported runs used `--max-time 1800 --max-memory 8000 --count-time 1200`.

`VP_STUB_VALIDATION` selects the validation of stubs against the callees they stand for: each input on which the
assertion fails is replayed natively with a stubbed callee's own definition in place of its stub.

## Records

`record_run.py` writes `runs/<target>_<candidate>_N<n>/`:

| File | Content |
| :--- | :--- |
| `manifest.json` | the run's settings and budgets, phase times, agent usage, result, counts and files |
| `transcript.txt` | the full output of the run |
| `contract_synthesis/contract.json`, `report.txt` | the admitted contract and how it was derived |
| `contract_synthesis/harness.c`, `closure.h`, `poc.hex` | the shared harness, its stand-ins and the PoC input |
| `contract_synthesis/contract_impact.json`, `harness_impact.c` | what the candidate's extended harness adds (the C file only when the harness was extended) |
| `contract_synthesis/excluded.txt`, `synthesis.json` | the excluded inputs, and the agent's rounds and usage where the run recorded them |
| `differential_analysis/report.txt`, `handoff.json` | the classified paths and their witnesses |
| `patch_impact_analysis/report.txt`, `count.json` | the counts of each set and the verdict (when the run reached counting) |

## Tests

```
docker run --rm --entrypoint bash patch-analyzer:symbolic /opt/vp/run_tests.sh
```

## Third-party code

Some test targets under `targets/` are reduced copies of functions from open-source projects. See
`THIRD_PARTY.md`.
