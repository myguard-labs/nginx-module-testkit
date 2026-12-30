# CI

Two workflows start on their own. Everything else is a `workflow_call` file that both of
them use, so no job exists twice.

- **`ci.yml`, on a pull request:** quick checks of what the change touches, on nginx
  mainline. A documentation change runs only the linters.
- **`ci-deep.yml`, monthly and by hand:** everything slow, on every supported server. Run
  it on a branch before a release or a risky merge:
  `gh workflow run ci-deep.yml --ref BRANCH`, with `-f part=fuzz` for one part.

| Workflow | Pull request | CI Deep | Locally |
|---|---|---|---|
| `lint.yml` | always: shellcheck, generated files, mutation anchors, README tables, licences, actionlint, zizmor, tests of the CI scripts | | `ci/tools/lint.sh`, `ci/tests/tools/run.sh` |
| `build-test.yml` | nginx mainline: the probe against its headers, every scenario, and proof that a scenario can fail | also nginx stable and Angie, and the mutations that need a server | `ci/tools/build-server.sh`, `check-probe.sh`, `scenario-tree.sh` |
| `selftest.yml` | the C and shell suites with gcc and clang, and nothing is left in the tree; the JSON parser stays linear | also with `SAN=1`, and in a Turkish and a German locale | `ci/tools/selftests.sh`, `ci/prober/perf/cachegrind-scale.sh` |
| `analyzers.yml` | `gcc -fanalyzer`, cppcheck, clang-tidy; headers, hardening, reproducible build | the same, with newer analyzers | `ci/tools/analyzers.sh`, `check-prober.sh` |
| `fuzzing.yml` | when a parser can have changed: replay the corpus under ASan and UBSan | and 30 minutes of fuzzing per target | `ci/prober/fuzz/fuzz.sh` |
| `codeql.yml` | | CodeQL on the prober | |
| in `ci-deep.yml` | | mutations of the C code, 32-bit, s390x (emulated) | `MUT_KIND=c ci/prober/mutate.sh`, `CC="gcc -m32" ci/prober/test.sh`, `ci/tools/s390x.sh` |

`ci/tools/ci-changes.sh` decides what a change touches; a path it does not know runs
everything. Require only the check `gate` in branch protection: it is red when a selected
job did not pass or did not run, and its name stays when jobs change.

A failure is a red run, and for fuzzing an artifact with the input that crashed.

## Servers

`.github/versions.env` has the versions and their SHA-256. A new version also needs a row
in `ci/prober/skip-allowlist.sh`, which fails for a server it does not know, and in
`tools/build-consumers.sh`.

The built server is cached under the digest of its tarball and a hash of the module and
the probe, and only an exact match is used.

## What this CI is for, and what it is not

The README describes what the tool does to a *consumer's* module. This section
says what **this repo's own CI** spends its budget on.

**This is a probe tool for nginx. It is not an nginx module, and it is not a
test suite for nginx itself.**

That distinction decides what belongs in CI here. The thing under test is *our
own code* — the `prober` binary, its rule parser, the probe's JSON emitter, the
shell plumbing that boots a server and diffs snapshots. nginx is the fixture we
run our tool against, not the subject. When a scenario boots nginx, it is there
to give the prober something real to talk to.

Concretely:

- **We test our test tool.** Does the parser accept the rules it should and
  reject the ones it should not? Does a snapshot diff report the delta that is
  actually there? Does a gate fail when its own control is broken? That is the
  whole job.
- **We do not test nginx's memory safety.** nginx upstream has its own
  sanitizer and fuzzing coverage, and it is far better resourced than ours.
  Instrumenting nginx core here spends our CI budget re-testing someone else's
  code, and every finding it could produce is a finding for upstream, not for
  this repo.
- **ASan/UBSan coverage:** No sanitizer instrumentation on nginx itself (the
  self-tests, the scenarios and the mutation gates do not compile nginx under
  ASan/UBSan). The parser fuzz targets replay their corpus under gcc + ASan/UBSan on
  every PR that can change a parser; this is a Decided policy, not a gap. The
  self-tests also run once in their `SAN=1` build, to prove that this build works
  and leaves the tree clean (in CI Deep); the scenarios never do. The self-tests, the mutation
  gates, and the scenario oracles are what actually prove the tool works.

The known cost of that last rule: a memory error in the prober that only a scenario
reaches is not caught. If one is suspected, the move is a one-off local sanitizer
build (`SAN=1 ci/prober/build.sh`, then the scenario), not a new permanent CI job.

**Also not in scope:** valgrind on nginx, whole-server fuzzing, and performance
benchmarking of nginx itself. Fuzzing our *own* parser is in scope and stays.

**Do not add a test here that the Perl suite can already do.** A consuming
module has `Test::Nginx::Socket` and its own `.t` files, and that is the right
home for ordinary request/response behaviour: status codes, headers, body
content, rewrites, `error_page`, config permutations. This harness exists for
the assertions the Perl suite structurally *cannot* make — what the worker looks
like from the inside, before and after: cycle-pool bytes, descriptor counts,
slab pages, allocation neutrality across a request or a reload. If a proposed
scenario could be written as a `.t` file with no probe snapshot, write it as a
`.t` file. The overlap is not free: a second suite asserting the same thing is
another place to update when behaviour changes, and it dilutes the signal this
one exists to give.

### The test that decides it, for scenarios

Booting or reloading nginx does **not** make a scenario out of scope. The
question is what the *oracle asserts*:

- If it asserts that **our measurement stays correct** — cycle-pool counters
  equal across a reload, fd accounting flat under pressure, the prober's reader
  framing a pipelined response correctly — it is in scope. Reloads and signals
  are precisely where module leaks surface, so most of the `reload-*` and
  `usr2-*` scenarios are core tool coverage despite looking nginx-shaped.
- If it asserts that **nginx does its own job** — resolves a location, serves an
  `error_page`, runs a subrequest without corrupting the parent — that is
  upstream's to prove. Removed 2026-07-28: `config-matrix`, `event-methods`,
  `internal-redirect`, `subrequest`.

Two that read as nginx-behaviour from their names are deliberately kept, because
our own C names them as the thing that proves it. `keepalive-bleed` is the
negative control for the prober's framing-aware reader — `ci/prober/http.c` points
at it for the conn-reuse split, and it is the shape `stateful-property-fuzz`
builds its pipeline kind on. `clock-jump` LD_PRELOADs libfaketime on purpose, to
prove a timer parked before a backward wall-clock step still fires on schedule
after it — i.e. that elapsed time is measured on `CLOCK_MONOTONIC` and cannot be
walked backwards by a stepping wall clock. It runs with
`FAKETIME_DONT_FAKE_MONOTONIC=1`, because faking the monotonic clock too would
measure libfaketime rather than the server; see
[docs/attack-environment.md](../docs/attack-environment.md).

`zone-exhaustion` went on the same date for a worse reason. Its name promised
zone exhaustion; its `nginx.conf` set `worker_connections 10`; its rule sent two
sequential `Connection: close` requests and asserted `status=200`. Nothing ever
approached the limit, and no `limit_conn` or `limit_req` existed anywhere in the
tree. It would have passed with the mechanism it named entirely broken — and a
gate that cannot fail is the precise defect the rest of this suite exists to
catch, so it does not get to live in it.

## What is not here on purpose

- **No sanitizer or Valgrind on nginx.** nginx is the fixture here and not the subject;
  "What this CI is for, and what it is not" above.
- **No limit on a coverage percentage.** Tests that only touch lines raise it.
  `ci/prober/coverage-director.sh` shows what no test reaches.
