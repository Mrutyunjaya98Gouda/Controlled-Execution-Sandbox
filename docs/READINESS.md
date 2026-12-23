# Readiness

State: **beta**. Every gate passed with [version 2.0.0](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/releases/tag/v2.0.0). It stays a beta because it is new. There has been no independent security review. A separate reviewer attacked the project before its first release and found one serious fault, which is fixed. But that reviewer was an AI too, like the author of most of the code.

CI is [this workflow](../.github/workflows/ci.yml). Its newest runs are [here](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/actions/workflows/ci.yml?query=branch%3Amaster).

| Gate | Result | Evidence |
|---|---|---|
| 1. Function | Passed | The installation and the examples of the README run in CI as written (`tests/readme.sh`), and so does the service (`tests/service.sh`). Nothing is simulated |
| 2. Security | Passed | [THREAT_MODEL.md](THREAT_MODEL.md) names five kinds of attackers and the test for each promise. 35 attacks run against the isolation alone, in bubblewrap and in gVisor, on x86_64 and ARM64 |
| 3. Safe defaults | Passed | The server listens on `127.0.0.1` and makes a random token (`test_it_always_asks_for_a_token_unless_told_otherwise`). Programs have no network and can create no files. If a part is missing, nothing runs |
| 4. Tests | Passed | Unit, integration, failure and attack tests, as an ordinary user and as root, with and without control groups. The build fails if less than 85 % of the branches of a critical module are covered (`tests/coverage_gate.py`). All readers of outside input and the system calls are fuzzed in every run (`tests/test_fuzz.py`), and for 15 minutes each week |
| 5. Failure | Passed | Killed: `test_a_killed_server_leaves_a_trace_and_can_start_again`, and under systemd in `tests/service.sh`. Full disk: a real file system in `test_a_full_disk_stops_new_runs_and_damages_no_entry`. Lost client: `test_a_client_that_leaves_the_queue_is_forgotten`. The sandbox itself uses no network. Damaged log, policy and users file: `test_faults.py` and fuzzing |
| 6. Build | Passed | Dependencies are locked with hashes. `./check.sh` installs them and runs everything that does not change the system |
| 7. CI | Passed | Ubuntu 24.04 on x86_64 and ARM64, with Python 3.11 and 3.13. The README names only Linux on these two |
| 8. Supply chain | Passed | `pip-audit` without a finding, actions pinned to commits, CodeQL, Dependabot, gVisor pinned with a checksum, a wheel that builds twice to the same bytes. The release has an SBOM, checksums and provenance, made by [this run](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/actions/runs/51329744700). CodeQL has one open alert, about a pattern that is wide on purpose |
| 9. Operation | Passed | JSON messages, `GET /health`, and tested backup, restore, upgrade, and return to the old version if the new one does not start (`tests/service.sh`) |
| 10. Performance | Passed | `benchmarks/load.py`, up to 64 clients. The numbers and the machine are in the [README](../README.md#speed) |
| 11. Release | Passed | [2.0.0](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/releases/tag/v2.0.0), a pre-release. Its files were installed in an empty `python:3.13-slim` container without a network, where an ordinary user ran programs and the server. To check where a file comes from: `gh attestation verify FILE --repo Mrutyunjaya98Gouda/Controlled-Execution-Sandbox` |
| 12. Documentation | Passed | [README](../README.md), [settings and troubleshooting](OPERATIONS.md), [architecture](THREAT_MODEL.md#parts-and-trust), [decisions](DECISIONS.md), [SECURITY.md](../SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [licence](../LICENSE) |

## Not tested

- Attacks that use a bug in the kernel, in bubblewrap or in gVisor
- Other distributions than Ubuntu 24.04
- Kernels before 6.8, and systems without cgroup v2 other than by a simulated error
- The service behind a real reverse proxy with TLS
- Going back from a newer release to an older one, because there is only one version
- Load for more than a few minutes, and more than 64 clients
- A real power cut. The log is not forced to the disk after each entry, so the last ones can be lost then
- The signature of the provenance. Its content names the right workflow and commit, but the machine that checked it could not reach the signing service
