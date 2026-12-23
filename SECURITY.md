# Security

Please report a vulnerability in private: https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/security/advisories/new

Say which promise of the [threat model](docs/THREAT_MODEL.md#promises-and-their-tests) it breaks, and if you can, attach the code of the run and the output of `controlled-sandbox check`. Try attacks only on your own machine. This is a project of one person, so there is no promised time for the answer.

A vulnerability is, for example, a program that reads a file of the host, reaches a network, keeps running after its limit, or shows its user what belongs to another user. Getting past the checks before the run is not one, because [they are not a boundary](README.md#how-it-protects-the-host). The limits that the threat model names are not vulnerabilities either, but ideas for them are welcome as an issue.

Only the newest version gets corrections. There has been no independent security review.
