> **This report describes version 1.** Version 1 had no real isolation, and section 3.1 overstates what it stopped. Version 2 runs all code in a Linux sandbox. See the [README](../README.md) and the [attack results](ESCAPE_MATRIX.md).

# Controlled Execution Sandbox — Technical Report

## 1. Introduction and Design Approach

### 1.1 Problem Statement

Modern software systems frequently need to process user-supplied code, scripts, or commands. This creates a fundamental tension between functionality and security: allowing execution provides utility, but untrusted input can compromise system integrity through file exfiltration, resource exhaustion, privilege escalation, or arbitrary command execution. The objective of this project is to design and implement a Controlled Execution Sandbox that safely processes untrusted input while maintaining strong security guarantees.

### 1.2 Design Philosophy

The sandbox follows the principle of defence in depth, implementing multiple independent security layers so that no single point of failure can compromise the system. Rather than relying on a single security mechanism, the architecture chains six discrete security layers into a pipeline. Each layer addresses a distinct class of threat, and input must pass every layer before execution is permitted.

The system embraces a whitelist-first philosophy: only explicitly permitted operations are allowed. This approach is more secure than blacklisting because it protects against unknown attack vectors. The security policy is externalized into a JSON configuration file, allowing security teams to audit and update rules without modifying source code.

### 1.3 System Architecture Overview

The sandbox is structured as a six-layer security pipeline:

1. **Input Parser** — Classifies and validates user input
2. **Static Analyzer** — Performs AST-based security scanning
3. **Policy Engine** — Evaluates input against configurable rules
4. **Filesystem Guard** — Restricts path access
5. **Resource Monitor** — Enforces CPU, memory, and process limits
6. **Audit Logger** — Records all events for forensic analysis

User interfaces include an interactive CLI with colour-coded feedback and a Flask-based web dashboard with real-time monitoring and security pipeline visualizations.

## 2. Implementation Details

### 2.1 Layer 1: Input Parser (input_parser.py)

The Input Parser is the first point of contact for user input. It performs three operations in sequence:

**Sanitization**: Control characters (ASCII 0x00–0x08, 0x0B, 0x0C, 0x0E–0x1F, 0x7F) are stripped from input using a compiled regular expression. Line endings are normalized to Unix format. Input exceeding 10,000 characters is rejected to prevent memory exhaustion during parsing.

**Classification**: The parser uses syntax probing to determine whether the input is a Python expression, Python script, shell command, or unrecognized text. Python classification uses the `ast` module: the parser first attempts `ast.parse(code, mode='eval')` for expressions, then falls back to `ast.parse(code, mode='exec')` for statements. Shell commands are identified by the `!` or `$` prefix convention.

**Validation**: Once classified, syntax correctness is verified. For Python input, the AST parse confirms syntactic validity. For shell commands, the parser checks for command injection operators (`;`, `&&`, `||`, `|`, backticks, `$(...)`) and flags them for the policy engine.

The parser produces a `ParsedInput` dataclass containing the original input, cleaned version, classification, validity status, and metadata such as AST node count and shell token list.

### 2.2 Layer 2: Static Analyzer (static_analyzer.py)

The Static Analyzer performs pre-execution security scanning by walking the Abstract Syntax Tree of Python code. This catches threats at the structural level before any code runs.

**Import Detection**: The analyzer maintains a dictionary of 30+ dangerous modules categorized by threat type: system access (`os`, `sys`, `subprocess`, `shutil`), code execution (`importlib`, `code`, `runpy`), networking (`socket`, `http`, `urllib`, `requests`), low-level access (`ctypes`, `multiprocessing`), and serialization vectors (`pickle`, `marshal`). Both `import X` and `from X import Y` patterns are detected.

**Function Call Analysis**: Dangerous built-in functions are identified by name resolution on `ast.Call` nodes. The analyzer detects direct calls (`exec()`, `eval()`, `open()`) as well as method calls (`os.system()`, `subprocess.run()`, `shutil.rmtree()`). Each finding is classified with a severity level: `exec`, `eval`, `compile`, `open`, and `breakpoint` receive `BLOCKED` severity, while information-disclosure functions like `globals` and `vars` receive `CRITICAL`.

**Dunder Attribute Scanning**: Access to dangerous double-underscore attributes is detected via `ast.Attribute` node inspection. Attributes such as `__subclasses__`, `__globals__`, `__builtins__`, `__code__`, and `__bases__` are flagged because they are commonly used in Python sandbox escape techniques.

**Obfuscation Detection**: String literals are scanned for keywords associated with code obfuscation: `base64`, `decode`, `encode`, hex escape sequences, and `chr()` building patterns.

**Complexity Analysis**: Comprehensions with more than three generator clauses are flagged as potential combinatorial explosion vectors.

The analyzer produces a `SecurityReport` containing all findings with severity levels, descriptions, code snippets, and line numbers.

### 2.3 Layer 3: Policy Engine (security_policy.py)

The Policy Engine evaluates inputs against configurable security rules loaded from `policy_config.json`. This design separates policy from code, enabling rule updates without code changes.

For Python code, the engine first consults the Static Analyzer report: if critical findings exist, execution is immediately blocked. It then applies regex-based dangerous pattern matching against a configurable list of patterns targeting sensitive paths, fork bombs, disk writes, and sandbox escape techniques.

For shell commands, the engine extracts the base command and checks it against both a blocked commands list (70+ entries including `rm`, `sudo`, `wget`, `curl`, `ssh`, `kill`, `python`) and an allowed commands list (35+ safe commands including `echo`, `date`, `whoami`, `cal`, `factor`). Commands not in the allowed list are rejected. Shell operators (`;`, `&&`, `||`, `|`, `>`, `>>`, `<`, `` ` ``, `$(`, `${`) are blocked to prevent command chaining and injection.

### 2.4 Layer 4: Filesystem Guard (filesystem_guard.py)

The Filesystem Guard enforces path-based access control. It maintains a whitelist of allowed directories (by default, a sandbox workspace directory) and a list of sensitive paths that are always blocked.

**Path Resolution**: All paths are resolved to their real absolute paths using `os.path.realpath()`, which follows symlinks and normalizes `..` sequences. This prevents path traversal attacks where an attacker uses `../../etc/passwd` or symlinks to access files outside the sandbox.

**Sensitive Path Blocking**: Fifteen categories of sensitive paths are unconditionally blocked, including `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/proc`, `/sys`, `/dev`, `/root`, and `/var/log`. Additionally, sixteen sensitive filename patterns are blocked, covering SSH keys (`.ssh`, `id_rsa`, `authorized_keys`), credentials (`.env`, `.pypirc`, `.npmrc`), and history files (`.bash_history`, `.zsh_history`).

**Path Extraction**: The guard can extract potential file paths from code using regex-based heuristic detection, enabling proactive path validation before execution.

### 2.5 Layer 5: Resource Monitor (resource_monitor.py)

The Resource Monitor enforces resource limits using two complementary mechanisms:

**OS-Level Limits (rlimit)**: Before the sandboxed subprocess executes, the `preexec_fn` sets kernel-enforced limits via the `resource` module:
- `RLIMIT_CPU`: 5 seconds of CPU time (the kernel sends SIGKILL on violation)
- `RLIMIT_AS`: 50 MB of virtual memory (allocations beyond this fail)
- `RLIMIT_FSIZE`: 0 bytes file size (prevents file creation)
- `RLIMIT_NPROC`: 1 process (prevents fork bombs)

The child process also calls `os.setsid()` to create a new process group, ensuring that `os.killpg()` can terminate all descendants.

**Watchdog Thread**: A daemon thread monitors wall-clock time and kills the process group if the timeout is exceeded. This catches cases where a process blocks on I/O rather than consuming CPU, which `RLIMIT_CPU` would not detect.

**Output Limiting**: Process output is checked against a configurable maximum (default 10 KB) to prevent output-based resource exhaustion.

### 2.6 Layer 6: Audit Logger (audit_logger.py)

The Audit Logger provides a complete forensic trail using JSON Lines format. Every execution attempt generates an `AuditEntry` containing: ISO-8601 timestamp, session identifier, event type, input text (truncated to 500 characters), input classification, verdict, severity, violation details, resource usage metrics, execution result (truncated to 1000 characters), and execution duration in milliseconds.

Logs are written to both an in-memory session buffer and a persistent JSONL file. The logger provides session-level statistics, violation summaries, and session export. Each session receives a unique 12-character SHA-256-based identifier.

### 2.7 Sandbox Engine (sandbox_engine.py)

The Sandbox Engine is the central orchestrator that chains all six layers. For Python input, it routes through: parse, analyze (AST scan), policy check, filesystem check, then sandboxed execution. For shell commands, it skips the AST analysis layer.

**Sandboxed Execution**: Python code runs in an isolated subprocess with restricted builtins. The engine dynamically generates a wrapper script that replaces `__builtins__` with a whitelist of safe functions (46 functions including `print`, `len`, `range`, mathematical operations, and type constructors). Dangerous builtins like `exec`, `eval`, `open`, and `__import__` are excluded. The subprocess runs with a minimal environment (empty PATH for Python, restricted PATH for shell) and the working directory set to the sandbox workspace.

### 2.8 User Interfaces

**CLI Interface (main.py)**: An interactive REPL with ANSI colour-coded output: green for successful execution, yellow for errors within allowed operations, and red for blocked attempts. Each blocked attempt displays the specific security violations and static analysis findings. Special commands (`/help`, `/status`, `/logs`, `/policy`, `/clear`, `/export`, `/quit`) provide operational information.

**Web Dashboard (dashboard.py, templates/dashboard.html)**: A Flask-based web interface featuring a code editor panel, a security pipeline state visualization that animates through each layer, real-time statistics (total executions, allowed, blocked, block rate), and a scrollable audit log viewer. The dashboard communicates via REST API endpoints for execution, statistics, logs, and policy retrieval. The design uses a dark theme with glassmorphism effects and smooth animations.

## 3. Analysis of Results

### 3.1 Security Effectiveness

The test suite validates security across all six layers with 40+ test cases. The system successfully blocks:

- **Dangerous imports**: `os`, `sys`, `subprocess`, `shutil`, `socket`, `pickle`, and 24 other modules
- **Dangerous functions**: `exec`, `eval`, `compile`, `open`, `__import__`, `breakpoint`
- **Sandbox escape attempts**: `__subclasses__`, `__globals__`, `__builtins__` access
- **Dangerous shell commands**: `rm`, `sudo`, `wget`, `curl`, `ssh`, `kill`, and 60+ others
- **Command injection**: Semicolons, pipes, command substitution, background execution
- **Path traversal**: `../` sequences, symlink resolution, sensitive file access
- **Resource exhaustion**: Infinite loops (killed by RLIMIT_CPU), memory bombs (RLIMIT_AS), fork bombs (RLIMIT_NPROC)
- **Obfuscation**: Base64 encoding attempts, character building patterns

The whitelist-first approach ensures that novel attack vectors not yet in the blacklist are still blocked because only explicitly permitted operations succeed.

### 3.2 Safe Input Support

The sandbox correctly allows and executes:
- Mathematical expressions, string operations, and list comprehensions
- Multi-line scripts with loops, conditionals, and function definitions
- Dictionary and set operations, sorting, filtering, and mapping
- Safe shell commands like `echo`, `date`, `whoami`, `cal`, `factor`

### 3.3 Performance

Execution overhead is minimal: the security pipeline (parsing, AST analysis, policy check, filesystem check) typically completes in under 5ms. The subprocess startup adds approximately 50–100ms. The watchdog thread imposes negligible CPU overhead due to its sleep-based polling design.

### 3.4 Limitations and Discussion

While the sandbox provides strong security guarantees, certain limitations exist by design:

1. **Python-specific AST analysis**: The static analyzer only supports Python. Other languages would need separate analyzer implementations.
2. **Subprocess overhead**: Each execution spawns a new process, which adds latency unsuitable for sub-millisecond requirements.
3. **Restricted builtins can be bypassed**: Determined attackers might find creative ways to access builtins through object introspection. The AST analysis layer mitigates most such attempts.
4. **Network not fully isolated**: While network modules are import-blocked and network-related shell commands are forbidden, true network namespace isolation would require Linux namespaces or containerization.

For production deployment, additional hardening could include: Linux seccomp-bpf system call filtering, namespace isolation (PID, network, mount), mandatory access control (AppArmor/SELinux), and containerized execution via Docker or gVisor.

## 4. Conclusion

This project demonstrates a comprehensive approach to controlled execution with defence in depth. The six-layer security pipeline catches threats at multiple independent levels, ensuring that a bypass at one layer is caught by subsequent layers. The externalized policy configuration supports organizational customization without code changes, and the comprehensive audit logging supports incident investigation and compliance requirements.

## 5. References

1. Python `ast` module documentation — https://docs.python.org/3/library/ast.html
2. Python `resource` module (rlimit) — https://docs.python.org/3/library/resource.html
3. Python `subprocess` module — https://docs.python.org/3/library/subprocess.html
4. OWASP Code Injection Prevention — https://owasp.org/www-community/attacks/Code_Injection
5. Linux resource limits (setrlimit) — https://man7.org/linux/man-pages/man2/setrlimit.2.html
6. Flask web framework — https://flask.palletsprojects.com/
7. Python sandbox escape techniques (NCC Group) — https://www.nccgroup.com/
8. Defence in depth security model — NIST SP 800-53
