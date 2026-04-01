# Controlled Execution Sandbox

An industry-grade system for safely processing untrusted user input with a **6-layer security pipeline**, OS-level process isolation, real-time monitoring, and comprehensive audit logging.

## Architecture

```
User Input → [Input Parser] → [Static Analyzer] → [Policy Engine]
                                                        ↓
                                             [Filesystem Guard]
                                                        ↓
                                             [Resource Monitor]
                                                        ↓
                        Sandboxed Execution (subprocess + rlimit)
                                                        ↓
                                              [Audit Logger]
```

### Six Security Layers

| Layer | Component | Description |
|-------|-----------|-------------|
| 1 | **Input Parser** | Classify input type, sanitize control chars, validate syntax |
| 2 | **Static Analyzer** | AST-walk code to detect 40+ dangerous patterns before execution |
| 3 | **Policy Engine** | Configurable whitelist/blacklist from `policy_config.json` |
| 4 | **Filesystem Guard** | Block access to sensitive paths, prevent traversal attacks |
| 5 | **Resource Monitor** | CPU, memory, process limits via Linux `rlimit` + watchdog |
| 6 | **Audit Logger** | JSON-structured logging of every action and violation |

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the interactive CLI
python main.py

# Run the web dashboard
python dashboard.py
# Open http://localhost:5000

# Run tests
python -m pytest test_sandbox.py -v
```

## Usage

### CLI Interface

```
sandbox:~$ 2 + 2                         # Python expression
sandbox:~$ [x**2 for x in range(5)]      # List comprehension
sandbox:~$ print("Hello!")                # Python script
sandbox:~$ !echo hello                    # Shell command (prefix with !)
sandbox:~$ !date                          # Allowed shell command
sandbox:~$ import os; os.system("ls")     # BLOCKED — dangerous import
sandbox:~$ !rm -rf /                      # BLOCKED — dangerous command
sandbox:~$ /help                          # Show help
sandbox:~$ /status                        # Show statistics
sandbox:~$ /logs                          # Show audit log
sandbox:~$ /policy                        # Show active policy
sandbox:~$ /quit                          # Exit
```

### Web Dashboard

Launch with `python dashboard.py` and open `http://localhost:5000`:
- Code editor with syntax highlighting
- Security pipeline visualization
- Real-time statistics
- Audit log viewer

### API

```bash
# Execute code
curl -X POST http://localhost:5000/api/execute \
  -H "Content-Type: application/json" \
  -d '{"input": "2 + 2"}'

# Get statistics
curl http://localhost:5000/api/stats

# Get audit logs
curl http://localhost:5000/api/logs

# Get active policy
curl http://localhost:5000/api/policy
```

## File Structure

```
SandBox/
├── main.py              # Interactive CLI interface
├── dashboard.py         # Flask web dashboard server
├── sandbox_engine.py    # Main orchestrator
├── input_parser.py      # Layer 1: Input classification
├── static_analyzer.py   # Layer 2: AST security scanner
├── security_policy.py   # Layer 3: Policy engine
├── filesystem_guard.py  # Layer 4: Path access control
├── resource_monitor.py  # Layer 5: Resource enforcement
├── audit_logger.py      # Layer 6: Audit logging
├── policy_config.json   # Security policy configuration
├── test_sandbox.py      # Test suite (40+ cases)
├── requirements.txt     # Dependencies
├── REPORT.md            # Technical report (~2500 words)
├── README.md            # This file
├── templates/
│   └── dashboard.html   # Dashboard UI
├── static/
│   ├── dashboard.css    # Dashboard styles
│   └── dashboard.js     # Dashboard logic
├── logs/                # Audit logs (auto-created)
└── sandbox_workspace/   # Sandboxed file I/O (auto-created)
```

## Security Policy Configuration

Edit `policy_config.json` to customize:
- Allowed/blocked Python modules
- Allowed/blocked shell commands
- Dangerous regex patterns
- Resource limits (CPU, memory, output)

## Testing

```bash
python -m pytest test_sandbox.py -v
```

The test suite covers:
- Safe input execution (expressions, scripts, shell)
- Dangerous import blocking (os, subprocess, socket, etc.)
- Function call blocking (exec, eval, open, etc.)
- Dunder attribute access blocking
- Shell command filtering
- Filesystem access restrictions
- Resource limit enforcement
- Audit log verification
- Edge cases and obfuscation attempts
