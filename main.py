"""
Interactive CLI Interface
==========================
Color-coded command-line interface for the Controlled Execution Sandbox.
Provides real-time feedback, command history, and status commands.

Special commands:
    /help     — Show help information
    /status   — Show sandbox statistics
    /logs     — Show recent audit logs
    /policy   — Show active security policy
    /clear    — Clear the screen
    /export   — Export session logs
    /quit     — Exit the sandbox
"""

import os
import re
import sys

from sandbox_engine import ExecutionResult, SandboxEngine
from security_policy import PolicyError


# ─── ANSI Color Codes ────────────────────────────────────────
class Colors:
    """ANSI escape codes for terminal colors."""
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    ITALIC  = "\033[3m"
    UNDER   = "\033[4m"

    # Foreground
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

    # Background
    BG_RED    = "\033[41m"
    BG_GREEN  = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE   = "\033[44m"

    @classmethod
    def disable(cls):
        """Disable colors (for non-TTY output)."""
        for attr in dir(cls):
            if attr.isupper() and not attr.startswith('_'):
                setattr(cls, attr, "")


def c(text: str, color: str) -> str:
    """Colorize text."""
    return f"{color}{text}{Colors.RESET}"


# Control characters, characters that change the reading direction, and half pairs.
_UNPRINTABLE = re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def plain(text: str) -> str:
    """Show control characters as text.

    A terminal obeys them. A sandboxed program could otherwise rewrite the screen,
    or put text on the clipboard of the person who runs it.
    """
    return _UNPRINTABLE.sub(lambda m: "    " if m[0] == "\t" else ascii(m[0])[1:-1], text)


# ─── Banner ─────────────────────────────────────────────────
BANNER = f"""
{Colors.CYAN}{Colors.BOLD}╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ░█▀▀░█▀█░█▀█░█▀▄░█▀▄░█▀█░█░█░░░░░█▀▀░█▀█░█▀█░█▀▄░█▀▄░█▀█░█░█{Colors.RESET}{Colors.CYAN}  ║
║   {Colors.GREEN}╔═╗┌─┐┌┐┌┌┬┐┬─┐┌─┐┬  ┬  ┌─┐┌┬┐                               {Colors.CYAN}║
║   {Colors.GREEN}║  │ ││││ │ ├┬┘│ ││  │  ├┤  ││                               {Colors.CYAN}║
║   {Colors.GREEN}╚═╝└─┘┘└┘ ┴ ┴└─└─┘┴─┘┴─┘└─┘─┴┘                               {Colors.CYAN}║
║   {Colors.YELLOW}╔═╗─┐ ┬┌─┐┌─┐┬ ┬┌┬┐┬┌─┐┌┐┌                                   {Colors.CYAN}║
║   {Colors.YELLOW}║╣ ┌┴┬┘├┤ │  │ │ │ ││ ││││                                   {Colors.CYAN}║
║   {Colors.YELLOW}╚═╝┴ └─└─┘└─┘└─┘ ┴ ┴└─┘┘└┘                                   {Colors.CYAN}║
║   {Colors.RED}╔═╗┌─┐┌┐┌┌┬┐┌┐ ┌─┐─┐ ┬                                       {Colors.CYAN}║
║   {Colors.RED}╚═╗├─┤│││ ││├┴┐│ │┌┴┬┘                                       {Colors.CYAN}║
║   {Colors.RED}╚═╝┴ ┴┘└┘─┴┘└─┘└─┘┴ └─                                       {Colors.CYAN}║
║                                                                  ║
║   {Colors.WHITE}Controlled Execution Sandbox                                {Colors.CYAN}║
║   {Colors.GRAY}Checks before running │ Isolated with bubblewrap             {Colors.CYAN}║
║   {Colors.GRAY}Real-Time Monitoring │ Comprehensive Audit Logging          {Colors.CYAN}║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝{Colors.RESET}
"""

HELP_TEXT = f"""
{Colors.BOLD}{Colors.CYAN}═══ Sandbox Help ══════════════════════════════════════════{Colors.RESET}

{Colors.BOLD}Input Types:{Colors.RESET}
  {Colors.GREEN}Python Expression{Colors.RESET}  →  2 + 2, [x**2 for x in range(5)]
  {Colors.GREEN}Python Script{Colors.RESET}      →  for i in range(5): print(i)
  {Colors.YELLOW}Shell Command{Colors.RESET}      →  !echo hello, !date, !whoami

{Colors.BOLD}Special Commands:{Colors.RESET}
  {Colors.CYAN}/help{Colors.RESET}     Show this help message
  {Colors.CYAN}/status{Colors.RESET}   Show sandbox statistics
  {Colors.CYAN}/logs{Colors.RESET}     Show recent audit log entries
  {Colors.CYAN}/policy{Colors.RESET}   Show active security policy summary
  {Colors.CYAN}/clear{Colors.RESET}    Clear the terminal screen
  {Colors.CYAN}/export{Colors.RESET}   Export session logs to a file
  {Colors.CYAN}/quit{Colors.RESET}     Exit the sandbox

{Colors.BOLD}Security Layers:{Colors.RESET}
  {Colors.DIM}1.{Colors.RESET} Input Parser       — Classify & validate
  {Colors.DIM}2.{Colors.RESET} Static Analyzer    — AST security scan
  {Colors.DIM}3.{Colors.RESET} Policy Engine      — Whitelist/blacklist rules
  {Colors.DIM}4.{Colors.RESET} Filesystem Guard   — Path access control
  {Colors.DIM}5.{Colors.RESET} Resource Monitor   — CPU/memory/process limits
  {Colors.DIM}6.{Colors.RESET} Audit Logger       — Complete audit trail

{Colors.BOLD}{Colors.CYAN}══════════════════════════════════════════════════════════{Colors.RESET}
"""


class SandboxCLI:
    """Interactive command-line interface for the sandbox."""

    def __init__(self):
        self.engine = SandboxEngine()
        self.running = True
        self.command_count = 0

        # Disable colors if not a TTY
        if not sys.stdout.isatty():
            Colors.disable()

    def run(self):
        """Main REPL loop."""
        print(BANNER)
        print(f"  {Colors.DIM}Session ID: {self.engine.audit.session_id}{Colors.RESET}")
        print(f"  {Colors.DIM}Type /help for available commands{Colors.RESET}")
        print()

        while self.running:
            try:
                user_input = input(f"{Colors.BOLD}{Colors.BLUE}sandbox{Colors.RESET}{Colors.GRAY}:{Colors.RESET}{Colors.GREEN}~{Colors.RESET}{Colors.GRAY}${Colors.RESET} ")
            except (KeyboardInterrupt, EOFError):
                print()
                self._cmd_quit()
                break

            # Skip empty input
            if not user_input.strip():
                continue

            # Handle special commands
            if user_input.strip().startswith('/'):
                self._handle_special_command(user_input.strip())
                continue

            # Execute through the sandbox
            self.command_count += 1
            try:
                self._execute_and_display(user_input)
            except KeyboardInterrupt:
                print(f"\n  {Colors.YELLOW}Stopped{Colors.RESET}\n")

    def _handle_special_command(self, cmd: str):
        """Handle special / commands."""
        cmd_lower = cmd.lower().strip()

        commands = {
            "/help": self._cmd_help,
            "/status": self._cmd_status,
            "/logs": self._cmd_logs,
            "/policy": self._cmd_policy,
            "/clear": self._cmd_clear,
            "/export": self._cmd_export,
            "/quit": self._cmd_quit,
            "/exit": self._cmd_quit,
            "/q": self._cmd_quit,
        }

        handler = commands.get(cmd_lower)
        if handler:
            handler()
        else:
            print(f"  {Colors.RED}Unknown command: {cmd}{Colors.RESET}")
            print(f"  {Colors.DIM}Type /help for available commands{Colors.RESET}")

    def _execute_and_display(self, user_input: str):
        """Execute input and display formatted results."""
        print(f"  {Colors.DIM}Processing...{Colors.RESET}")

        result = self.engine.execute(user_input)

        print()

        if result.allowed and result.success:
            self._display_success(result)
        elif result.allowed and not result.success:
            self._display_error(result)
        else:
            self._display_blocked(result)

        print()

    def _display_success(self, result: ExecutionResult):
        """Display a successful execution result."""
        print(f"  {Colors.GREEN}{Colors.BOLD}✓ EXECUTED{Colors.RESET} {Colors.DIM}({result.execution_time_ms}ms){Colors.RESET}")
        print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")

        if result.output:
            for line in plain(result.output).split('\n'):
                print(f"  {Colors.WHITE}{line}{Colors.RESET}")

        if result.resource_usage:
            ru = result.resource_usage
            print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")
            print(f"  {Colors.DIM}Output: {ru.get('output_bytes', 0)} bytes{Colors.RESET}")

    def _display_error(self, result: ExecutionResult):
        """Display an execution error (allowed but failed)."""
        print(f"  {Colors.YELLOW}{Colors.BOLD}⚠ ERROR{Colors.RESET} {Colors.DIM}({result.execution_time_ms}ms){Colors.RESET}")
        print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")

        if result.error:
            print(f"  {Colors.YELLOW}{plain(result.error)}{Colors.RESET}")

        if result.violations:
            print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")
            for v in result.violations:
                print(f"  {Colors.YELLOW}⚡ {plain(v)}{Colors.RESET}")

    def _display_blocked(self, result: ExecutionResult):
        """Display a blocked execution attempt."""
        print(f"  {Colors.RED}{Colors.BOLD}✗ BLOCKED{Colors.RESET} {Colors.DIM}({result.execution_time_ms}ms){Colors.RESET}")
        print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")

        if result.error:
            print(f"  {Colors.RED}{plain(result.error)}{Colors.RESET}")

        if result.violations:
            print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")
            print(f"  {Colors.RED}{Colors.BOLD}Security Violations:{Colors.RESET}")
            for v in result.violations:
                print(f"  {Colors.RED}  🚫 {plain(v)}{Colors.RESET}")

        if result.security_report:
            findings = result.security_report.get("findings", [])
            if findings:
                print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}")
                print(f"  {Colors.RED}{Colors.BOLD}Static Analysis Findings:{Colors.RESET}")
                for f in findings[:5]:
                    sev = f.get("severity", "INFO")
                    sev_color = {
                        "INFO": Colors.BLUE,
                        "WARNING": Colors.YELLOW,
                        "CRITICAL": Colors.RED,
                        "BLOCKED": Colors.BG_RED + Colors.WHITE,
                    }.get(sev, Colors.WHITE)
                    print(f"  {sev_color}  [{sev}]{Colors.RESET} {plain(f.get('description', ''))}")
                if len(findings) > 5:
                    print(f"  {Colors.DIM}  ... and {len(findings) - 5} more{Colors.RESET}")

    def _cmd_help(self):
        print(HELP_TEXT)

    def _cmd_status(self):
        stats = self.engine.stats
        print(f"\n  {Colors.BOLD}{Colors.CYAN}═══ Sandbox Status ═══{Colors.RESET}")
        print(f"  {Colors.DIM}Session: {self.engine.audit.session_id}{Colors.RESET}")
        print(f"  {Colors.DIM}Commands this session: {self.command_count}{Colors.RESET}")

        audit = stats.get("audit", {})
        print(f"\n  {Colors.GREEN}✓ Allowed:{Colors.RESET}  {audit.get('total_allowed', 0)}")
        print(f"  {Colors.RED}✗ Blocked:{Colors.RESET}  {audit.get('total_blocked', 0)}")

        analyzer = stats.get("analyzer", {})
        print(f"\n  {Colors.BOLD}Static Analysis:{Colors.RESET}")
        print(f"    Scans: {analyzer.get('total_scans', 0)}, Block rate: {analyzer.get('block_rate', 'N/A')}")

        resources = stats.get("resources", {})
        print(f"\n  {Colors.BOLD}Resources:{Colors.RESET}")
        print(f"    Executions: {resources.get('total_executions', 0)}")
        print(f"    Killed: {resources.get('total_killed', 0)}")
        print(f"    Avg CPU: {resources.get('average_cpu_time', 0):.4f}s")
        print(f"    Avg Memory: {resources.get('average_memory_mb', 0):.2f} MB")
        print()

    def _cmd_logs(self):
        entries = self.engine.audit.get_session_logs(limit=10)
        print(f"\n  {Colors.BOLD}{Colors.CYAN}═══ Recent Audit Logs (last {len(entries)}) ═══{Colors.RESET}")

        if not entries:
            print(f"  {Colors.DIM}No log entries yet{Colors.RESET}")
        else:
            for entry in entries:
                verdict = entry.get("verdict", "?")
                v_color = Colors.GREEN if verdict == "ALLOWED" else Colors.RED
                ts = entry.get("timestamp", "")[:19]
                inp = plain(entry.get("input_text", "")[:40].replace("\n", " "))
                dur = entry.get("duration_ms", 0)
                print(
                    f"  {Colors.DIM}{ts}{Colors.RESET} "
                    f"{v_color}{verdict:8s}{Colors.RESET} "
                    f"{Colors.DIM}{dur:>8.1f}ms{Colors.RESET} "
                    f"{inp}"
                )
        print()

    def _cmd_policy(self):
        summary = self.engine.policy.get_policy_summary()
        limits = summary.get("resource_limits", {})

        print(f"\n  {Colors.BOLD}{Colors.CYAN}═══ Active Security Policy ═══{Colors.RESET}")
        print(f"  {Colors.BOLD}Python:{Colors.RESET}")
        print(f"    Allowed modules:  {summary.get('python_allowed_modules', 0)}")
        print(f"    Blocked modules:  {summary.get('python_blocked_modules', 0)}")
        print(f"    Blocked builtins: {summary.get('python_blocked_builtins', 0)}")
        print(f"  {Colors.BOLD}Shell:{Colors.RESET}")
        print(f"    Allowed commands: {summary.get('shell_allowed_commands', 0)}")
        print(f"    Blocked commands: {summary.get('shell_blocked_commands', 0)}")
        print(f"  {Colors.BOLD}Patterns:{Colors.RESET}")
        print(f"    Dangerous regex:  {summary.get('dangerous_patterns', 0)}")
        print(f"  {Colors.BOLD}Resource Limits:{Colors.RESET}")
        print(f"    CPU time:  {limits.get('max_cpu_time_seconds', '?')}s")
        print(f"    Memory:    {limits.get('max_memory_mb', '?')} MB")
        print(f"    Output:    {limits.get('max_output_bytes', '?')} bytes")
        print(f"    Elapsed:   {limits.get('max_wall_time_seconds', '?')}s")
        if self.engine.no_control_groups:
            print(f"    All runs together: not limited. {plain(self.engine.no_control_groups)}")
        else:
            print(f"    All runs together: {summary['load_limits']['total_memory_mb']} MB")
        print()

    def _cmd_clear(self):
        os.system("clear" if os.name != "nt" else "cls")
        print(BANNER)

    def _cmd_export(self):
        filepath = self.engine.audit.export_session()
        print(f"  {Colors.GREEN}✓ Session exported to: {filepath}{Colors.RESET}")

    def _cmd_quit(self):
        print(f"\n  {Colors.DIM}Exporting session logs...{Colors.RESET}")
        filepath = self.engine.audit.export_session()
        print(f"  {Colors.GREEN}✓ Session saved: {filepath}{Colors.RESET}")

        stats = self.engine.audit.stats
        print(f"  {Colors.DIM}Total executions: {stats.get('total_executions', 0)}{Colors.RESET}")
        print(f"  {Colors.DIM}Total blocked: {stats.get('total_blocked', 0)}{Colors.RESET}")
        print(f"\n  {Colors.CYAN}Goodbye! 👋{Colors.RESET}\n")
        self.running = False


def main():
    """Entry point for the CLI."""
    try:
        cli = SandboxCLI()
    except PolicyError as e:
        print(e, file=sys.stderr)
        return 1
    cli.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
