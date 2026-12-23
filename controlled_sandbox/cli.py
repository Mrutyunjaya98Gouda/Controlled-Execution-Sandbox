"""The command controlled-sandbox."""

import argparse
import json
import os
import sys

from controlled_sandbox import __version__
from controlled_sandbox.audit_logger import LogUnavailable
from controlled_sandbox.isolation import SandboxUnavailable, require_isolation
from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.security_policy import PolicyError
from controlled_sandbox.shell import SandboxCLI, plain
from controlled_sandbox.users import UsersError, add_user, remove_user


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="controlled-sandbox",
        description="Runs Python snippets and simple commands that you do not trust.",
        epilog="Without a command, it opens an interactive prompt.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--policy", metavar="FILE", help="use this policy instead of the built-in one")
    parser.add_argument("--log-dir", metavar="FOLDER", help="keep the log here")
    parser.add_argument(
        "--require-control-groups",
        action="store_true",
        help="do nothing if the memory of all runs together cannot be limited",
    )
    parser.add_argument("--gvisor", action="store_true", help="run programs in gVisor, for code from strangers")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    run = commands.add_parser("run", help="run one input and exit with 0, or 1 if it failed or was refused")
    run.add_argument("input", help="the code, a command after '!', or '-' to read standard input")
    run.add_argument("--json", action="store_true", help="print everything that is known about the run")

    commands.add_parser("check", help="test the sandbox on this machine")

    serve = commands.add_parser("serve", help="offer the dashboard and the REST API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=5000)
    serve.add_argument("--users", metavar="FILE", help="file with the users and the hashes of their tokens")
    serve.add_argument("--no-token", action="store_true", help="let everybody on this machine in")

    user = commands.add_parser("user", help="manage the file with the users")
    user.add_argument("action", choices=["add", "remove"])
    user.add_argument("name")
    user.add_argument("--users", metavar="FILE", required=True)
    user.add_argument("--admin", action="store_true", help="the user sees the entries of everybody")
    return parser


def _run(engine: SandboxEngine, args: argparse.Namespace) -> int:
    text = sys.stdin.read() if args.input == "-" else args.input
    result = engine.execute(text)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        # A program may not control the terminal.
        if result.allowed and result.output:
            print(plain(result.output))
        for line in (result.error, *(result.violations if not result.allowed else [])):
            if line:
                print(plain(line), file=sys.stderr)
    return 0 if result.success else 1


def _check(engine: SandboxEngine) -> int:
    problem = engine.check()
    print(f"Isolation:          {problem or 'works'}")
    total = engine.policy.load_limits.total_memory_mb
    print(f"All runs together:  {engine.no_control_groups or f'limited to {total} MB'}")
    print(f"Log:                {engine.audit.log_file}")
    return 1 if problem else 0


def main(arguments: list[str] | None = None) -> int:
    args = _parser().parse_args(arguments)
    try:
        if args.command == "user":
            if args.action == "add":
                print(add_user(args.users, args.name, args.admin))
            else:
                remove_user(args.users, args.name)
            return 0
        if args.command == "serve":
            from controlled_sandbox import server  # the other commands start faster without it

            server.log_to_stderr()
            # Taken out of the environment, so that programs started from here do not get it.
            users = server.load_users(args.users, os.environ.pop("SANDBOX_DASHBOARD_TOKEN", ""), args.no_token)
        engine = SandboxEngine(args.policy, args.require_control_groups, args.log_dir, args.gvisor)
        if args.command == "serve":
            require_isolation()
            server.serve(args.host, args.port, users, engine)
            return 0
        if args.command == "run":
            return _run(engine, args)
        if args.command == "check":
            return _check(engine)
        SandboxCLI(engine).run()
        return 0
    except (SandboxUnavailable, PolicyError, LogUnavailable, UsersError, OSError) as e:
        print(f"controlled-sandbox: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
