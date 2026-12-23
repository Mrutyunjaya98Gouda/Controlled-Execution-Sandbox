"""
Input Parser & Classifier Module
=================================
Classifies user input into execution categories and performs
initial syntax validation before forwarding to the security pipeline.

Categories:
    - python_expression: Single Python expression (e.g., 2+2, [x**2 for x in range(5)])
    - python_script: Multi-line Python code or statements
    - shell_command: System shell command (prefixed with ! or $)
    - unknown: Unclassifiable input
"""

import ast
import re
import shlex
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

# Some broken texts make Python's parser raise something else than SyntaxError. For example,
# f'{x:\u1}' is a ValueError, and Python 3.11 has an internal error for some long format texts.
INVALID = (SyntaxError, ValueError, SystemError)


class InputType(Enum):
    """Classification of user input types."""
    PYTHON_EXPRESSION = "python_expression"
    PYTHON_SCRIPT = "python_script"
    SHELL_COMMAND = "shell_command"
    UNKNOWN = "unknown"


@dataclass
class ParsedInput:
    """Structured representation of parsed user input."""
    raw_input: str
    input_type: InputType
    cleaned_input: str
    is_valid_syntax: bool
    syntax_error: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    @property
    def is_shell(self) -> bool:
        return self.input_type == InputType.SHELL_COMMAND

    @property
    def is_python(self) -> bool:
        return self.input_type in (InputType.PYTHON_EXPRESSION, InputType.PYTHON_SCRIPT)


class InputParser:
    """
    Parses and classifies user input for the sandbox execution pipeline.

    The parser performs three operations:
    1. Sanitization — strips control characters, normalizes whitespace
    2. Classification — determines input type via syntax probing
    3. Validation — checks syntactic correctness before forwarding
    """

    SHELL_PREFIXES = ("!", "$")
    MAX_INPUT_LENGTH = 10_000  # 10 KB max input size

    # Control characters that should never appear in valid input
    CONTROL_CHAR_PATTERN = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')

    def __init__(self):
        self._parse_count = 0
        self._reject_count = 0

    @property
    def stats(self) -> dict:
        return {
            "total_parsed": self._parse_count,
            "total_rejected": self._reject_count,
            "acceptance_rate": (
                f"{((self._parse_count - self._reject_count) / self._parse_count * 100):.1f}%"
                if self._parse_count > 0 else "N/A"
            ),
        }

    def parse(self, raw_input: str) -> ParsedInput:
        """
        Parse and classify user input.

        Args:
            raw_input: The raw string from the user.

        Returns:
            ParsedInput with classification and validation results.
        """
        self._parse_count += 1

        # Stage 1: Sanitize
        cleaned = self._sanitize(raw_input)

        # Reject empty input
        if not cleaned:
            self._reject_count += 1
            return ParsedInput(
                raw_input=raw_input,
                input_type=InputType.UNKNOWN,
                cleaned_input="",
                is_valid_syntax=False,
                syntax_error="Empty input provided",
            )

        # Half of a character pair, which JSON can contain, cannot be passed on as text.
        if any("\ud800" <= character <= "\udfff" for character in cleaned):
            self._reject_count += 1
            return ParsedInput(
                raw_input=raw_input,
                input_type=InputType.UNKNOWN,
                cleaned_input="",
                is_valid_syntax=False,
                syntax_error="Input is not valid Unicode text",
            )

        # Reject oversized input
        if len(cleaned) > self.MAX_INPUT_LENGTH:
            self._reject_count += 1
            return ParsedInput(
                raw_input=raw_input,
                input_type=InputType.UNKNOWN,
                cleaned_input=cleaned[:100] + "...[TRUNCATED]",
                is_valid_syntax=False,
                syntax_error=f"Input exceeds maximum length of {self.MAX_INPUT_LENGTH} characters",
            )

        # Stage 2: Classify
        input_type, metadata = self._classify(cleaned)

        # Stage 3: Validate
        is_valid, syntax_error = self._validate(cleaned, input_type)

        if not is_valid:
            self._reject_count += 1

        return ParsedInput(
            raw_input=raw_input,
            input_type=input_type,
            cleaned_input=cleaned,
            is_valid_syntax=is_valid,
            syntax_error=syntax_error,
            metadata=metadata,
        )

    def _sanitize(self, raw: str) -> str:
        """Remove control characters and normalize whitespace."""
        # Strip control characters
        cleaned = self.CONTROL_CHAR_PATTERN.sub('', raw)
        # Normalize line endings
        cleaned = cleaned.replace('\r\n', '\n').replace('\r', '\n')
        # Strip leading/trailing whitespace
        cleaned = cleaned.strip()
        return cleaned

    def _classify(self, text: str) -> tuple[InputType, dict]:
        """Classify the input type using syntax probing."""
        metadata = {}

        # Check for shell command prefix
        if text.startswith(self.SHELL_PREFIXES):
            cmd = text[1:].strip()
            metadata["shell_command"] = cmd
            try:
                metadata["shell_tokens"] = shlex.split(cmd)
            except ValueError:
                metadata["shell_tokens"] = cmd.split()
            return InputType.SHELL_COMMAND, metadata

        # Try parsing as Python expression
        try:
            tree = ast.parse(text, mode='eval')
            metadata["ast_type"] = "expression"
            metadata["ast_node_count"] = self._count_ast_nodes(tree)
            return InputType.PYTHON_EXPRESSION, metadata
        except INVALID:
            pass

        # Try parsing as Python statements
        try:
            tree = ast.parse(text, mode='exec')
            metadata["ast_type"] = "script"
            metadata["ast_node_count"] = self._count_ast_nodes(tree)
            metadata["statement_count"] = len(tree.body)
            return InputType.PYTHON_SCRIPT, metadata
        except INVALID:
            pass

        # Unclassifiable
        return InputType.UNKNOWN, metadata

    def _validate(self, text: str, input_type: InputType) -> tuple[bool, Optional[str]]:
        """Validate syntax for the classified input type."""
        if input_type == InputType.UNKNOWN:
            return False, "Unable to parse input as Python or shell command"

        if input_type == InputType.SHELL_COMMAND:
            cmd = text[1:].strip()
            if not cmd:
                return False, "Empty shell command"
            # Check for shell injection patterns
            dangerous_patterns = ['`', '$(', '${', '&&', '||', ';', '|', '>>', '>', '<']
            found = [p for p in dangerous_patterns if p in cmd]
            if found:
                return True, None  # Valid syntax but flagged — security layer handles this
            return True, None

        if input_type in (InputType.PYTHON_EXPRESSION, InputType.PYTHON_SCRIPT):
            mode = 'eval' if input_type == InputType.PYTHON_EXPRESSION else 'exec'
            try:
                ast.parse(text, mode=mode)
                return True, None
            except INVALID as e:
                return False, f"Python syntax error: {e}"

        return False, "Validation not implemented for this input type"

    @staticmethod
    def _count_ast_nodes(tree: ast.AST) -> int:
        """Count total AST nodes for complexity estimation."""
        return sum(1 for _ in ast.walk(tree))
