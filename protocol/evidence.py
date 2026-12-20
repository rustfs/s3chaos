"""Shared predicates for independently checking saved worker results."""

import signal


def interrupted_exit(code):
    """Accept direct child signal statuses and the shell's 128 + signal form."""
    return code in (-signal.SIGINT, -signal.SIGTERM, 128 + signal.SIGINT, 128 + signal.SIGTERM)


def positive_int(value):
    return type(value) is int and value > 0


def all_passed(checks):
    return bool(checks) and all(c["status"] == "passed" for c in checks)
