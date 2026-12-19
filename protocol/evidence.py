"""Shared predicates for independently checking saved worker results."""


def positive_int(value):
    return type(value) is int and value > 0


def all_passed(checks):
    return bool(checks) and all(c["status"] == "passed" for c in checks)
