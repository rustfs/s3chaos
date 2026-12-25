"""Check for premature session and data removal with vector maintenance active throughout."""

import sys

from . import activity, expiration, recovery


CASE = "vectors-session-retention"
PREFIX = "s3chaos-vg-"


def exercise(a, host=None):
    expiration.exercise(a, host, watch=True)


def complete(data):
    return recovery.windows(data, ("watch",)) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
