"""Measurements for the three-service mixed workload."""

import math
import os
import resource
import sys
from urllib.parse import urlsplit

from protocol.cross_node import require
from protocol.data_smoke import now


def distribution(milliseconds):
    ordered = sorted(milliseconds)
    require(ordered and all(math.isfinite(v) and v >= 0 for v in ordered), 'invalid latency observations')
    return {f'p{n}_ms': ordered[math.ceil(len(ordered) * n / 100) - 1] for n in (50, 95, 99)}


def failure_interval(failed, trials):
    """Two-sided Wilson interval. The sampling unit is a trial."""
    require(0 <= failed <= trials and trials > 0, 'invalid trial counts')
    z = 1.959963984540054
    p = failed / trials
    center = (p + z * z / (2 * trials)) / (1 + z * z / trials)
    radius = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials ** 2)) / (1 + z * z / trials)
    return [0 if failed == 0 else center - radius, 1 if failed == trials else center + radius]


def measure(records, seconds):
    require(records and seconds > 0, 'workload has no completed operations')
    failed = sum(r['outcome'] != 'acknowledged' for r in records)
    count = len(records)
    timeouts = sum('Timeout' in r.get('error', '') for r in records)
    return {'operations': count, 'failed': failed, 'error_rate': failed / count,
            'timeouts': timeouts, 'timeout_rate': timeouts / count,
            'successes_per_second': (count - failed) / seconds,
            **distribution([r['elapsed_ms'] for r in records])}


def aggregate(trials):
    require(trials, "no trials")
    failed = sum(t['status'] != 'passed' for t in trials)
    return {'trials': len(trials), 'failed': failed, 'passed': len(trials) - failed,
            'failure_rate': failed / len(trials), 'wilson_95': failure_interval(failed, len(trials))}


def parse_metrics(text):
    selected = {}
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        # Discard labels to keep workload reports free of tenant identifiers.
        name = line.split('{', 1)[0].split()[0]
        if name.endswith(('cpu_total_seconds', 'cpu_seconds_total', 'resident_memory_bytes',
                          'file_descriptor_open_total', 'open_fds', 'pending_tasks', 'queue_length', 'queue_size',
                          'drive_used_bytes', 'drive_free_bytes', 'disk_usage_bytes', 'disk_read_bytes_total',
                          'disk_write_bytes_total', 'queued_count')):
            raw = line.rsplit('}', 1)[-1].split()
            value = float(raw[0] if '}' in line else raw[1])
            require(math.isfinite(value), 'invalid metrics sample')
            selected[name] = selected.get(name, 0) + value
    require(selected, 'metrics response has no process or queue samples')
    return selected


def sample(urls):
    usage = resource.getrusage(resource.RUSAGE_SELF)
    result = {'at': now(), 'client': {'cpu_seconds': usage.ru_utime + usage.ru_stime,
                                      'peak_rss_bytes': usage.ru_maxrss * (1 if sys.platform == 'darwin' else 1024),
                                      'open_descriptors': len(os.listdir('/proc/self/fd' if sys.platform == 'linux'
                                                                        else '/dev/fd'))},
              'servers': {}}
    if urls:
        import requests
        for url in urls:
            origin = urlsplit(url)
            require(origin.scheme in ('http', 'https') and origin.hostname and not origin.query and not origin.fragment
                    and origin.username is None and origin.password is None, 'invalid metrics URL')
            with requests.get(url, timeout=(3, 5), allow_redirects=False) as reply:
                require(reply.status_code == 200, 'metrics endpoint did not return 200')
                result['servers'][url] = parse_metrics(reply.text)
    return result
