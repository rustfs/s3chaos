"""Admin V5 quota requests shared by the private S3 and Vector fixtures."""

import re
import socket
from urllib.parse import urlsplit

from protocol.cross_node import require


def listener(endpoint, data_endpoints):
    require(isinstance(endpoint, str) and re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint)
            and urlsplit(endpoint).port <= 65535 and endpoint not in data_endpoints,
            'quota tests need a separate loopback management listener')
    return endpoint


def start(host, data, phase, settings):
    if 'quota_admin' not in data:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            data['quota_admin'] = f'http://127.0.0.1:{sock.getsockname()[1]}'
    origin = listener(data['quota_admin'], data['endpoints'])
    host.start(phase, settings_override=dict(settings, RUSTFS_ADMIN_LEGACY_ON_S3='false',
                                            RUSTFS_CONSOLE_ADDRESS=urlsplit(origin).netloc))


def request(bucket, method, *, stats=False, etag=None, limit=None, protocol=None):
    name = f'buckets/{bucket}/quota'
    path = '/rustfs/admin/v5/' + name
    if method == 'GET':
        return path + ('Stats' if stats else '?view=CONFIG'), None
    require(isinstance(etag, str) and re.fullmatch(r'"[a-f0-9]{64}"', etag), 'missing quota revision')
    if method == 'POST':
        return path + ':clear', {'etag': etag}
    require(method == 'PATCH' and type(limit) is int and limit > 0, 'invalid quota change')
    body = dict(name=name, etag=etag, limitBytes=str(limit))
    mask = 'limitBytes'
    if protocol is not None:
        mask += '%2CreservationProtocol'
        body['reservationProtocol'] = protocol
    return path + '?updateMask=' + mask, body


def number(value):
    if value is None:
        return None
    require(isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]{0,19}', value)
            and int(value) < 2**64, 'invalid quota byte count')
    return int(value)


def projection(reply, bucket, stats):
    name = f'buckets/{bucket}/quota' + ('Stats' if stats else '')
    require(reply.get('name') == name, 'quota reply belongs to a different resource')
    limit = number(reply.get('limitBytes'))
    if stats:
        used = number(reply.get('usedBytes'))
        require(reply.get('usageState') == ('UNKNOWN' if used is None else 'MEASURED'),
                'inconsistent quota measurement')
        require(limit is not None and limit > 0, 'missing quota limit')
        return dict(bucket=bucket, quota_limit=limit, current_usage=used,
                    remaining_quota=None if used is None else limit - used)
    require(reply.get('mode') == ('UNLIMITED' if limit is None else 'HARD') and limit != 0,
            'inconsistent quota mode')
    require(isinstance(reply.get('etag'), str) and re.fullmatch(r'"[a-f0-9]{64}"', reply['etag']),
            'invalid quota revision')
    return dict(bucket=bucket, quota=limit, quota_type=reply['mode'], etag=reply['etag'],
                reservation_protocol=reply.get('reservationProtocol'))


def observe(reply, bucket, stats):
    # Archive only the fields consumed by the oracle. Retain the exact wire
    # values so replay checks the projection, including unmeasured usage.
    fields = ('name', 'limitBytes', 'usedBytes', 'usageState') if stats else (
        'name', 'mode', 'limitBytes', 'etag', 'reservationProtocol')
    wire = {key: reply[key] for key in fields if key in reply}
    return dict(projection(wire, bucket, stats), wire=wire)


def verify(observation, bucket, stats):
    require(observation == observe(observation['wire'], bucket, stats), 'quota evidence differs from its V5 reply')
    return observation
