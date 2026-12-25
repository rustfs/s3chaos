"""Reject incomplete multi-page directory inventories and mismatched catalog objects."""

from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from . import catalog, directory
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace


def inventory():
    data = dict(namespace='ns', warehouse='bucket', location='s3://bucket/prefix/events', run_id=uuid4().hex,
                table_uuid=str(uuid4()), other_uuid=str(uuid4()), endpoints=[f'http://node{i}:9000' for i in range(4)])
    bulk = data['bulk'] = dict(created={}, pages={}, loads={}, timestamp=17)
    for i in range(4):
        ns = directory.namespace(data, i)
        for kind in directory.KINDS:
            for name in directory.members(kind, False):
                bulk['created'][directory.original_path(ns, kind, name)] = str(uuid4())
    return data


def pages(names, width=8):
    result = []
    for start in range(0, len(names), width):
        result.append(dict(names=names[start:start + width], cursor=directory.checksum(start or None),
                           next=directory.checksum(start + width if start + width < len(names) else None)))
    return result


class DirectoryTests(TestCase):
    def test_cleanup_continues_across_independent_namespaces(self):
        with patch.object(directory, 'remove_namespace', side_effect=[TimeoutError(), SmokeFailure('owner')] +
                          [None] * (directory.NAMESPACES - 2)) as clean:
            with self.assertRaisesRegex(SmokeFailure, 'TimeoutError.*SmokeFailure'):
                directory.remove_many([], {})
            self.assertEqual([call.args[2] for call in clean.call_args_list], list(range(directory.NAMESPACES)))

    def test_child_without_create_reply_must_be_empty_and_owned(self):
        data = inventory()
        child = dict(data, namespace='child', location=data['location'] + '-child', table_uuid=None)
        node = Mock(uri='http://localhost:8000/iceberg')
        node.load_namespace_properties.return_value = {catalog.OWNER: data['run_id']}
        table = Mock()
        uid = str(uuid4())
        with patch.object(catalog, 'check_table_target', return_value=table):
            for owner, identity, files, location in [('foreign', uid, [], child['location']),
                                                      (data['run_id'], data['table_uuid'], [], child['location']),
                                                      (data['run_id'], uid, [1], child['location']),
                                                      (data['run_id'], uid, [], data['location']),
                                                      (data['run_id'], uid, [], child['location'])]:
                table.metadata.table_uuid = identity
                table.properties = {catalog.OWNER: owner}
                table.location.return_value = location
                table.snapshots.return_value = files
                if (owner, identity, files, location) == (data['run_id'], uid, [], child['location']):
                    catalog.verify_empty_child(node, child, data['table_uuid'])
                    self.assertEqual(child['table_uuid'], uid)
                else:
                    with self.assertRaises(SmokeFailure):
                        catalog.verify_empty_child(node, child, data['table_uuid'])
                    self.assertIsNone(child['table_uuid'])

    def test_large_rebuild_needs_two_complete_scans_and_a_final_page(self):
        calls = [dict(phase=phase, scanned_objects=count, removed_candidates=0, start_ns=1, end_ns=2)
                 for phase, count in [('building', 128), ('building', 128), ('ready', 39), ('ready', 0)]]
        directory.validate_progress(calls, large=True)
        for index, field, value in ((0, 'phase', 'ready'), (1, 'scanned_objects', 127),
                                    (2, 'scanned_objects', 15), (3, 'start_ns', 2)):
            broken = deepcopy(calls)
            broken[index][field] = value
            with self.subTest(index=index, field=field), self.assertRaises(SmokeFailure):
                directory.validate_progress(broken, large=True)

    def test_reused_or_missing_identity_is_not_a_distinct_resource(self):
        data = inventory()
        directory.check_roster(data)
        created = data['bulk']['created']
        first, second = list(created)[:2]
        for replacement in (created[second], data['table_uuid'], data['other_uuid'], None):
            if replacement:
                created[first] = replacement
            else:
                del created[first]
            with self.subTest(replacement=replacement), self.assertRaises(SmokeFailure):
                directory.check_roster(data)

    def test_rejects_wrong_type_old_names_cursor_gaps_and_repeated_pages(self):
        data = inventory()
        key = 'again/ns_batch_00/views'
        names = directory.members('views', True)
        listing = data['bulk']['pages'][key] = pages(names)
        args = (data, 'again', 'ns_batch_00/views', 'views')
        self.assertEqual(directory.validate_pages(*args), names)
        for change in (lambda p: p.pop(1), lambda p: p.insert(1, p[0]), lambda p: p[1].update(cursor=p[0]['cursor']),
                       lambda p: p[-1].update(next=directory.checksum('unfinished')),
                       *(lambda p, v=v: p[1]['names'].__setitem__(0, v) for v in ('table_08', 'view_02', 'view_00'))):
            broken = data['bulk']['pages'][key] = deepcopy(listing)
            change(broken)
            with self.assertRaises(SmokeFailure):
                directory.validate_pages(*args)

    def test_each_page_switches_nodes_and_each_load_preserves_its_original_uuid(self):
        data = inventory()
        batch = data['bulk']
        ns = directory.namespace(data, 1)
        key = 'again/' + ns + '/tables'
        names = directory.members('tables', True)
        batch['pages'][key] = pages(names)
        batch['loads'][key] = [batch['created'][directory.original_path(ns, 'tables', name)] for name in names]
        group = '/iceberg/v1/bucket/namespaces/' + ns + '/tables'
        calls = [dict(node=f'node{(i + 3) % 4}:9000', method='GET', status=200, path=group) for i in range(5)]
        calls += [dict(node=f'node{i % 4}:9000', method='GET', status=200, path=group + '/' + name)
                  for i, name in enumerate(names)]

        def validate(receipts):
            trace = WarehouseTrace(data, receipts)
            directory.InventoryTrace(trace, data).scan('again', 3, 1, 'tables', load=True)
            self.assertEqual(trace.at, len(receipts))

        validate(calls)
        with self.assertRaises(SmokeFailure):
            validate([calls[0], calls[0], *calls[2:]])
        with self.assertRaises(SmokeFailure):
            validate(calls[:8] + calls[9:])
        batch['loads'][key][0] = batch['created'][ns + '/tables/table_02']
        with self.assertRaises(SmokeFailure):
            validate(calls)

    def test_changed_sql_or_owner_fails_for_known_view(self):
        data = inventory()
        ns = directory.namespace(data, 2)
        spec = directory.definition(data, ns, 'views', 'view_03')
        uid = str(uuid4())
        view = {'view-uuid': uid, 'properties': spec['properties'],
                'versions': [spec['view-version']], 'current-version-id': 1}
        args = (data, ns, 'views', 'view_03')
        self.assertEqual(directory.identity(*args, {'metadata': view}), uid)
        with self.assertRaises(SmokeFailure):
            directory.identity(*args, {'metadata': dict(view, properties={})})
        view['versions'][0]['representations'][0]['sql'] = 'SELECT 0'
        with self.assertRaises(SmokeFailure):
            directory.identity(*args, {'metadata': view})

    def test_directory_reads_must_not_replace_latest_or_named_job(self):
        report = dict(job={'job_id': 'original'})
        other = dict(job={'job_id': 'other'})
        data = dict(namespace='ns', job={'job': 'original'}, bulk={})
        with patch.object(directory.heartbeat, 'completion', return_value=data['job']):
            for responses in ((report, other), (report, report, other)):
                with patch.object(directory, 'rest', side_effect=responses), self.assertRaises(SmokeFailure):
                    directory.observe([Mock()] * 4, data, 'after')
                self.assertNotIn('after', data['bulk'])
