from collections import deque
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from nyx_sentinel.gui import Dashboard
from native.windows.country_desktop_broker import Worker


class DesktopRefreshTests(TestCase):
    def test_newest_matches_and_no_widget_work_on_unchanged_view(self):
        app = Dashboard.__new__(Dashboard)
        app.page = 'connections'
        app.search_var = Mock()
        app.search_var.get.return_value = ' MATCH '
        app.table = Mock()
        app.table.get_children.return_value = ('old',)
        app._rendered_rows = None
        app.history = deque((str(i), 'List: match' if i % 2 else 'no indicator')
                            for i in range(800))
        app._render_history()
        rows = [call.kwargs['values'] for call in app.table.insert.call_args_list]
        self.assertEqual(rows, [(str(i), 'List: match') for i in range(799, 100, -2)])
        self.assertTrue(all(call.kwargs['tags'] == ('match',)
                            for call in app.table.insert.call_args_list))
        app.table.reset_mock()
        app.history.append(('800', 'unrelated'))
        app._render_history()
        app.table.get_children.assert_not_called()
        app.table.delete.assert_not_called()
        app.table.insert.assert_not_called()
        app.search_var.get.return_value = 'no results'
        app._render_history()
        app.table.delete.assert_called_once_with('old')
        app.table.insert.assert_not_called()

    def test_same_remote_is_looked_up_once_per_snapshot_not_once_per_socket(self):
        app = Dashboard.__new__(Dashboard)
        app.active = True
        app.samples = deque()
        app.history = deque()
        app.frequency = Mock()
        app.frequency.update.return_value = {}
        app.previous_ids = set()
        app.history_store = None
        for name in ('stat_connections', 'stat_matches', 'notice_var', '_schedule',
                     '_draw_graph', '_render_history'):
            setattr(app, name, Mock())
        app._indicator = Mock(return_value='List: fixture')
        peers = [SimpleNamespace(family='IPv4',protocol='TCP',local_ip='192.0.2.1',
                    local_port=i,remote_ip='192.0.2.2',remote_port=20,state='ESTABLISHED',
                    pid=100,observed_utc='test') for i in range(200)]
        with patch('nyx_sentinel.gui.collect_connections', return_value=peers):
            app._poll()
            app._indicator.assert_called_once_with('192.0.2.2')
            self.assertEqual(app.live_matches, 200)
            self.assertEqual(len(app.history), 200)
            app._indicator.return_value = 'No list indicator'
            app._poll()
        self.assertEqual(app._indicator.call_count, 2)
        self.assertEqual(app.live_matches, 0)
        self.assertEqual(len(app.history), 200)

    def test_broker_caches_only_complete_commit_and_stops_reporting_after_exit(self):
        worker = Worker.__new__(Worker)
        worker._commit_confirmed = False
        worker.output = 'fixture'
        worker.filters, worker.lease, worker.conditions = 8, 60, 8
        worker.process = Mock()
        worker.process.poll.return_value = None
        with patch('native.windows.country_desktop_broker.bounded_read', return_value=b'fixture') as read, \
                patch('native.windows.country_desktop_broker.confirmed_commit', side_effect=[False, True]) as confirm:
            self.assertFalse(worker.committed())
            self.assertTrue(worker.committed())
            for _ in range(30):
                self.assertTrue(worker.committed())
            worker.process.poll.return_value = 0
            self.assertFalse(worker.committed())
        self.assertEqual(read.call_count, 2)
        self.assertEqual(confirm.call_count, 2)
