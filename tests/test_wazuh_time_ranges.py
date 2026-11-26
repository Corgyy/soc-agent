"""Offline regressions for bounded Wazuh lookback; no SIEM or LLM calls."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from orchestrator import wazuh_api_client as wazuh


def make_client(**settings):
    return wazuh.WazuhLiveClient({
        "indexer_url": "https://indexer.invalid:9200",
        "indexer_user": "test", "indexer_password": "test",
        "api_url": "https://manager.invalid:55000",
        "api_user": "test", "api_password": "test",
        **settings,
    })


def query_range(query):
    return query["query"]["bool"]["filter"][0]["range"]["timestamp"]


class WazuhTimeRangeTests(unittest.TestCase):
    def test_stops_at_first_matching_window(self):
        for matching_step in (1, 2, 3):
            with self.subTest(matching_step=matching_step):
                client = make_client()
                hit = {"timestamp": "2026-11-01T00:00:00Z", "full_log": "203.0.113.10"}
                with patch.object(client, "_query_indexer", side_effect=[
                    *([[]] * (matching_step - 1)), [hit]
                ]) as search:
                    self.assertEqual(client.search_alerts_by_ioc("203.0.113.10"), [hit])
                self.assertEqual(search.call_count, matching_step)
                self.assertEqual(client.last_search["status"], "matched")
                self.assertEqual(client.last_search["time_range"],
                                 query_range(search.call_args.args[0]))

    def test_empty_search_stops_at_fourteen_days_with_fixed_anchor(self):
        client = make_client()
        before = datetime.now(timezone.utc)
        with patch.object(client, "_query_indexer", return_value=[]) as search:
            self.assertEqual(client.search_alerts_by_ioc("203.0.113.10"), [])
        after = datetime.now(timezone.utc)
        ranges = [query_range(call.args[0]) for call in search.call_args_list]
        self.assertEqual(len(ranges), 3)
        self.assertEqual(len({r["lte"] for r in ranges}), 1)
        for time_range, hours in zip(ranges, (1, 168, 336)):
            start = datetime.fromisoformat(time_range["gte"])
            end = datetime.fromisoformat(time_range["lte"])
            self.assertEqual(end - start, timedelta(hours=hours))
            self.assertLessEqual(before, end)
            self.assertLessEqual(end, after)
        self.assertEqual(client.last_search["status"], "not_found")
        self.assertEqual([a["returned_count"] for a in client.last_search["attempts"]],
                         [0, 0, 0])

    def test_query_failure_does_not_expand_lookback(self):
        for step in (1, 2, 3):
            with self.subTest(step=step):
                client = make_client()
                with patch.object(client, "_query_indexer", side_effect=[
                    *([[]] * (step - 1)), wazuh.WazuhQueryError("unavailable")
                ]) as search:
                    with self.assertRaises(wazuh.WazuhQueryError):
                        client.search_alerts_by_ioc("203.0.113.10")
                self.assertEqual(search.call_count, step)
                self.assertEqual(client.last_search["status"], "error")

    def test_recent_window_is_configurable_and_seven_day_window_not_repeated(self):
        for recent, expected in ((0.25, [0.25, 168, 336]), (168, [168, 336])):
            with self.subTest(recent=recent):
                client = make_client(recent_hours=recent)
                with patch.object(client, "_query_indexer", return_value=[]):
                    client.search_alerts_by_ioc("203.0.113.10")
                self.assertEqual([a["lookback_hours"] for a in client.last_search["attempts"]],
                                 expected)

    def test_invalid_recent_window_fails_before_any_query(self):
        for hours in (0, -1, 169, float("nan"), float("inf")):
            with self.subTest(hours=hours):
                client = make_client(recent_hours=hours)
                with patch.object(client, "_query_indexer") as search:
                    with self.assertRaises(ValueError):
                        client.search_alerts_by_ioc("203.0.113.10")
                search.assert_not_called()

    def test_host_and_network_queries_are_bounded_even_without_case_context(self):
        client = make_client()
        for method in (client.search_sysmon_events, client.search_network_events):
            with self.subTest(method=method.__name__):
                with patch.object(client, "_query_indexer", return_value=[]) as search:
                    method("192.168.1.10")
                time_range = query_range(search.call_args.args[0])
                self.assertEqual(datetime.fromisoformat(time_range["lte"]) -
                                 datetime.fromisoformat(time_range["gte"]), timedelta(days=14))

    def test_explicit_ranges_longer_than_fourteen_days_are_rejected(self):
        client = make_client()
        for method in (client.search_sysmon_events, client.search_network_events):
            with patch.object(client, "_query_indexer") as search:
                with self.assertRaises(ValueError):
                    method("192.168.1.10", time_range={
                        "gte": "2026-10-01T00:00:00Z", "lte": "2026-11-01T00:00:00Z"
                    })
                search.assert_not_called()

    def test_result_cap_is_recorded_without_expanding(self):
        client = make_client()
        with patch.object(client, "_query_indexer", return_value=[{"full_log": "203.0.113.10"}] * 500) as search:
            client.search_alerts_by_ioc("203.0.113.10", size=10000)
        self.assertEqual(search.call_count, 1)
        self.assertEqual(search.call_args.args[0]["size"], 500)
        self.assertTrue(client.last_search["attempts"][0]["result_limit_reached"])

    def test_transport_and_incomplete_responses_are_errors(self):
        for response in (
            Mock(status_code=401),
            Mock(status_code=200, json=Mock(return_value={"timed_out": True})),
            Mock(status_code=200, json=Mock(return_value={"_shards": {"failed": 1}})),
            Mock(status_code=200, json=Mock(return_value={})),
        ):
            with self.subTest(response=response):
                with patch.object(wazuh, "requests") as requests:
                    requests.post.return_value = response
                    with self.assertRaises(wazuh.WazuhQueryError):
                        make_client().search_alerts_by_ioc("203.0.113.10")
                    self.assertEqual(requests.post.call_count, 1)
        with patch.object(wazuh, "requests") as requests:
            requests.post.side_effect = TimeoutError("private connection details")
            with self.assertRaisesRegex(wazuh.WazuhQueryError, "TimeoutError") as caught:
                make_client().search_alerts_by_ioc("203.0.113.10")
            self.assertNotIn("private connection details", str(caught.exception))
            self.assertEqual(requests.post.call_count, 1)

    def test_successful_transport_extracts_sources(self):
        with patch.object(wazuh, "requests") as requests:
            requests.post.return_value = Mock(status_code=200, json=Mock(return_value={
                "hits": {"hits": [{"_source": {"rule": {"id": "1"}, "full_log": "203.0.113.10"}}]}
            }))
            hits = make_client().search_alerts_by_ioc("203.0.113.10")
            self.assertEqual(hits[0]["rule"], {"id": "1"})
            self.assertTrue(hits[0]["_evidence"]["id"])

    def test_missing_requests_is_an_error(self):
        with patch.object(wazuh, "requests", None):
            with self.assertRaises(wazuh.WazuhQueryError):
                make_client().search_alerts_by_ioc("203.0.113.10")

    def test_triage_persists_range_and_followup_nodes_reuse_it(self):
        from orchestrator import nodes

        client = make_client()
        triage_result = {
            "inferred_entities": {"attacker_ip": "203.0.113.10", "victim_ip": "192.168.1.10"},
            "timeline": {"first_seen": "2026-11-01T00:00:00Z"},
            "matched_records_count": 1,
        }
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(wazuh, "WazuhLiveClient", return_value=client), \
                patch.object(client, "_query_indexer", side_effect=[[], [{
                    "full_log": "203.0.113.10", "timestamp": "2026-11-01T00:00:00Z",
                    "agent": {"id": "007", "ip": "192.168.1.10"},
                    "data": {"win": {"system": {"eventID": "3"},
                                      "eventdata": {"destinationIp": "203.0.113.10"}}}
                }], [], []]) as search, \
                patch.object(nodes, "run_alert_triage", return_value=triage_result), \
                patch.object(nodes, "generate_initial_hypothesis_with_llm", return_value={}), \
                patch.object(nodes, "MitreAttckProvider") as mitre, \
                patch.object(nodes, "PlaybookEngine") as playbooks, \
                patch.object(nodes, "run_log_collector", return_value={}), \
                patch.object(nodes, "run_network_analyzer", return_value={}):
            mitre.return_value.get_technique.return_value = None
            playbooks.return_value.resolve_playbook.return_value = {"playbook": {}}
            state = {"ioc": "203.0.113.10", "mode": "wazuh_live", "output_dir": directory}
            state.update(nodes.triage_node(state))
            saved = json.loads((Path(directory) / "triage_context.json").read_text())
            self.assertEqual(saved["wazuh_search"], state["wazuh_search"])
            self.assertEqual(state["wazuh_search"]["attempts"][-1]["lookback_hours"], 168)
            nodes.host_node(state)
            nodes.network_node(state)
            self.assertEqual(search.call_count, 4)
            expected = state["wazuh_search"]["time_range"]
            for call in search.call_args_list[1:]:
                self.assertEqual(query_range(call.args[0]), expected)


if __name__ == "__main__":
    unittest.main()
