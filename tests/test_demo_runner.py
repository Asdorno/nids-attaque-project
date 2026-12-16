import unittest

from demo.runner import load_scenarios, replay


class DemoRunnerTests(unittest.TestCase):
    def test_sql_replay_has_one_alert_and_no_http_responses(self):
        result = replay(load_scenarios()["sql"], 4, 1)
        rows = result["rows"]
        self.assertEqual(
            [row["decision"]["action"] for row in rows],
            [
                "allow",
                "allow",
                "alert",
                "allow",
            ],
        )
        self.assertTrue(all(row["response"] is None for row in rows))

    def test_ssh_threshold_isolated_and_time_bounded(self):
        scenario = load_scenarios()["ssh"]
        for count, interval, expected_alerts in [
            (4, 1, 0),
            (5, 1, 1),
            (6, 1, 1),
            (5, 7.5, 0),
            (4, 1, 0),
        ]:
            with self.subTest(count=count, interval=interval):
                rows = replay(scenario, count, interval)["rows"]
                actual = [row["decision"]["action"] for row in rows]
                self.assertEqual(actual, [row["expected"] for row in rows])
                self.assertEqual(actual.count("alert"), expected_alerts)
