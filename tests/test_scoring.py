"""Unit tests for the scoring and for the checks around the AI. Run: python tests/test_scoring.py"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from score import matches, ratio, score_rules, score_verdicts
from triage import build_message, parse, related


def episode(**kw):
    return {"run": "1", "label": "attack", "kind": "password_guessing", "src": "10.77.1.66",
            "users": ["gwen"], "start": 100, "end": 120, "error": None, **kw}


def alert(**kw):
    return {"alert_id": "A1", "rule": "R1", "technique": "T1110.001", "run": "1", "user": "gwen", "src": "10.77.1.66",
            "device": "unknown device", "first": "101", "last": "119", "count": "9", "detail": "", **kw}


class Matching(unittest.TestCase):
    def test_same_place_time_and_user(self):
        self.assertTrue(matches(alert(), episode()))

    def test_each_difference_breaks_the_match(self):
        for change in ({"run": "2"}, {"src": "10.77.1.27"}, {"user": "imani"}, {"first": "130", "last": "140"},
                       {"first": "50", "last": "60"}):
            self.assertFalse(matches(alert(**change), episode()), change)

    def test_alert_without_a_user_matches_on_address_and_time(self):
        self.assertTrue(matches(alert(user=""), episode()))

    def test_slack_at_the_edges(self):
        self.assertTrue(matches(alert(first="122", last="125"), episode()))
        self.assertFalse(matches(alert(first="124", last="125"), episode()))


class Rules(unittest.TestCase):
    def test_hits_misses_and_false_alarms(self):
        episodes = [episode(), episode(start=300, end=320), episode(label="normal", kind="mistyped_password",
                                                                     src="10.77.1.27", start=500, end=520)]
        alerts = [alert(), alert(alert_id="A2"), alert(alert_id="A3", src="10.77.1.27", first="501", last="510")]
        s = score_rules(alerts, episodes)["R1"]
        self.assertEqual((s["attacks"], s["hits"], s["misses"], s["alerts"], s["false_alarms"]), (2, 1, 1, 3, 1))

    def test_alert_for_another_kind_of_attack_is_no_false_alarm_and_no_hit(self):
        s = score_rules([alert(rule="R3")], [episode()])
        self.assertEqual((s["R3"]["false_alarms"], s["R3"]["hits"], s["R1"]["misses"]), (0, 0, 1))


class Verdicts(unittest.TestCase):
    def test_every_outcome(self):
        alerts = [alert(alert_id="A1"), alert(alert_id="A2"), alert(alert_id="A3", src="x"), alert(alert_id="A4", src="x")]
        c = score_verdicts(alerts, [episode()], {"A1", "A3"})
        self.assertEqual((c["caught"], c["missed"], c["false_escalations"], c["dismissed_ok"], c["correct"]),
                         (1, 1, 1, 1, 2))
        self.assertEqual((c["attacks"], c["attacks_alerted"], c["attacks_escalated"]), (1, 1, 1))

    def test_attack_with_no_alert_still_counts(self):
        c = score_verdicts([], [episode()], set())
        self.assertEqual((c["attacks"], c["attacks_alerted"], c["attacks_escalated"]), (1, 0, 0))

    def test_ratio(self):
        self.assertEqual((ratio(1, 4), ratio(0, 0)), ("1/4 (25%)", "0/0"))


class Triage(unittest.TestCase):
    def test_parse(self):
        good = {"verdict": "real_attack", "severity": "high", "reason": "r", "next_step": "n"}
        self.assertEqual(parse(json.dumps(good)), good)
        for bad in ("", "not json", "[]", "null", json.dumps({**good, "verdict": "maybe"}), json.dumps({"verdict": "real_attack"})):
            self.assertEqual(parse(bad)["verdict"], "invalid", bad)

    def test_related_lines_stay_in_the_run_and_window(self):
        def event(**kw):
            return {"time": "110", "run": "1", "src": "10.77.1.66", "user": "gwen", "_raw": "x", **kw}
        events = [event(), event(run="2"), event(time="900"), event(src="other", user="other"), event(src="other")]
        self.assertEqual(related(alert(), events), ([events[0], events[4]], 0))
        self.assertEqual((len(related(alert(), [event()] * 100)[0]), related(alert(), [event()] * 100)[1]), (40, 60))

    def test_message_holds_no_answer_key_words(self):
        text = build_message(alert(), [], {}, {})
        for word in ("label", "episode", "truth", "own_pc"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
