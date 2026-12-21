"""Run with python3 -m unittest -v test_cybershield.py."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from TermProject import (
    CyberShieldApp, SecurityRisk, assess_password, calculate_risk_score,
    classify_risk, filter_risks, generate_report, load_risks,
    recommend_mitigation, save_risks, summarize_risks, DEMO_FILE,
)


class CyberShieldTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.path = self.folder / "risks.json"
        self.demo = load_risks(DEMO_FILE)

    def test_calculate_risk(self):
        self.assertEqual(calculate_risk_score(4, 5), 20)
        self.assertEqual(calculate_risk_score(1, 1), 1)
        self.assertEqual(calculate_risk_score(5, 5), 25)

    def test_score_boundaries(self):
        for score, severity in [(1, "Low"), (4, "Low"), (5, "Medium"),
                                (9, "Medium"), (10, "High"), (19, "High"),
                                (20, "Critical"), (25, "Critical")]:
            with self.subTest(score=score):
                self.assertEqual(classify_risk(score), severity)

    def test_invalid_ratings(self):
        for value in (0, 6, -1, "3", 2.5, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                calculate_risk_score(value, 2)
        with self.assertRaises(ValueError):
            classify_risk(26)

    def test_required_title(self):
        with self.assertRaises(ValueError):
            SecurityRisk("id", " ", "Server", "Software", 3, 4, "")

    def test_invalid_category_status(self):
        with self.assertRaises(ValueError):
            SecurityRisk("id", "Risk", "Server", "Invalid", 3, 4, "")
        with self.assertRaises(ValueError):
            SecurityRisk("id", "Risk", "Server", "Software", 3, 4, "", "Invalid")

    def test_mitigation_recommendation(self):
        self.assertIn("MFA", recommend_mitigation("Access control"))
        self.assertEqual(recommend_mitigation("unknown"), recommend_mitigation("Other"))

    def test_missing_file(self):
        self.assertEqual(load_risks(self.path), [])

    def test_save_load_round_trip(self):
        save_risks(self.demo, self.path)
        self.assertEqual(load_risks(self.path), self.demo)
        self.assertFalse(self.path.with_name("risks.json.tmp").exists())

    def test_add_update_delete_persistence(self):
        risk = SecurityRisk("new", "Exposed admin login", "Web application",
                            "Access control", 5, 4, "Review access controls.")
        save_risks(self.demo + [risk], self.path)
        records = load_risks(self.path)
        self.assertEqual(len(records), 6)
        records[-1].status = "In progress"
        records[-1].likelihood = 2
        save_risks(records, self.path)
        updated = load_risks(self.path)[-1]
        self.assertEqual(updated.status, "In progress")
        self.assertEqual(updated.score, 8)
        save_risks(records[:-1], self.path)
        self.assertEqual(load_risks(self.path), self.demo)

    def test_malformed_json_is_not_changed(self):
        self.path.write_text("{invalid", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_risks(self.path)
        self.assertEqual(self.path.read_text(), "{invalid")

    def test_invalid_record_structure(self):
        for value in ({"not": "a list"}, ["bad record"], [{}]):
            self.path.write_text(json.dumps(value))
            with self.subTest(value=value), self.assertRaises(ValueError):
                load_risks(self.path)

    def test_duplicate_ids(self):
        save_risks([self.demo[0], self.demo[0]], self.path)
        with self.assertRaises(ValueError):
            load_risks(self.path)

    def test_filter_search_and_sort(self):
        self.assertEqual(len(filter_risks(self.demo, "firewall")), 1)
        self.assertEqual(len(filter_risks(self.demo, "WEB", "Critical")), 1)
        self.assertEqual(len(filter_risks(self.demo, "web", "Low")), 0)
        self.assertEqual([r.score for r in filter_risks(self.demo)],
                         [25, 16, 12, 9, 4])

    def test_summary(self):
        self.assertEqual(summarize_risks(self.demo),
                         {"Low": 1, "Medium": 1, "High": 2, "Critical": 1})
        self.assertEqual(sum(summarize_risks([]).values()), 0)

    def test_password_checklist(self):
        self.assertEqual(assess_password("")[0], "Enter a demonstration password")
        self.assertEqual(assess_password("abc")[0], "Weak checklist result")
        self.assertEqual(assess_password("Demo1234")[0], "Moderate checklist result")
        label, checks = assess_password("Demo-Lantern42!")
        self.assertEqual(label, "Strong checklist result")
        self.assertTrue(all(result for result, _ in checks))

    def test_report(self):
        report = self.folder / "report.txt"
        generate_report(self.demo, report)
        written = report.read_text(encoding="utf-8")
        self.assertIn("Total risks: 5", written)
        self.assertIn("Critical: 1", written)
        self.assertIn("Score: 25/25", written)
        self.assertIn("Mitigation:", written)
        self.assertLess(written.index("Unpatched web server"),
                        written.index("Unused visitor badge"))

    def test_empty_report(self):
        report = self.folder / "report.txt"
        generate_report([], report)
        self.assertIn("No risks have been recorded.", report.read_text())

    def test_failed_save_preserves_memory(self):
        # Test callback logic without creating a desktop window.
        app = CyberShieldApp.__new__(CyberShieldApp)
        app.risks = list(self.demo)
        app.data_path = self.folder / "missing-folder" / "risks.json"
        app.root = Mock()
        app.clear_form = Mock()
        app.refresh_table = Mock()
        app.footer = Mock()
        with patch("TermProject.messagebox.showerror") as alert:
            self.assertFalse(app.commit_changes([], "Saved"))
            alert.assert_called_once()
        self.assertEqual(app.risks, self.demo)
        app.refresh_table.assert_not_called()

    def test_demo_load_does_not_duplicate(self):
        app = CyberShieldApp.__new__(CyberShieldApp)
        app.risks = list(self.demo)
        app.demo_path = DEMO_FILE
        app.footer = Mock()
        app.commit_changes = Mock()
        app.load_demo()
        app.commit_changes.assert_not_called()
        app.footer.set.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
