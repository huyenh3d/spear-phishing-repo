"""Focused tests for offline blacklist and popularity lookup."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from analyzer import Analyzer
from evaluate import evaluate


class TestOfflineData(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / 'tranco.csv').write_text(
            '1,example.com\n2,unrelated.test\n', encoding='utf-8')
        with (self.root / 'phishtank.csv').open('w', encoding='utf-8', newline='') as file:
            writer = csv.DictWriter(file, fieldnames=['url', 'submission_time'])
            writer.writeheader()
            writer.writerow({
                'url': 'http://bad.example/path',
                'submission_time': '2026-12-17T03:08:46+00:00',
            })
        (self.root / 'openphish.txt').write_text(
            'https://bad.example/other\n', encoding='utf-8')
        with (self.root / 'urlhaus.csv').open('w', encoding='utf-8', newline='') as file:
            writer = csv.DictWriter(file, fieldnames=['Dateadded (UTC)', 'URL'])
            writer.writeheader()
            writer.writerow({
                'Dateadded (UTC)': '2026-12-17 02:16:06',
                'URL': 'https://bad.example/third',
            })
        self.references = self.root / 'protected.json'
        self.references.write_text(json.dumps({
            'domains': [{'organization': 'Example', 'domain': 'example.com'}]
        }), encoding='utf-8')
        self.analyzer = Analyzer(self.references, self.root)

    def tearDown(self):
        self.analyzer.close()
        self.temp.cleanup()

    def codes(self, value):
        return {signal['code'] for signal in self.analyzer.analyze(value)['signals']}

    def test_exact_url_and_domain_are_high_risk(self):
        result = self.analyzer.analyze('http://bad.example/path')
        self.assertEqual(result['risk_level'], 'High Risk')
        self.assertIn('blacklist_url_match', self.codes('http://bad.example/path'))
        self.assertIn('blacklist_domain_match', self.codes('http://bad.example/path'))

    def test_url_source_is_kept_separate_from_domain(self):
        result = self.analyzer.analyze('https://bad.example/other')
        self.assertIn('blacklist_url_match', self.codes('https://bad.example/other'))
        url_signal = next(
            signal for signal in result['signals'] if signal['code'] == 'blacklist_url_match')
        self.assertEqual(url_signal['sources'][0]['source'], 'openphish')

    def test_other_path_on_listed_domain_is_not_high_risk(self):
        result = self.analyzer.analyze('https://bad.example/unlisted')
        self.assertEqual(result['risk_level'], 'Suspicious')
        self.assertNotIn('blacklist_url_match', self.codes('https://bad.example/unlisted'))
        self.assertIn('blacklist_domain_match', self.codes('https://bad.example/unlisted'))

    def test_popularity_is_an_info_signal(self):
        result = self.analyzer.analyze('https://example.com')
        self.assertEqual(result['risk_level'], 'No Signal')
        self.assertIn('popular_domain', self.codes('https://example.com'))
        self.assertTrue(result['reference_match'])

    def test_evaluation_metrics_and_timing(self):
        cases = self.root / 'heldout.csv'
        cases.write_text('url,label\nhttp://bad.example/path,1\nhttps://example.com/,0\n',
                         encoding='utf-8')
        report = evaluate(cases, self.references, self.root)
        self.assertEqual(report['counts']['tp'], 1)
        self.assertEqual(report['counts']['tn'], 1)
        self.assertEqual(report['metrics']['f1'], 1.0)
        self.assertEqual(report['exact_url_blacklist_overlap'], 1)
        self.assertGreaterEqual(report['timing_seconds']['analysis_total'], 0)


if __name__ == '__main__':
    unittest.main()
