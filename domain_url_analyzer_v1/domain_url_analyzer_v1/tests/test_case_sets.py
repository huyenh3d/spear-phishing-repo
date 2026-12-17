"""Independent calibration and final-evaluation case sets."""
import json
import unittest
from pathlib import Path

from analyzer import Analyzer


ROOT = Path(__file__).resolve().parents[1]


class TestCaseSets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analyzer = Analyzer(ROOT / 'references.json', ROOT / 'data')

    @classmethod
    def tearDownClass(cls):
        cls.analyzer.close()

    def check_set(self, filename):
        cases = json.loads((Path(__file__).parent / filename).read_text(encoding='utf-8'))
        self.assertGreaterEqual(len(cases), 6)
        for case in cases:
            with self.subTest(category=case['category'], url=case['url']):
                result = self.analyzer.analyze(case['url'])
                self.assertEqual(result['risk_level'], case['expected_risk'], result)
                if 'expected_signal' in case:
                    self.assertIn(
                        case['expected_signal'],
                        {signal['code'] for signal in result['signals']},
                        result,
                    )

    def test_calibration_set(self):
        self.check_set('calibration_cases.json')

    def test_evaluation_set(self):
        self.check_set('evaluation_cases.json')


if __name__ == '__main__':
    unittest.main()
