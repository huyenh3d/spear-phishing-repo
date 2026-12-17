"""Local, fixed test cases; all test domains use reserved suffixes or example.com."""
import json
import tempfile
import unittest
from pathlib import Path
from analyzer import Analyzer, distance

ROOT = Path(__file__).resolve().parents[1]


class TestAnalyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = Analyzer(ROOT / 'references.json')

    @classmethod
    def tearDownClass(cls):
        cls.a.close()

    def check(self, value, expected=None, status=None):
        result = self.a.analyze(value)
        codes = {s['code'] for s in result['signals']}
        if expected is not None:
            self.assertIn(expected, codes, result)
        if status is not None:
            self.assertEqual(result['status'], status, result)
        return result

    def test_exact_domain(self):
        result = self.check('https://modern.test/account', status='no_review_signal_detected')
        self.assertTrue(result['reference_match'])

    def test_known_subdomain(self):
        result = self.check('https://portal.example.com/help', status='no_review_signal_detected')
        self.assertEqual(result['registrable_domain'], 'example.com')
        self.assertEqual(result['subdomain'], 'portal')

    def test_unicode_mixed(self):
        result = self.check('https://s\u0430mple.test', 'visual_homograph', 'review_required')
        self.assertIn('mixed_script', {s['code'] for s in result['signals']})
        self.assertTrue(result['host_ascii'].startswith('xn--'))

    def test_greek_mixed(self):
        self.check('https://s\u03b1mple.test', 'mixed_script', 'review_required')

    def test_ascii_multichar(self):
        self.check('https://rnodern.test', 'visual_homograph', 'review_required')

    def test_omission(self):
        self.check('https://modrn.test', 'near_spelling', 'review_required')

    def test_insertion(self):
        self.check('https://moddern.test', 'near_spelling', 'review_required')

    def test_transposition(self):
        self.check('https://modren.test', 'near_spelling', 'review_required')

    def test_combination(self):
        self.check('https://modern-help.test', 'brand_combination', 'review_required')

    def test_tld(self):
        self.check('https://modern.example', 'different_suffix', 'review_required')

    def test_embedded_domain(self):
        self.check('https://modern.test.unrelated.test', 'protected_domain_in_subdomain', 'review_required')

    def test_unicode_legitimate_not_automatically_flagged(self):
        self.check('https://càphê.test', 'idn_punycode', 'no_review_signal_detected')

    def test_ip(self):
        self.check('https://192.0.2.1/help', 'ip_host', 'review_required')

    def test_userinfo_no_secret_output(self):
        result = self.check('https://demo:secret@unrelated.test/help', 'userinfo_present', 'review_required')
        self.assertEqual(result['host_ascii'], 'unrelated.test')
        self.assertNotIn('secret', json.dumps(result))

    def test_bad_port_no_secret_output(self):
        result = self.check('https://example.com:secret', status='invalid_input')
        self.assertNotIn('secret', json.dumps(result))

    def test_bad_url(self):
        self.check('https://exa mple.com', status='invalid_input')

    def test_non_http(self):
        self.check('file:///demo.txt', status='invalid_input')

    def test_unknown_suffix(self):
        self.check('https://unrelated.zzzunknownsuffix', 'unknown_registrable_domain', 'review_required')

    def test_psl(self):
        result = self.check('https://portal.example.co.uk')
        self.assertEqual(result['registrable_domain'], 'example.co.uk')
        self.assertEqual(result['public_suffix'], 'co.uk')

    def test_one_character_transpose(self):
        self.assertEqual(distance('modern', 'modren'), 1)

    def test_custom_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'references.json'
            path.write_text(json.dumps({'domains':[{'organization':'Custom','domain':'sample.test'}]}))
            a = Analyzer(path)
            try:
                self.assertTrue(a.analyze('sample.test')['reference_match'])
            finally:
                a.close()


if __name__ == '__main__':
    unittest.main()
