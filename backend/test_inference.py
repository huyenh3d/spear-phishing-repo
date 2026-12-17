import asyncio
import unittest
from main_bamibert import app, lifespan, health, predict, EmailPayload
from preprocess import serialize

class PreprocessingTests(unittest.TestCase):
    def test_serialization_with_normalized_urls(self):
        email = EmailPayload.model_validate({
            'sender': {'name': '  Team  ', 'email': 'sender@example.com'},
            'recipients': {'to': ['a@example.com', 'b@example.com']},
            'subject': 'Visit https://example.com/path',
            'body': 'Contact a@example.com at example.test',
            'urls': [{'href': 'https://example.com/path?q=1', 'text': 'Open'}]})
        self.assertEqual(serialize(email.features()),
            '[FROM_NAME] Team [SENDER_EMAIL] sender@example.com '
            '[TO] a@example.com b@example.com [SUBJECT] Visit [URL] '
            '[URLS] https://example.com [ATTACHMENTS] [EMPTY] '
            '[BODY] Contact [EMAIL] at [DOMAIN]')
        self.assertEqual(set(email.features()),
                         {'from_name', 'sender_email', 'to', 'subject', 'body', 'urls', 'attachments'})

    def test_url_deduplication_preserves_order_and_original_payload(self):
        urls = ['HTTPS://Links1.Cloudflare.com/s/c/one?x=1#part',
                'https://links1.cloudflare.com/s/c/two',
                'https://www.google.com/maps/search/address',
                'https://links1.cloudflare.com/another',
                'http://links1.cloudflare.com/path',
                'https://other.cloudflare.com/path',
                'mailto:test@example.com', 'not a url', 'https://[broken']
        email = EmailPayload(urls=[{'href': url} for url in urls])
        self.assertEqual(email.features()['urls'],
                         'https://links1.cloudflare.com https://www.google.com '
                         'http://links1.cloudflare.com https://other.cloudflare.com')
        self.assertEqual([link.href for link in email.urls], urls)

    def test_empty_urls(self):
        self.assertIn('[URLS] [EMPTY]', serialize(EmailPayload().features()))

    def test_domain_urls_are_available_without_changing_model_features(self):
        email = EmailPayload.model_validate({
            'urls': [{'href': 'https://Login.Example.com/path',
                      'domain_url': 'login.example.com'}]})
        self.assertEqual(email.domain_urls(), ['login.example.com'])
        self.assertEqual(set(email.features()),
                         {'from_name', 'sender_email', 'to', 'subject', 'body', 'urls', 'attachments'})

async def smoke():
    async with lifespan(app):
        assert health()['loaded']
        for body in ['Meeting notes for our team discussion.', 'word ' * 3000]:
            result = predict(EmailPayload(subject='Meeting', body=body))
            assert set(result['class_scores']) == {'legit', 'phishing', 'spear_phishing'}
            assert abs(sum(result['class_scores'].values()) - 1) < 1e-5
            assert result['model_label'] == max(result['class_scores'], key=result['class_scores'].get)
            assert 0 <= result['risk_score'] <= 100
            print(result)
        print('MODEL LOAD / PREDICTION / LONG INPUT: PASS')

if __name__ == '__main__':
    import sys
    if '--smoke' in sys.argv:
        asyncio.run(smoke())
    else:
        unittest.main()
