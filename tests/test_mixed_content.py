import gzip
import io
import json
import unittest
from unittest.mock import Mock, patch

from secaudit.mixed_content import inspect_html, CHUNK


class MixedContentTests(unittest.TestCase):
    def inspect(self, html, *, length=None, encoding='identity', eligible=True):
        source = io.BytesIO(html)
        response = Mock(length=len(html) if length is None else length)
        response.getheader.return_value = encoding
        response.read1.side_effect = source.read1
        result = inspect_html(response, eligible)
        return result, response

    def test_unsafe_resources_are_counted_without_retaining_urls(self):
        html = b'<script src="http://example.invalid/private"></script><link rel="stylesheet" href="HTTP://example.invalid/style">'
        (check, observation), _ = self.inspect(html)
        self.assertEqual(check['status'], 'Finding')
        self.assertTrue(check['reason'].startswith('2 explicit'))
        self.assertEqual(observation['value'], 'present')
        self.assertNotIn('example.invalid', json.dumps([check, observation]))

    def test_clean_and_navigation_only(self):
        (check, observation), _ = self.inspect(b'<img src="/ok"><a href="http://example.invalid">link</a>')
        self.assertEqual(check['status'], 'Pass')
        self.assertEqual(observation['value'], 'absent')

    def test_large_gzip_and_plain_document(self):
        raw = b' ' * (CHUNK * 12 - 5) + b'<img src="http://example.invalid/">'
        for data, encoding in [(raw, 'identity'), (gzip.compress(raw), 'gzip')]:
            (check, observation), _ = self.inspect(data, encoding=encoding)
            self.assertTrue(check['complete'])
            self.assertEqual(check['decoded_bytes_processed'], len(raw))
            self.assertEqual(observation['value'], 'present')

    @patch.dict('os.environ', {'SECAUDIT_HTML_MIB': '1'})
    def test_budget_preserves_findings_and_prevents_false_pass(self):
        for prefix in (b'<img src="http://example.invalid/">', b''):
            raw = prefix + b' ' * (1024 * 1024 + 10)
            for data, encoding in [(raw, 'identity'), (gzip.compress(raw), 'gzip')]:
                (check, evidence), _ = self.inspect(data, encoding=encoding)
                self.assertFalse(check['complete'])
                self.assertEqual(check['decoded_bytes_processed'], 1024 * 1024)
                self.assertEqual(check['status'], 'Finding' if prefix else 'Partial')
                self.assertEqual(bool(evidence), bool(prefix))

    def test_interrupted_or_invalid_document(self):
        raw = b'<script src="http://example.invalid/"></script>'
        for data, options in [(raw, {'length': 999}), (gzip.compress(raw)[:-4], {'encoding': 'gzip'}),
                              (raw + bytes([255]), {})]:
            (check, observation), _ = self.inspect(data, **options)
            self.assertEqual(check['status'], 'Finding')
            self.assertFalse(check['complete'])
            self.assertEqual(observation['value'], 'present')

    def test_unsupported_skips_without_reading(self):
        for options in [{'encoding': 'unknown'}, {'eligible': False}]:
            (check, observation), response = self.inspect(b'x', **options)
            self.assertEqual(check['status'], 'Skipped')
            self.assertIsNone(observation)
            response.read1.assert_not_called()
