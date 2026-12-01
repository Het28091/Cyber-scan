import io
import json
import unittest
from unittest.mock import Mock

from secaudit.mixed_content import inspect_html, MAX_HTML_BYTES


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

    def test_unsupported_and_incomplete_input_is_not_a_pass(self):
        for html, options in [
            (b'x', {'length': MAX_HTML_BYTES + 1}), (b'x', {'encoding': 'gzip'}),
            (b'x', {'eligible': False}), (b'x', {'length': 3}), (b'\xff', {}),
        ]:
            with self.subTest(options=options):
                (check, observation), response = self.inspect(html, **options)
                self.assertEqual(check['status'], 'Skipped')
                self.assertIsNone(observation)
                if options.get('length') == MAX_HTML_BYTES + 1 or 'encoding' in options or 'eligible' in options:
                    response.read1.assert_not_called()
