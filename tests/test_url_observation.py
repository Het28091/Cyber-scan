import json
import socket
import ssl
import unittest
from unittest.mock import patch

from secaudit.url_observation import observe, response_checks


class UrlObservationTests(unittest.TestCase):
    def test_header_checks_omit_values_and_count_each_cookie(self):
        results = response_checks([
            ('Set-Cookie', 'sid=private-fixture; Secure; HttpOnly; SameSite=Lax'),
            ('set-cookie', 'state=another-fixture; SameSite=invalid'),
            ('Strict-Transport-Security', 'max-age=100'),
        ], True)
        self.assertEqual([check['status'] for check in results], ['Review', 'Review', 'Review', 'Pass'])
        self.assertTrue(all('1 of 2' in check['reason'] for check in results[:3]))
        self.assertNotIn('fixture', json.dumps(results))
        self.assertTrue(all(check['status'] == 'Skipped' for check in response_checks([], False)))

    @patch('secaudit.url_observation._observe_once')
    def test_redirect_boundaries(self, request):
        for location in ('https://other.example/', 'https://sub.app.example/', 'http://app.example/',
                         'https://app.example:8000/', '/path?token=fixture', '/start'):
            with self.subTest(location=location):
                request.reset_mock()
                request.return_value = dict(status='Observed', reason='HTTP 302.', _redirect=location)
                result = observe('https://app.example/start')
                request.assert_called_once_with('https://app.example/start')
                self.assertNotIn('fixture', json.dumps(result))
                self.assertNotIn('_redirect', result)

    @patch('secaudit.url_observation._observe_once')
    def test_upgrade_and_relative_redirect(self, request):
        request.side_effect = [
            dict(status='Observed', reason='HTTP 301.', _redirect='https://app.example/'),
            dict(status='Observed', reason='HTTP 302.', _redirect='/home'),
            dict(status='Observed', reason='HTTP 200.'),
        ]
        result = observe('http://app.example/')
        self.assertEqual(result['observed_url'], 'https://app.example/home')
        self.assertEqual(result['reason'], 'HTTP 200.')
        self.assertEqual(len(result['header_checks']), 2)

    @patch('secaudit.url_observation._observe_once')
    def test_redirect_budget(self, request):
        request.side_effect = [dict(status='Observed', reason='HTTP 302.', _redirect=f'/{n}') for n in range(4)]
        result = observe('https://app.example/start')
        self.assertEqual(request.call_count, 4)
        self.assertIn('budget exhausted', result['reason'])

    def answers(self, *ips):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 443)) for ip in ips]

    @patch('secaudit.url_observation.PinnedHTTP')
    @patch('secaudit.url_observation.socket.getaddrinfo')
    def test_redirect_is_recorded_without_a_second_connection(self, lookup, transport):
        lookup.return_value = self.answers('93.184.216.34')
        connection = transport.return_value
        connection.getresponse.return_value.status = 302
        result = observe('https://app.example/account')
        transport.assert_called_once_with('app.example', 443, '93.184.216.34', 5, True)
        connection.request.assert_called_once_with('HEAD', '/account', headers={'User-Agent': 'SecAudit'})
        connection.getresponse.return_value.read.assert_not_called()
        self.assertEqual(result['status'], 'Observed')
        self.assertIn('302', result['reason'])
        connection.close.assert_called_once()

    @patch('secaudit.url_observation.PinnedHTTP')
    @patch('secaudit.url_observation.socket.getaddrinfo')
    def test_mixed_public_private_dns_is_skipped(self, lookup, transport):
        lookup.return_value = self.answers('93.184.216.34', '127.0.0.1')
        self.assertEqual(observe('https://app.example/')['status'], 'Skipped')
        transport.assert_not_called()

    @patch('secaudit.url_observation.PinnedHTTP')
    @patch('secaudit.url_observation.socket.getaddrinfo')
    def test_failed_certificate_is_visible(self, lookup, transport):
        lookup.return_value = self.answers('93.184.216.34')
        transport.return_value.request.side_effect = ssl.SSLCertVerificationError()
        result = observe('https://app.example/')
        self.assertEqual(result['status'], 'Error')
        self.assertIn('certificate', result['reason'])
