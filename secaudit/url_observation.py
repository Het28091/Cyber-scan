"""Collect one anonymous HTTP HEAD response without following redirects."""
import http.client
import ipaddress
import os
import socket
import ssl
from urllib.parse import urlsplit

from .network import PinnedHTTP
from .security import PolicyError, canonical


def observe(url):
    def outcome(status, reason):
        return {'name': 'Public URL observation', 'status': status, 'reason': reason}

    if not isinstance(url, str) or len(url) > 2048:
        raise PolicyError('Enter an HTTP or HTTPS URL up to 2048 characters.')
    _, _, host, port = canonical(url)
    parsed = urlsplit(url)
    secure = parsed.scheme == 'https'
    local_lab = os.environ.get('SECAUDIT_JUICE_SHOP_LAB') == '1' and url == 'http://127.0.0.1:3000/'
    if not local_lab and port != (443 if secure else 80):
        return outcome('Skipped', 'This check supports the standard HTTP and HTTPS ports.')
    if parsed.query or parsed.fragment:
        raise PolicyError('The observation endpoint accepts only a hostname and path.')
    try:
        # Restrict this first collector to public IPv4. Pin the result used by TLS/TCP.
        addresses = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        ips = [ipaddress.IPv4Address(answer[4][0]) for answer in addresses]
        if not ips or (not local_lab and any(not ip.is_global or ip.is_multicast for ip in ips)):
            return outcome('Skipped', 'The destination is outside the public IPv4 scope.')
        conn = PinnedHTTP(host, port, str(ips[0]), 5, secure)
        try:
            conn.request('HEAD', parsed.path or '/', headers={'User-Agent': 'SecAudit'})
            response = conn.getresponse()
            status = response.status
            nosniff = response.getheader('X-Content-Type-Options', '').strip().lower() == 'nosniff'
            content_type = response.getheader('Content-Type', '').split(';')[0].strip().lower()
        finally:
            conn.close()
    except ssl.SSLCertVerificationError:
        return {**outcome('Error', 'TLS certificate verification failed.'), 'observations': [
            {'rule': 'https-verification', 'value': 'unverified', 'evidence': 'Certificate verification failed.'}]}
    except socket.gaierror:
        return outcome('Error', 'The hostname could not be resolved to IPv4.')
    except (OSError, http.client.HTTPException, UnicodeError):
        return outcome('Error', 'The connection timed out or the HTTP exchange failed.')
    message = f'Anonymous HEAD returned HTTP {status}.'
    if secure:
        message += ' TLS chain and hostname verification succeeded.'
    if 300 <= status < 400:
        message += ' No redirect destination was contacted.'
    observations = [{'rule': 'https-verification', 'value': 'verified' if secure else 'unverified',
                     'evidence': 'Certificate and hostname verified.' if secure else 'Plain HTTP was used.'}]
    if 200 <= status < 300 and content_type in {'text/html', 'application/xhtml+xml'}:
        observations.append({'rule': 'content-type-options', 'value': 'nosniff' if nosniff else 'missing-or-invalid',
                             'evidence': 'Document response has nosniff.' if nosniff else 'Document response lacks a valid nosniff header.'})
    return {**outcome('Observed', message), 'observations': observations}
