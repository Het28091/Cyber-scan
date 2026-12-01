"""Inspect explicit HTTP subresource references without fetching or retaining URLs."""
from html.parser import HTMLParser
import codecs
import http.client
import os
import zlib
import time


DEFAULT_HTML_MIB = 8
CHUNK = 32 * 1024


class ResourceParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.count = 0

    def handle_starttag(self, tag, attrs):
        # Browsers use the first occurrence of a duplicate HTML attribute.
        fields = dict(reversed(attrs))
        if tag == 'link' and 'stylesheet' in (fields.get('rel') or '').lower().split():
            value = fields.get('href')
        elif tag in {'script', 'img', 'iframe', 'audio', 'video', 'source'}:
            value = fields.get('src')
        else:
            return
        if value and value.strip().lower().startswith('http://'):
            self.count += 1


def inspect_html(response, eligible):
    name = 'Explicit HTTP resource references'
    def skipped(reason):
        return {'name': name, 'status': 'Skipped', 'reason': reason}, None

    if not eligible:
        return skipped('Requires an HTTP 200 HTML document served over verified HTTPS.')
    encoding = response.getheader('Content-Encoding', 'identity').strip().lower()
    if encoding not in ('', 'identity', 'gzip', 'x-gzip'):
        return skipped('Unsupported HTTP content encoding.')
    try:
        mib = int(os.environ.get('SECAUDIT_HTML_MIB', DEFAULT_HTML_MIB))
        if not 1 <= mib <= 64:
            raise ValueError
    except ValueError:
        return skipped('SECAUDIT_HTML_MIB must be a whole number from 1 to 64.')

    budget = mib * 1024 * 1024
    expected = response.length
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding in ('gzip', 'x-gzip') else None
    decoder = codecs.getincrementaldecoder('utf-8-sig')(errors='surrogateescape')
    parser = ResourceParser()
    seen = wire = 0
    deadline = time.monotonic() + 15
    stop = ''
    try:
        while not stop:
            if time.monotonic() >= deadline:
                stop = 'Time budget reached.'
                break
            packet = response.read1(min(CHUNK, budget + 1 - wire))
            if not packet:
                if expected is not None and wire != expected or inflater and not inflater.eof:
                    stop = 'Transfer ended before the document was complete.'
                elif not seen:
                    stop = 'Empty document.'
                elif decoder.decode(b'', final=True):
                    stop = 'Incomplete UTF-8 sequence.'
                else:
                    parser.close()
                break
            wire += len(packet)
            while packet:
                part = inflater.decompress(packet, CHUNK) if inflater else packet
                packet = inflater.unconsumed_tail if inflater else b''
                remaining = budget - seen
                text = decoder.decode(part[:remaining])
                # Preserve complete tags preceding invalid bytes, even within a chunk.
                invalid = next((i for i, c in enumerate(text) if c == '\x00' or 0xdc80 <= ord(c) <= 0xdcff), None)
                parser.feed(text[:invalid])
                seen += len(part[:remaining])
                if invalid is not None:
                    stop = 'Unsupported text encoding encountered.'
                elif len(part) > remaining or wire > budget:
                    stop = 'Byte budget reached.'
                elif len(parser.rawdata) > 256 * 1024:
                    stop = 'HTML token exceeds parser buffering limit.'
                elif inflater and inflater.unused_data:
                    stop = 'Additional compressed member or trailing data.'
                elif time.monotonic() >= deadline:
                    stop = 'Time budget reached.'
                if stop:
                    break
    except (UnicodeError, ValueError, AssertionError, OSError, http.client.HTTPException, zlib.error):
        stop = 'Read, decompression or parsing interrupted.'

    reason = f'{parser.count} explicit HTTP resource references in supported HTML attributes. '
    reason += (f'Partial inspection. {stop}' if stop else 'Complete inspection.')
    status = 'Finding' if parser.count else 'Partial' if stop else 'Pass'
    check = dict(name=name, status=status, reason=reason, complete=not stop,
                 decoded_bytes_processed=seen, wire_bytes_read=wire, byte_budget=budget)
    if stop and not parser.count:
        return check, None
    return check, {'rule': 'http-resource-reference', 'value': 'present' if parser.count else 'absent', 'evidence': reason}
