"""Inspect explicit HTTP subresource references without fetching or retaining URLs."""
from html.parser import HTMLParser
import http.client
import time


MAX_HTML_BYTES = 256 * 1024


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
        return skipped('Requires a complete HTTP 200 HTML document served over verified HTTPS.')
    if response.getheader('Content-Encoding', 'identity').strip().lower() not in ('', 'identity'):
        return skipped('Encoded content was not decoded.')
    expected = response.length
    if expected is not None and expected > MAX_HTML_BYTES:
        return skipped('HTML exceeded the 256 KiB review limit.')
    data = bytearray()
    deadline = time.monotonic() + 5
    try:
        while len(data) <= MAX_HTML_BYTES:
            if time.monotonic() >= deadline:
                return skipped('HTML reading exceeded the time budget.')
            part = response.read1(min(16384, MAX_HTML_BYTES + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        if len(data) > MAX_HTML_BYTES or (expected is not None and len(data) != expected):
            return skipped('HTML was oversized or incomplete.')
        if not data or b'\x00' in data:
            return skipped('Empty or unsupported HTML encoding.')
        parser = ResourceParser()
        parser.feed(data.decode('utf-8-sig'))
        parser.close()
    except (UnicodeError, ValueError, AssertionError, OSError, http.client.HTTPException):
        return skipped('The HTML document could not be completely read and parsed.')
    reason = f'{parser.count} explicit HTTP resource references in supported HTML attributes.'
    return ({'name': name, 'status': 'Finding' if parser.count else 'Pass', 'reason': reason},
            {'rule': 'http-resource-reference', 'value': 'present' if parser.count else 'absent', 'evidence': reason})
