"""Compare the dashboard export to an independent HEAD on a version-pinned local fixture."""
import http.client
import json
from pathlib import Path
import subprocess
import time

from playwright.sync_api import expect

IMAGE = 'bkimminich/juice-shop@sha256:8739101ade29358abb5469ee66ae78e582c97ed0a5543a4ad102e5fa5193526b'
URL = 'http://127.0.0.1:3000/'


def baseline():
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        client = http.client.HTTPConnection('127.0.0.1', 3000, timeout=2)
        try:
            client.request('HEAD', '/')
            response = client.getresponse()
            if response.status == 200 and response.getheader('Content-Type', '').lower().startswith('text/html'):
                return response.getheader('X-Content-Type-Options', '').strip().lower() == 'nosniff'
        except (OSError, http.client.HTTPException):
            pass
        finally:
            client.close()
        time.sleep(1)
    raise AssertionError('Juice Shop did not serve an HTML 200 response at the fixture URL.')


def verify(page, origin, artifacts):
    subprocess.run(['docker', 'pull', IMAGE], check=True)
    digest = subprocess.check_output(['docker', 'image', 'inspect', '--format',
                                      '{{index .RepoDigests 0}}', IMAGE], text=True).strip()
    container = subprocess.check_output(['docker', 'run', '-d', '-p', '127.0.0.1:3000:3000', digest], text=True).strip()
    try:
        nosniff = baseline()
        page.goto(origin + '/audit')
        page.get_by_label('Application URL').fill(URL)
        page.get_by_role('button', name='Run audit').click()
        expect(page.locator('#audit-checks')).to_contain_text('HTTP 200')
        with page.expect_download() as downloaded:
            page.get_by_role('button', name='Download JSON report').click()
        path = artifacts / 'juice-shop-report.json'
        downloaded.value.save_as(path)
        report = json.loads(path.read_text())
        assert report['asset'] == URL and report['evidence_format'] == 'none'
        expected = {f'A{i:02}': 'Skipped' for i in range(1, 11)}
        expected.update(A02='Pass' if nosniff else 'Finding', A04='Finding')
        actual = {row['id']: [check['status'] for check in row['control_checks']] for row in report['coverage']}
        assert actual == {key: [value] for key, value in expected.items()}, actual
        assert len(report['coverage']) == 10
        assert sorted(f['category'] for f in report['findings']) == sorted(k for k, v in expected.items() if v == 'Finding')
        assert all(f['location'] == URL and f['confidence'] == 'HIGH' and f['remediation'] for f in report['findings'])
        fixture = Path(__file__).resolve().parents[1] / 'demo/reports/juice-shop-v20.2.0-source-review.json'
        page.get_by_text('Audit options', exact=True).click()
        page.get_by_label('Evidence JSON').set_input_files(fixture)
        page.get_by_role('button', name='Run audit').click()
        expect(page.locator('#audit-checks')).to_contain_text('Input passed format validation.')
        with page.expect_download() as downloaded:
            page.get_by_role('button', name='Download JSON report').click()
        combined_path = artifacts / 'juice-shop-combined-report.json'
        downloaded.value.save_as(combined_path)
        combined = json.loads(combined_path.read_text())
        source = json.loads(fixture.read_text())['findings']
        imported = [f for f in combined['findings'] if f['provenance'] == 'Assessor-supplied finding']
        assert len(imported) == len(source) == 7
        for finding, original in zip(imported, source):
            for field in ('category', 'location', 'severity', 'confidence', 'title', 'remediation'):
                assert finding[field] == original[field], field
        direct = [f for f in combined['findings'] if f['provenance'] == 'Direct URL observation']
        assert direct == report['findings']
        assert len(combined['findings']) == len(source) + len(direct)
        assert combined['asset'] == URL and len(combined['coverage']) == 10
        for row in combined['coverage']:
            assert row['findings_count'] == sum(f['category'] == row['id'] for f in combined['findings'])
        print('JUICE_SHOP_COMBINED ' + json.dumps({'imported': len(imported), 'direct': len(direct),
              'total': len(combined['findings'])}), flush=True)
        summary = dict(image=digest, status=200, nosniff=nosniff, categories=expected, findings=len(report['findings']))
        (artifacts / 'juice-shop-baseline.json').write_text(json.dumps(summary, indent=2))
        print('JUICE_SHOP_BASELINE ' + json.dumps(summary), flush=True)
    finally:
        subprocess.run(['docker', 'rm', '-f', container], check=True)
