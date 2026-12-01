"""Real Chromium acceptance against the production loopback dashboard; no mocks."""
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

from playwright.sync_api import sync_playwright, expect
from secaudit import __version__

ROOT = Path(__file__).resolve().parents[1]


def verify_evidence_review(page, origin, artifacts):
    requests = []
    page.on('request', lambda request: requests.append((request.method, request.url)))
    page.goto(origin)
    page.get_by_role('link', name='Review evidence', exact=True).click()
    page.get_by_label('Application URL').fill('https://example.invalid/app?omit=sample#section')
    page.get_by_role('button', name='Run audit').click()
    coverage = page.locator('#evidence-coverage')
    expect(coverage.get_by_role('row')).to_have_count(10)
    expect(coverage.get_by_text('Insufficient evidence', exact=True)).to_have_count(10)
    expect(page.locator('#evidence-report-summary')).to_contain_text('https://example.invalid/app')
    expect(page.locator('#evidence-report-summary')).not_to_contain_text('omit=sample')

    page.get_by_text('Audit options', exact=True).click()
    upload = page.get_by_label('Evidence JSON')
    upload.set_input_files({'name': 'invalid.json', 'mimeType': 'application/json', 'buffer': b'{'})
    page.get_by_role('button', name='Run audit').click()
    expect(page.get_by_role('alert')).to_contain_text('valid JSON')
    expect(page.get_by_role('button', name='Download JSON report')).to_be_hidden()

    template = artifacts / 'evidence-template.json'
    with page.expect_download() as downloaded:
        page.get_by_role('button', name='Download evidence template').click()
    downloaded.value.save_as(template)
    upload.set_input_files(template)
    page.get_by_role('button', name='Run audit').click()
    expect(page.get_by_role('alert')).to_be_hidden()
    expect(coverage.get_by_text('Needs review', exact=True)).to_have_count(1)
    expect(coverage.get_by_text('Insufficient evidence', exact=True)).to_have_count(9)
    page.get_by_text('MEDIUM · Verbose errors enabled in the sample deployment', exact=True).click()
    expect(page.get_by_text('deploy/settings.json', exact=True)).to_be_visible()

    exported = artifacts / 'evidence-report.json'
    with page.expect_download() as downloaded:
        page.get_by_role('button', name='Download JSON report').click()
    downloaded.value.save_as(exported)
    result = json.loads(exported.read_text())
    assert result['asset'] == 'https://example.invalid/app'
    assert result['findings'][0]['category'] == 'A02'

    finding = {
        'rule': 'CONFIG-DEBUG',
        'severity': 'MEDIUM',
        'title': 'Native configuration observation',
        'asset': 'settings.json',
        'line': 7,
        'evidence': ['Fixture configuration summary', 'password = synthetic-private-marker'],
        'confidence': 'LOW',
        'remediation': 'Review the deployment settings.',
    }
    native_report = {
        'findings': [finding, dict(finding, rule='UNMAPPED-FIXTURE', title='Unmapped observation')],
    }
    upload.set_input_files({
        'name': 'run.json',
        'mimeType': 'application/json',
        'buffer': json.dumps(native_report).encode(),
    })
    page.get_by_role('button', name='Run audit').click()
    expect(page.locator('#evidence-report-summary')).to_contain_text('2 imported findings · 1 unmapped')
    expect(coverage.get_by_text('Needs review', exact=True)).to_have_count(1)
    page.get_by_text('MEDIUM · Unmapped observation', exact=True).click()
    expect(page.get_by_text('UNMAPPED-FIXTURE', exact=True)).to_be_visible()

    expect(page.get_by_text('[REDACTED]', exact=False).last).to_be_visible()
    with page.expect_download() as downloaded:
        page.get_by_role('button', name='Download JSON report').click()
    downloaded.value.save_as(exported)
    serialized = exported.read_text()
    assert 'synthetic-private-marker' not in serialized
    imported = json.loads(serialized)['findings'][0]
    assert imported['confidence'] == 'LOW'
    assert imported['evidence'] == ['Fixture configuration summary', '[REDACTED]']

    assert requests and all(
        method == 'GET' and url.startswith(origin + '/') for method, url in requests
    ), requests

    # Exercise the default URL form using a destination rejected before TCP.
    page.goto(origin)
    page.get_by_role('link', name='Run audit', exact=True).click()
    page.get_by_label('Application URL').fill('https://127.0.0.1/')
    page.get_by_role('button', name='Run audit').click()
    expect(page.locator('#audit-checks')).to_contain_text('outside the public IPv4 scope')
    expect(page.locator('#evidence-coverage').get_by_role('row')).to_have_count(10)


def main():
    subprocess.run(['node', 'tests/owasp-controls.mjs'], cwd=ROOT, check=True)
    artifacts = Path(os.environ.get('BROWSER_ARTIFACTS', 'artifacts/browser')).resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        juice_lab = os.environ.get('GITHUB_ACTIONS') == 'true' or os.environ.get('SECAUDIT_TEST_JUICE_SHOP') == '1'
        process = subprocess.Popen(
            [sys.executable, '-m', 'secaudit', 'dashboard', '--port', str(port), '--output', temp],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            env=dict(os.environ,SECAUDIT_EXPERIMENTAL_AI='1', SECAUDIT_JUICE_SHOP_LAB='1' if juice_lab else '0'))
        lines = queue.Queue()
        def read_startup():
            for _ in range(3):
                lines.put(process.stdout.readline())
        threading.Thread(target=read_startup, daemon=True).start()
        try:
            startup = [lines.get(timeout=20).strip() for _ in range(3)]
            assert startup[2].startswith('Session password: '), 'Dashboard startup failed'
            password = startup[2].split(': ', 1)[1]
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                context = browser.new_context(http_credentials={'username': 'operator', 'password': password},
                                              viewport={'width': 1440, 'height': 1000})
                page = context.new_page()
                def wait_job(predicate,timeout=30):
                    # Evaluate the async fetch explicitly. wait_for_function's
                    # predicate polling must not treat a Promise as readiness.
                    deadline=time.monotonic()+timeout
                    while time.monotonic()<deadline:
                        jobs=page.evaluate("async () => await (await fetch('/api/jobs')).json()")
                        for job in jobs:
                            if predicate(job):return job
                        time.sleep(.1)
                    raise AssertionError('Expected terminal job not observed: '+json.dumps(jobs))
                errors = []
                accessibility = []
                axe_script = Path(os.environ['AXE_SCRIPT']).read_text()
                def audit(label):
                    page.evaluate(axe_script)
                    result = page.evaluate("async () => await axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a','wcag2aa','wcag21aa']}})")
                    accessibility.append({'view': label, 'violations': result['violations'], 'incomplete': result['incomplete']})
                    (artifacts / 'accessibility.json').write_text(json.dumps(accessibility, indent=2))
                    # Gather every view before failing so the evidence is actionable.

                evidence_page = context.new_page()
                evidence_page.on('pageerror', lambda error: errors.append(str(error)))
                verify_evidence_review(evidence_page, f'http://127.0.0.1:{port}', artifacts)
                if juice_lab:
                    from integration.juice_shop_acceptance import verify
                    verify(evidence_page, f'http://127.0.0.1:{port}', artifacts)
                evidence_page.close()

                page.on('pageerror', lambda error: errors.append(str(error)))
                page.goto(f'http://127.0.0.1:{port}')
                expect(page.locator('#version')).to_have_text('v'+__version__)
                expect(page.locator('#recent-runs')).to_contain_text('No runs yet')
                page.locator('#new-scan').focus()
                page.keyboard.press('Enter')
                expect(page.get_by_role('dialog', name='Start with a defined scope.')).to_be_visible()
                audit('assessment-dialog')
                page.keyboard.press('Escape')
                expect(page.locator('#new-scan')).to_be_focused()
                page.locator('#new-scan').click()
                page.locator('#scan-preset').select_option('offline')
                page.locator('#scan-source').fill(str(ROOT/'demo/source'))
                page.get_by_label('Profile name',exact=True).fill('Owned offline fixture')
                page.get_by_role('button',name='Save as new',exact=True).click()
                expect(page.get_by_role('combobox',name='Saved profile',exact=True)).to_contain_text('revision 1')
                page.locator('#scan-source').fill(str(Path(temp)/'changed-draft'))
                page.locator('#scan-authorized').check()
                page.get_by_role('button',name='Load selected',exact=True).click()
                expect(page.locator('#scan-source')).to_have_value(str(ROOT/'demo/source'))
                expect(page.locator('#scan-authorized')).not_to_be_checked()
                page.get_by_role('button',name='Review configuration',exact=True).click()
                expect(page.locator('.configuration-summary')).to_contain_text('Mode: offline')
                expect(page.locator('#recent-runs')).to_contain_text('No runs yet')
                page.locator('#scan-authorized').check()
                # The browser must display malformed-upload errors without losing the form.
                page.locator('#scan-archive').set_input_files({'name': 'bad.zip', 'mimeType': 'application/zip', 'buffer': b'invalid'})
                page.locator('#submit-scan').click()
                expect(page.locator('#scan-error')).not_to_be_empty()
                expect(page.locator('#scan-dialog')).to_be_visible()
                archive = io.BytesIO()
                with zipfile.ZipFile(archive, 'w') as z:
                    z.writestr('app.py', 'eval(input())\n')
                page.locator('#scan-archive').set_input_files({'name': 'owned-fixture.zip', 'mimeType': 'application/zip', 'buffer': archive.getvalue()})
                page.locator('#submit-scan').click()
                expect(page.locator('#scan-dialog')).not_to_be_visible()
                expect(page.locator('#all-runs .run-name')).to_have_count(1, timeout=90000)
                expect(page.locator('#notice')).to_contain_text('completed', timeout=30000)
                page.locator('#all-runs .run-name').click()
                expect(page.locator('.finding-button').first).to_be_visible()
                page.locator('#finding-search').fill('no-such-rule-acceptance')
                expect(page.locator('#findings-list')).to_contain_text('No matching findings')
                page.locator('#finding-search').fill('')
                page.locator('.finding-button').first.click()
                expect(page.locator('#finding-dialog')).to_be_visible()
                expect(page.locator('#finding-detail')).to_contain_text('Remediation')
                expect(page.get_by_role('combobox',name='Review status',exact=True)).to_be_visible()
                page.get_by_role('combobox',name='Review status',exact=True).select_option('CONFIRMED')
                page.get_by_label('Rationale',exact=True).fill('Reviewed the owned eval fixture.')
                page.get_by_label('Remediation owner',exact=True).fill('Fixture maintainer')
                page.get_by_label('Due date (optional; overdue evaluated in UTC)',exact=True).fill('2026-10-14')
                page.get_by_label('Evidence or verification reference',exact=True).fill('Fixture app.py:1')
                page.get_by_role('button',name='Save review',exact=True).click()
                expect(page.locator('#finding-detail')).to_contain_text('Revision 1')
                expect(page.get_by_label('Remediation owner',exact=True)).to_have_value('Fixture maintainer')
                expect(page.get_by_label('Due date (optional; overdue evaluated in UTC)',exact=True)).to_have_value('2026-10-14')
                audit('finding-dialog')
                page.keyboard.press('Escape')
                page.locator('.nav[data-view="reports"]').click()
                page.get_by_role('button',name='Refresh report snapshots',exact=True).click()
                wait_job(lambda j:j['kind']=='report refresh' and j['status']=='COMPLETED')
                runs=page.evaluate("async () => await (await fetch('/api/runs')).json()")
                assert len(runs)==1, 'Refreshing reports must not create another assessment'
                snapshot=json.loads((Path(temp)/runs[0]['id']/'run.json').read_text())
                assert snapshot['report_snapshot']['includes_operator_reviews'], json.dumps({
                    'snapshot':snapshot['report_snapshot'],'review_database_exists':(Path(temp)/'reviews.sqlite3').exists(),
                    'jobs':page.evaluate("async () => await (await fetch('/api/jobs')).json()"),
                    'reviews':page.evaluate("async id => await (await fetch('/api/runs/'+id+'/reviews')).json()",runs[0]['id'])})
                assert '2026-10-14' in (Path(temp)/runs[0]['id']/'technical.md').read_text()
                for view in ('overview', 'assessments', 'findings', 'coverage', 'reports'):
                    page.locator(f'.nav[data-view="{view}"]').click()
                    expect(page.locator(f'#view-{view}')).to_be_visible()
                    audit(view)
                card = page.locator('.report-card').filter(has=page.get_by_role('heading', name='Normalized findings'))
                with page.expect_download() as downloaded:
                    card.locator('a').click()
                download = downloaded.value
                assert download.failure() is None, 'Browser download failed: '+str(download.failure())
                assert json.loads(Path(download.path()).read_text()), 'Empty findings download'
                page.screenshot(path=str(artifacts / 'desktop.png'), full_page=True)
                page.set_viewport_size({'width': 390, 'height': 844})
                page.locator('.nav[data-view="overview"]').click()
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Mobile horizontal overflow'
                audit('mobile-overview')
                page.screenshot(path=str(artifacts / 'mobile.png'), full_page=True)
                page.set_viewport_size({'width': 1440, 'height': 1000})
                page.locator('#new-scan').click()
                page.locator('#scan-archive').set_input_files([])
                page.locator('#scan-source').fill(str(Path(temp) / 'missing-source'))
                page.locator('#submit-scan').click()
                expect(page.locator('#scan-dialog')).not_to_be_visible()
                expect(page.locator('#jobs-list')).to_contain_text('Failed', timeout=30000)
                expect(page.locator('#jobs-list')).to_contain_text('blocked the scan')
                # Hold a real owned HTTP response so cancellation exercises a running worker.
                entered, release = threading.Event(), threading.Event()
                class SlowTarget(BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass
                    def do_HEAD(self):
                        self.send_response(200)
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                    def do_GET(self):
                        entered.set()
                        release.wait(30)
                        try:
                            self.do_HEAD()
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                target = ThreadingHTTPServer(('127.0.0.1', 0), SlowTarget)
                target.daemon_threads = True
                threading.Thread(target=target.serve_forever, daemon=True).start()
                try:
                    origin = f'http://127.0.0.1:{target.server_port}/'
                    page.locator('#new-scan').click()
                    page.locator('#scan-source').fill('')
                    page.locator('#scan-target').fill(origin)
                    page.get_by_role('combobox',name='Configuration editor',exact=True).select_option('json')
                    page.locator('#scan-scope').fill(json.dumps({
                        'authorization': 'Owned browser acceptance fixture', 'origins': [origin],
                        'exclusions': [], 'environment': 'local-lab', 'profiles': ['passive'],
                        'max_requests': 2, 'max_seconds': 60, 'allowed_ips': ['127.0.0.1']}))
                    page.locator('#submit-scan').click()
                    expect(page.locator('#scan-dialog')).not_to_be_visible()
                    assert entered.wait(20), 'Crawler never reached owned target'
                    page.locator('#refresh').click()
                    page.locator('#jobs-list button', has_text='Cancel').click()
                    wait_job(lambda j:j['status']=='CANCELLED')
                    expect(page.locator('#jobs-list button', has_text='Cancel')).to_have_count(0)
                finally:
                    release.set()
                    target.shutdown()
                    target.server_close()
                # Protocol fixture only: exercise the real dashboard/provider/report
                # path, but never label this real-model acceptance.
                class AIEndpoint(BaseHTTPRequestHandler):
                    def log_message(self,*args):pass
                    def do_GET(self):
                        self.send_response(200);self.end_headers()
                        self.wfile.write(b'{"models":[{"name":"dashboard-fixture"}]}')
                    def do_POST(self):
                        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                        metadata=json.loads(body['messages'][1]['content'])
                        if any(set(item)!={'id','rule','severity'} for item in metadata):
                            self.send_response(400);self.end_headers();return
                        self.send_response(200);self.end_headers()
                        self.wfile.write(json.dumps({'message':{'content':json.dumps({'suggestions':[{'id':metadata[0]['id'],'text':'Review the referenced deterministic finding.'}]})}}).encode())
                provider=ThreadingHTTPServer(('127.0.0.1',0),AIEndpoint)
                threading.Thread(target=provider.serve_forever,daemon=True).start()
                try:
                    page.locator('#new-scan').click()
                    page.locator('#scan-target').fill('')
                    page.locator('#scan-source').fill(str(ROOT/'demo/source'))
                    page.locator('#scan-preset').select_option('local-ai')
                    expect(page.locator('#ai-controls')).to_be_visible()
                    page.locator('#submit-scan').click()
                    expect(page.locator('#scan-dialog')).to_be_visible()
                    expect(page.locator('#ai-consent')).not_to_be_checked()
                    config={'enabled':True,'provider':'ollama','endpoint':f'http://127.0.0.1:{provider.server_port}',
                            'model':'dashboard-fixture','approved_ips':['127.0.0.1'],'failure_policy':'required'}
                    page.locator('#scan-ai').fill(json.dumps(config))
                    page.locator('#ai-consent').check()
                    page.locator('#scan-scanners').fill('{"shell":{}}')
                    page.locator('#submit-scan').click()
                    expect(page.locator('#scan-error')).not_to_be_empty()
                    page.locator('#scan-scanners').fill('{}')
                    audit('ai-configuration')
                    page.locator('#submit-scan').click()
                    expect(page.locator('#scan-dialog')).not_to_be_visible()
                    wait_job(lambda j:j['mode']=='local-ai' and j['status']=='COMPLETED',90)
                    rows=page.evaluate("async () => await (await fetch('/api/runs')).json()")
                    ai_run=next(row['id'] for row in rows if row['mode']=='local-ai')
                    saved=page.evaluate("async id => await (await fetch('/api/runs/'+id)).json()",ai_run)
                    assert saved['ai_usage']['verified']=='inference response validated'
                    assert saved['ai_suggestions']['suggestions']
                    assert 'ai-suggestions.json' in saved['available_reports']
                    page.locator('#new-scan').click()
                    config['model']='not-installed'
                    page.locator('#scan-ai').fill(json.dumps(config))
                    page.locator('#submit-scan').click()
                    wait_job(lambda j:j['mode']=='local-ai' and j['status']=='FAILED')
                finally:
                    provider.shutdown();provider.server_close()
                # Restart the real server against the same evidence directory.
                expected_runs=page.evaluate("async () => (await (await fetch('/api/runs')).json()).length")
                context.close()
                process.send_signal(signal.SIGINT);process.wait(timeout=10)
                process=subprocess.Popen(process.args,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                    text=True,env=dict(os.environ,SECAUDIT_EXPERIMENTAL_AI='1'))
                lines=queue.Queue()
                threading.Thread(target=read_startup,daemon=True).start()
                startup=[lines.get(timeout=20).strip() for _ in range(3)]
                assert startup[2].startswith('Session password: '), 'Dashboard restart failed'
                context=browser.new_context(http_credentials={'username':'operator','password':startup[2].split(': ',1)[1]})
                page=context.new_page();page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(f'http://127.0.0.1:{port}')
                expect(page.locator('#all-runs .run-name')).to_have_count(expected_runs)
                page.locator('#new-scan').click()
                expect(page.get_by_role('combobox',name='Saved profile',exact=True)).to_contain_text('Owned offline fixture')
                page.keyboard.press('Escape')
                page.locator('.nav[data-view="findings"]').click()
                page.locator('#finding-run').select_option(runs[0]['id'])
                page.locator('.finding-button').first.click()
                expect(page.locator('#finding-detail')).to_contain_text('Revision 1')
                expect(page.get_by_label('Remediation owner',exact=True)).to_have_value('Fixture maintainer')
                page.keyboard.press('Escape')
                page.locator('.nav[data-view="reports"]').click()
                page.get_by_role('combobox',name='Compare with assessment',exact=True).select_option(ai_run)
                page.get_by_role('button',name='Compare saved evidence',exact=True).click()
                expect(page.locator('#report-list')).to_contain_text('"same_context": false')
                page.get_by_role('button',name='Compare saved evidence',exact=True).focus()
                page.keyboard.press('Tab')
                expect(page.get_by_role('region',name='Saved evidence comparison',exact=True)).to_be_focused()
                audit('restarted-reports-and-comparison')
                failures = [{'view': a['view'], 'violations': a['violations']} for a in accessibility if a['violations']]
                assert not failures, json.dumps(failures)
                assert not errors, errors
                browser.close()
            result = {'status': 'passed', 'engine': 'Chromium', 'checks': ['local evidence review and JSON export', 'keyboard dialog','profile save/load and fresh consent','configuration preview', 'malformed ZIP recovery', 'real offline ZIP scan', 'finding search/detail','saved operator review with owner and due date','report refresh includes saved review', 'all navigation views', 'JSON download', 'mobile overflow', 'no uncaught JavaScript errors', 'failed worker diagnostic', 'running crawler cancellation','AI disclosure consent','invalid scanner configuration','AI protocol fixture through reports','missing model failure','dashboard restart persistence','incomparable-context comparison'], 'limitations': ['Not a full accessibility audit','AI protocol fixture is not real-model acceptance']}
            (artifacts / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps(result))
        finally:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == '__main__':
    main()
