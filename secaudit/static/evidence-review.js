import {buildEvidenceReport, controlGuide, maxEvidenceBytes} from './evidence-report.js';

const byId = id => document.getElementById(id);
const form = byId('evidence-form');
const errorMessage = byId('evidence-error');
const reportPanel = byId('evidence-report');
const submit = byId('build-evidence-report');
let report;
const webEnabled = byId('web-enabled');
if (location.pathname !== '/evidence-review') {
    byId('web-option').hidden = false;
    webEnabled.checked = true;
    byId('evidence-title').textContent = 'Application audit';
    byId('network-description').textContent = 'Anonymous HTTPS GET or HTTP HEAD checks follow up to three same-host redirects on approved ports. Queries and fragments are excluded. Turn off the web check under Audit options for offline review.';
}

async function observeUrl(url) {
    try {
        const bootstrap = await fetch('/api/bootstrap');
        if (!bootstrap.ok) throw new Error();
        const {csrf} = await bootstrap.json();
        const address = new URL(url);
        address.search = '';
        address.hash = '';
        const response = await fetch('/api/url-observation', {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
            body: JSON.stringify({url: address.href}),
        });
        if (!response.ok) throw new Error();
        return await response.json();
    } catch {
        return {name: 'Public URL observation', status: 'Error', reason: 'The local service could not complete the request. Local evidence review is available.'};
    }
}

function element(tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    return node;
}

function downloadJson(filename, value) {
    const content = JSON.stringify(value, null, 2) + '\n';
    const url = URL.createObjectURL(new Blob([content], {type: 'application/json'}));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    // Leave time for the browser to start the download.
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderReport(result) {
    byId('audit-checks').textContent = result.checks.map(check =>
        check.name + ' — ' + check.status + '. ' + check.reason).join(' ');
    byId('evidence-report-summary').textContent = [
        result.asset,
        result.findings.some(f => f.provenance.endsWith('observation')) ? `${result.findings.length} findings` : `${result.findings.length} imported findings`,
        `${result.unmapped_findings_count} unmapped`,
    ].join(' · ');
    byId('evidence-coverage').replaceChildren(...result.coverage.map(category => {
        const row = document.createElement('tr');
        const title = element('th', category.id + ' · ' + category.name);
        title.scope = 'row';
        const checkCell = element('td', category.control_checks.map(check => check.name + ' — ' + check.status + '. ' + check.reason).join(' '));
        row.append(title, element('td', category.status), element('td', category.findings_count),
            checkCell);
        return row;
    }));
    const findings = byId('evidence-findings');
    if (!result.findings.length) {
        findings.replaceChildren(element('p', 'No findings supplied.'));
        return;
    }
    findings.replaceChildren(...result.findings.map(finding => {
        const details = document.createElement('details');
        const summary = element('summary', `${finding.severity} · ${finding.title}`);
        const body = document.createElement('dl');
        const fields = [
            ['Confidence supplied by source', finding.confidence],
            ['Provenance', finding.provenance],
            ['Category', finding.category ?? 'Unmapped'],
            ['Location', finding.location],
            ['Evidence', finding.evidence.join('\n') || 'No evidence text supplied.'],
            ['Recommended fix', finding.remediation],
        ];
        if (finding.rule) {
            fields.unshift(['Original rule', finding.rule]);
        }
        for (const [label, value] of fields) {
            body.append(element('dt', label), element('dd', value));
        }
        details.append(summary, body);
        return details;
    }));
}

form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled) {
        return;
    }
    const url = byId('evidence-asset').value;
    const file = byId('evidence-input').files[0];
    report = null;
    reportPanel.hidden = true;
    errorMessage.hidden = true;
    submit.disabled = true;
    try {
        if (file && file.size > maxEvidenceBytes) {
            throw new Error('Choose a JSON file no larger than 2 MiB.');
        }
        const evidence = file ? await file.text() : null;
        report = buildEvidenceReport(url, evidence);
        if (webEnabled.checked) {
            report = buildEvidenceReport(url, evidence, await observeUrl(url));
        }
        renderReport(report);
        reportPanel.hidden = false;
        byId('evidence-report-title').focus();
    } catch (error) {
        errorMessage.textContent = error.message;
        errorMessage.hidden = false;
    } finally {
        submit.disabled = false;
    }
});

byId('download-template').addEventListener('click', () => {
    downloadJson('secaudit-evidence-template.json', {
        format: 'secaudit-evidence-v1',
        observation_guide: controlGuide,
        observations: [],
        findings: [{
            category: 'A02',
            severity: 'MEDIUM',
            title: 'Verbose errors enabled in the sample deployment',
            location: 'deploy/settings.json',
            evidence: 'Synthetic example. A review of the sample configuration found verbose errors enabled.',
            remediation: 'Disable verbose errors in the deployed configuration and verify logs still capture the diagnostic details.',
        }],
    });
});

byId('download-evidence-report').addEventListener('click', () => {
    if (report) {
        downloadJson('secaudit-evidence-report.json', report);
    }
});
