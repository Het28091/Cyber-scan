import assert from 'node:assert/strict';
import {buildEvidenceReport} from '../secaudit/static/evidence-report.js';

const cases = [
    ['A01', 'foreign-record-access', 'denied', 'allowed'],
    ['A02', 'content-type-options', 'nosniff', 'missing-or-invalid'],
    ['A03', 'dependency-advisory', 'unaffected', 'affected'],
    ['A04', 'https-verification', 'verified', 'unverified'],
    ['A05', 'sql-binding', 'bound', 'interpolated-untrusted-input'],
    ['A06', 'design-control', 'implemented', 'missing'],
    ['A07', 'mfa-policy', 'enforced', 'disabled'],
    ['A08', 'artifact-signature', 'verified', 'invalid-signature-accepted'],
    ['A09', 'alert-delivery', 'delivered', 'undelivered'],
    ['A10', 'failure-rollback', 'rolled-back', 'partial-write'],
];

const asset = 'https://example.invalid/';
for (const [category, rule, good, bad] of cases) {
    for (const [value, expected] of [[good, 'Pass'], [bad, 'Finding']]) {
        const observations = [{rule, value, location: 'fixture.json', evidence: 'Reviewed fixture.'}];
        const report = buildEvidenceReport(asset, JSON.stringify({format: 'secaudit-evidence-v1', observations, findings: []}));
        const row = report.coverage.find(item => item.id === category);
        assert.equal(row.control_checks[0].status, expected);
        assert.equal(row.findings_count, expected === 'Pass' ? 0 : 1);
        assert.equal(report.coverage.filter(item => item.control_checks[0].status === 'Skipped').length, 9);
        if (expected === 'Finding') assert.equal(report.findings[0].category, category);
    }
}
const empty = buildEvidenceReport(asset);
assert.equal(empty.coverage.filter(row => row.control_checks[0].status === 'Skipped').length, 10);
