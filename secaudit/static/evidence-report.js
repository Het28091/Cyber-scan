const OWASP_CATEGORIES = [
    ['A01', 'Broken Access Control', 'Supply an access policy or a reviewed role and ownership matrix.'],
    ['A02', 'Security Misconfiguration', 'Supply reviewed application or deployment configuration.'],
    ['A03', 'Software Supply Chain Failures', 'Supply a dependency inventory and reviewed advisory or build provenance findings.'],
    ['A04', 'Cryptographic Failures', 'Supply reviewed transport, storage, or key management settings.'],
    ['A05', 'Injection', 'Supply a reviewed source finding with the affected input and code location.'],
    ['A06', 'Insecure Design', 'Supply a threat model or documented design review.'],
    ['A07', 'Authentication Failures', 'Supply reviewed authentication and session control evidence.'],
    ['A08', 'Software or Data Integrity Failures', 'Supply reviewed artifact verification or data integrity controls.'],
    ['A09', 'Security Logging and Alerting Failures', 'Supply redacted logging, alerting, or alert delivery evidence.'],
    ['A10', 'Mishandling of Exceptional Conditions', 'Supply reviewed error handling code or failure-path test results.'],
];

// Each rule checks one documented observation. A passing observation covers only that control.
const controls = [
    ['A01', 'foreign-record-access', 'Cross-owner record request', 'denied', 'allowed', 'Enforce ownership checks on the affected record.'],
    ['A02', 'content-type-options', 'X-Content-Type-Options header', 'nosniff', 'missing-or-invalid', 'Return X-Content-Type-Options: nosniff on the document response.'],
    ['A03', 'dependency-advisory', 'Reviewed package and advisory match', 'unaffected', 'affected', 'Update the affected package to a reviewed fixed version.'],
    ['A04', 'https-verification', 'Verified HTTPS connection', 'verified', 'unverified', 'Use HTTPS with a trusted certificate valid for the hostname.'],
    ['A05', 'sql-binding', 'Reviewed query parameter handling', 'bound', 'interpolated-untrusted-input', 'Bind untrusted input as query parameters.'],
    ['A06', 'design-control', 'Required safeguard in reviewed threat scenario', 'implemented', 'missing', 'Implement and verify the safeguard required by the threat model.'],
    ['A07', 'mfa-policy', 'MFA on a privileged account requiring it', 'enforced', 'disabled', 'Enforce the required MFA policy on this account.'],
    ['A08', 'artifact-signature', 'Release signature verification', 'verified', 'invalid-signature-accepted', 'Reject artifacts that fail signature verification.'],
    ['A09', 'alert-delivery', 'Delivery of an expected test alert', 'delivered', 'undelivered', 'Repair the alert route and verify delivery.'],
    ['A10', 'failure-rollback', 'Rollback after a failed transaction', 'rolled-back', 'partial-write', 'Restore transaction atomicity and repeat the failure-path test.'],
];
controls.push(['A04', 'http-resource-reference', 'Explicit HTTP resource references', 'absent', 'present',
    'Serve embedded resources over HTTPS and update their references in the page.']);
export const controlGuide = controls.map(([category, rule, name, pass, fail]) =>
    ({category, rule, name, pass, fail}));

function evaluateControls(observations, provenance) {
    if (!Array.isArray(observations) || observations.length > 500) {
        throw new Error('Supply an array of up to 500 control observations.');
    }
    return observations.map((record, index) => {
        const control = controls.find(([, rule]) => rule === record?.rule);
        if (!control) throw new Error('Unknown rule in observation ' + (index + 1));
        const [category, rule, name, pass, fail, remediation] = control;
        if (![pass, fail].includes(record.value)) throw new Error('Unexpected observation value for ' + rule);
        return {category, rule, name, status: record.value === pass ? 'Pass' : 'Finding',
            reason: textField(record.evidence, 'evidence', index + 1),
            location: textField(record.location, 'location', index + 1),
            provenance, observed: record.value, remediation};
    });
}

const categoryIds = new Set(OWASP_CATEGORIES.map(([id]) => id));
const nativeCategories = new Map([
    ['ROLE-STATUS', 'A01'],
    ['ROLE-RESPONSE', 'A01'],
    ['CONFIG-DEBUG', 'A02'],
    ['CORS-CREDENTIALS', 'A02'],
    ['CONFIG-TLS', 'A04'],
    ['HTTP-HSTS', 'A04'],
    ['PY-SQL-DYNAMIC', 'A05'],
    ['PY-SHELL', 'A05'],
]);
const severities = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const maxFindings = 500;
const maxFieldLength = 8192;
export const maxEvidenceBytes = 2 * 1024 * 1024;

function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Withhold the entire field so quoted values and multiline headers cannot survive partially.
const sensitiveText = [
    /\b(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|(?:access[_-]?|refresh[_-]?)?token|authorization|cookie|set-cookie)["']?\s*[:=]/i,
    /\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_.=-]{6,}/i,
    /-----BEGIN [ A-Z]*PRIVATE KEY-----/,
    /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/,
    /https?:\/\/[^\s/]+@/i,
];

function safeText(value) {
    if (sensitiveText.some(pattern => pattern.test(value))) {
        return '[REDACTED]';
    }
    return value.replace(/(https?:\/\/[^\s?#]+)[?#][^\s]*/gi, '$1');
}

function textField(value, field, row) {
    if (typeof value !== 'string' || !value.trim() || value.length > maxFieldLength) {
        throw new Error(`Finding ${row}: ${field} must contain 1–${maxFieldLength} characters of text.`);
    }
    return safeText(value.trim());
}

export function assetLabel(value) {
    const input = value.trim();
    if (!/^https?:\/\//i.test(input) || input.length > 2048) {
        throw new Error('Enter a complete HTTP or HTTPS URL up to 2,048 characters long.');
    }
    let asset;
    try {
        asset = new URL(input);
    } catch {
        throw new Error('Enter a valid HTTP or HTTPS URL.');
    }
    if (asset.username || asset.password) {
        throw new Error('Remove the username and password from the asset URL.');
    }
    let path;
    try {
        path = decodeURIComponent(asset.pathname);
    } catch {
        return asset.origin + '/[REDACTED]';
    }
    return asset.origin + (safeText(path) === '[REDACTED]' ? '/[REDACTED]' : asset.pathname);
}

function normalizeFinding(record, row, native) {
    if (!isObject(record)) {
        throw new Error(`Finding ${row} must be a JSON object.`);
    }
    const rule = native ? textField(record.rule, 'rule', row) : null;
    const category = native ? nativeCategories.get(rule) ?? null : record.category;
    if (!native && !categoryIds.has(category)) {
        throw new Error(`Finding ${row}: category must be an OWASP identifier from A01 to A10.`);
    }
    const severity = textField(record.severity, 'severity', row).toUpperCase();
    if (!severities.has(severity)) {
        throw new Error(`Finding ${row}: severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO.`);
    }
    let location = textField(native ? record.asset : record.location, 'location', row);
    if (native && Number.isSafeInteger(record.line) && record.line > 0) {
        location += ':' + record.line;
    }
    const evidence = native ? record.evidence : [record.evidence];
    if (!Array.isArray(evidence) || evidence.length > 100) {
        throw new Error(`Finding ${row}: evidence must contain up to 100 text entries.`);
    }
    const finding = {
        category,
        severity,
        confidence: typeof record.confidence === 'string' && ['HIGH', 'MEDIUM', 'LOW'].includes(record.confidence.toUpperCase())
            ? record.confidence.toUpperCase() : 'UNSPECIFIED',
        provenance: native ? 'Imported SecAudit finding' : 'Assessor-supplied finding',
        title: textField(record.title, 'title', row),
        location,
        evidence: evidence.map(item => textField(item, 'evidence', row)),
        remediation: textField(record.remediation, 'remediation', row),
    };
    return native ? {...finding, rule} : finding;
}

function readFindings(rawText) {
    if (rawText === null) {
        return {format: 'none', findings: [], observations: []};
    }
    let report;
    try {
        report = JSON.parse(rawText);
    } catch {
        throw new Error('The evidence file must contain valid JSON.');
    }
    const objectWithFindings = isObject(report) && Array.isArray(report.findings);
    const manual = objectWithFindings && report.format === 'secaudit-evidence-v1';
    const native = Array.isArray(report) || (objectWithFindings && !Object.hasOwn(report, 'format'));
    if (!manual && !native) {
        throw new Error('Use a SecAudit evidence template, findings.json, or run.json.');
    }
    const rows = Array.isArray(report) ? report : report.findings;
    if (rows.length > maxFindings) {
        throw new Error(`Select evidence containing at most ${maxFindings} findings.`);
    }
    return {
        observations: manual ? report.observations ?? [] : [],
        format: manual ? report.format : 'secaudit-findings',
        findings: rows.map((row, index) => normalizeFinding(row, index + 1, native)),
    };
}

export function buildEvidenceReport(url, rawText = null, web = null) {
    const asset = assetLabel(url);
    const {format, findings, observations} = readFindings(rawText);
    const results = evaluateControls(observations, 'Assessor-supplied observation');
    const observedAsset = web?.observed_url ? assetLabel(web.observed_url) : asset;
    const webResults = (web?.observations ?? []).map(record => ({...record, location: observedAsset}));
    results.push(...evaluateControls(webResults, 'Direct URL observation'));
    for (const result of results.filter(row => row.status === 'Finding')) {
        findings.push({category: result.category, rule: result.rule, title: result.name,
            severity: 'UNRATED', confidence: result.provenance === 'Direct URL observation' ? 'HIGH' : 'UNSPECIFIED',
            location: result.location, evidence: [result.reason], remediation: result.remediation,
            provenance: result.provenance});
    }
    const counts = new Map();
    for (const {category} of findings) {
        counts.set(category, (counts.get(category) ?? 0) + 1);
    }
    const coverage = OWASP_CATEGORIES.map(([id, name, next_evidence]) => {
        const findings_count = counts.get(id) ?? 0;
        const checks = results.filter(row => row.category === id);
        return {
            id,
            name,
            status: findings_count ? 'Needs review' : checks.length ? 'Partial evidence' : 'Insufficient evidence',
            findings_count,
            control_checks: checks.length
                ? checks
                : [{name: controls.find(row => row[0] === id)[2], status: 'Skipped', reason: next_evidence}],
            next_evidence,
        };
    });
    return {
        format: 'secaudit-evidence-report-v1',
        framework: 'OWASP Top 10:2025',
        asset,
        evidence_format: format,
        checks: [
            web ? {name: web.name, status: web.status, reason: web.reason, location: observedAsset} : {name: 'Live web checks', status: 'Skipped', reason: 'Offline evidence review makes no target requests.'},
            ...(web?.header_checks ?? []),
            {name: 'Evidence import', status: format === 'none' ? 'Skipped' : 'Pass',
             reason: format === 'none' ? 'No evidence file supplied.' : 'Input passed format validation.'},
        ],
        unmapped_findings_count: counts.get(null) ?? 0,
        coverage,
        findings,
    };
}
