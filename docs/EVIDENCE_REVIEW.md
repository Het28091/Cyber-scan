# Offline evidence review

Open the dashboard and choose **Review evidence**. Enter the application URL
and select **Run audit**. You can optionally supply a single JSON file.

The URL identifies the application in the report. The query string and fragment
are omitted, and a URL containing username or password information is rejected.
The page processes the file in the browser. Download the generated report before
leaving the page if you want to keep it.

## Supported evidence

| Input | What SecAudit uses |
| --- | --- |
| URL only | A report for the named application with all ten categories marked **Insufficient evidence**. |
| `secaudit-evidence-v1` template | User-provided findings with an OWASP category, severity, title, location, evidence summary and remediation. |
| SecAudit `findings.json` or `run.json` | Existing findings. Supported built-in rule IDs map to a category and all other findings are kept as **Unmapped**. |

Expand **Audit options** and choose **Download evidence template** to get an example. Replace its synthetic
finding with your own reviewed evidence. The file limit is 2 MiB and 500 findings.
Use the category IDs `A01` through `A10` and one of `CRITICAL`, `HIGH`,
`MEDIUM`, `LOW`, and `INFO` for severity. Remove credentials and sensitive
data from your evidence before exporting it.

The category list follows [OWASP Top 10:2025](https://owasp.org/Top10/2025/).
A category with mapped findings shows **Needs review**. A category with no mapped
findings shows **Insufficient evidence**, including when the supplied file is empty.
These labels describe the evidence available for review. The report does not
validate imported findings or verify the application's controls.

## Juice Shop walkthrough

1. Enter the URL of your local Juice Shop instance, such as
   `http://127.0.0.1:3000`. Build a URL-only report and check that all ten
   categories show **Insufficient evidence**.
2. Download and import the synthetic template. Build the report again and check
   that A02 shows **Needs review**, the other nine show **Insufficient evidence**, and the
   finding displays the supplied location, evidence and recommended fix.
3. Download the JSON report and check that it records the asset label, imported
   finding, and the ten category statuses. To review actual Juice Shop evidence,
   replace the template's synthetic finding with your own redacted review notes.

## Benchmark work remaining

The browser regression covers the URL-only report, malformed JSON, template
import, OWASP status changes, and JSON export. The walkthrough is a reporting
fixture. A future benchmark checkpoint needs pinned app versions and reviewed
expected results for real source, configuration, and existing findings. Start
with Juice Shop, add OWASP Benchmark positive and clean cases, then add WebGoat
evidence. Record detection precision, recall, and unsupported cases separately
from the reporting workflow result.

## Imported evidence privacy and confidence

The review page withholds fields containing recognizable credential assignments,
authorization or cookie headers, private key markers and common token formats.
It removes query strings and fragments from HTTP links in imported text. These
filters cannot identify every secret, particularly unlabeled values. Review
the original file locally before import and the resulting report before sharing.
Each finding identifies its import source. Confidence is the source's declared
HIGH, MEDIUM or LOW value, or UNSPECIFIED when missing or unsupported.

## URL-only observation

Choose **Run audit** on the dashboard to send an anonymous HTTPS GET or HTTP HEAD request to the
entered hostname and path. The collector uses public IPv4 and standard HTTP or
HTTPS ports. It discards the query and fragment, verifies TLS for HTTPS, and
follows up to three same-origin redirects or standard same-host HTTPS upgrades. It stops before out-of-scope destinations, queries, loops or lab redirects. For successful HTTPS HTML documents it streams UTF-8 markup (identity or gzip encoding) for explicit HTTP script, image, frame, media and stylesheet references. It never fetches these resources or retains their URLs. CSS, scripts and dynamically generated references are outside this check. An HTTP status is an
observation, not a category pass. To keep the audit offline, turn off the public
URL check in Audit options or choose Review evidence on the dashboard.

## OWASP control observations

Every report evaluates the available observations for ten named controls (one per
2025 category). Public URL mode can supply the HTTPS verification result and a
nosniff header result on successful HTML responses. For other controls, expand
Audit options and download the template. Its observation_guide lists each rule
and its two supported values. Keep findings as an array and add records to
observations, for example:

    {"rule":"failure-rollback","value":"partial-write","location":"rollback-test.json","evidence":"The failed fixture transaction left one of two records committed."}

Each rule compares the supplied value with its expected control outcome. Supply
the artifact location and a redacted evidence summary. The report attributes
imported assertions to the assessor and marks missing controls as skipped.
Passing one control cannot establish that a whole OWASP category is secure.

The check ledger records cookie attribute counts without cookie names or values, and whether an HTTPS response supplied a nonempty HSTS header. The Juice Shop browser benchmark exports both the URL-only report and the combined report with the seven reviewed source findings.

HTML inspection defaults to 8 MiB each of wire and decoded data, with a 15-second processing budget. Set SECAUDIT_HTML_MIB=32 before launching the dashboard for larger pages (1–64 MiB). Confirmed references survive partial reads; only complete reads can pass. The JSON check records completion, bytes and budget.
