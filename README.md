# HackerMCH Security (WordPress plugin)

Self-audit of the WordPress site the plugin is installed on. It never targets another
domain: every HTTP probe goes through `HMCH_SS_Target::get()`, which refuses any host
other than `home_url()` / `site_url()`.

## Layout

| File | Role |
|---|---|
| `hackermch-security.php` | Bootstrap, daily cron for the feed |
| `includes/class-hmch-ss-target.php` | Own-site guard for every request |
| `includes/class-hmch-ss-http-checks.php` | Headers, disclosure, WordPress probes (XML-RPC, users, exposed files) |
| `includes/class-hmch-ss-static-scan.php` | wp-content scan with `rules/rules.json` |
| `includes/class-hmch-ss-vuln-feed.php` | Downloads the CVE-based index (no key), version matching |
| `includes/class-hmch-ss-scanner.php` | Runs the passes, stores the last report |
| `admin/class-hmch-ss-admin.php` | Top-level menu HackerMCH Security |
| `rules/rules.json` | **Generated** rule pack, do not edit |

## Rule pack

`rules/rules.json` is generated from the .NET catalogue (single source of truth):

    dotnet run --project HackerMCH.Cli -- export-rules wordpress/hackermch-security/rules/rules.json

The test `RulePackExporterTests.Committed_plugin_rule_pack_is_up_to_date` fails when the
committed pack drifts from `RuleCatalog`. The export refuses .NET-only regex constructs.

## Vulnerability index

Built daily from the official CVE List (CVEProject/cvelistV5) by
`.github/workflows/wp-vulndb.yml`:

    hackermch-scan wp-vulndb-build --cvelist <cvelistV5 folder|zip> --out wp-vulndb.json.gz

and published as the `wp-vulndb.json.gz` asset of the `wp-vulndb` release. A record is
kept only when its WordPress.org slug is explicit (`packageName`) or named by exactly one
plugins/themes trac or directory URL; premium plugins absent from wordpress.org are
therefore not covered.

## Before a first release

- First run of `.github/workflows/wp-vulndb.yml` on GitHub: check the record count and a
  few known CVEs in the published index (the builder was tested on records reproducing
  real CVE JSON 5 entries, not on the full list).
- Lint and run on a real WordPress (PHP 7.4 and 8.x): this skeleton was written without
  a PHP runtime at hand.
- Not ported yet: entropy-based secret detection and the multi-line analyzers.
