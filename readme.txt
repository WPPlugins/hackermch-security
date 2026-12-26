=== HackerMCH Security ===
Contributors: hackermch
Tags: security, scanner, vulnerability, audit
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.7
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Security self-audit of the site it is installed on. It never scans another website.

== Description ==

Four passes, all limited to this site:

* HTTP: HTTPS/HSTS, hardening headers, version disclosure, XML-RPC, user enumeration, directory listing, exposed debug.log / .env / .git / wp-config backups. Requests go only to this site's own host.
* Code: risky patterns and hardcoded secrets in wp-content (plugins, themes, mu-plugins), with the HackerMCH rule pack. Secrets are masked in the report.
* Outdated and abandoned components: PHP version past (or near) end of security support, updates available (from WordPress's own update data), plugins and themes not updated on wordpress.org for 2+ years, and plugins closed on wordpress.org (security closures flagged high).
* Known vulnerabilities: installed WordPress core, plugin and theme versions matched against an index built daily from the official CVE List. No API key, no account.

The plugin is an audit tool: it does not block traffic and is not a firewall.

== Installation ==

1. Plugins > Add New, search for "HackerMCH Security", then Install and Activate.
2. Open HackerMCH Security in the admin menu and click "Run a scan".
3. Read the report: each line gives the severity and the fix (version to install, setting to change).

== Frequently Asked Questions ==

= Does it scan other websites? =

No. Scan requests only target the site the plugin is installed on. The only other requests are those listed under "External services": the vulnerability index download (GitHub), plugin and theme lookups (WordPress.org) and, for Pro licences only, Freemius.

= Does it need an API key or an account? =

No. The vulnerability index is public and downloaded without any key.

= Does it slow down my site? =

No. Scans run only when you start them from the admin (or on schedule with Pro), never on visitor requests.

= What does Pro add? =

Scheduled scans with email and Slack alerts, a 90-day history showing new and fixed issues, and PDF reports for clients. Vulnerability detection stays free.

== Screenshots ==

1. Dashboard: health score and summary of the last scan.
2. Report: each finding with severity, evidence and how to fix it.
3. History (Pro): score over time, new and fixed issues since the previous scan.
4. Scheduled scans and alerts (Pro): email and webhook alerts.
5. Client reports (Pro): branded report for your clients.
6. Settings: minimum severity reported.

== External services ==

Once a day the plugin downloads the HackerMCH WordPress vulnerability index from GitHub: https://github.com/charouel/hackermch-vulndb/releases/download/wp-vulndb/wp-vulndb.json.gz . The request carries nothing about the site (no URL, no plugin list). The index is built from the CVE® List (https://www.cve.org), under the CVE Program terms of use: https://www.cve.org/Legal/TermsOfUse . CVE is a registered trademark of The MITRE Corporation.

Licence (optional, Pro only): purchases, licences and Pro updates are handled by Freemius (https://freemius.com), merchant of record. The Freemius SDK contacts Freemius only once you opt in or activate a licence. Terms: https://freemius.com/terms/ , privacy: https://freemius.com/privacy/

During a scan the plugin looks up each installed plugin and theme slug on the public wordpress.org API (https://api.wordpress.org/plugins/info/1.2/ and https://api.wordpress.org/themes/info/1.2/) to read its last release date and whether it was closed. WordPress core already sends the same list to wordpress.org for its update check. Answers are cached for a day. WordPress.org privacy policy: https://wordpress.org/about/privacy/

== Changelog ==

= 1.0.7 =
* The free version no longer offers licence key entry: Pro features ship only in the separate Pro plugin.

= 1.0.6 =
* Code scan locates plugins, themes and mu-plugins with WP_PLUGIN_DIR, WPMU_PLUGIN_DIR and get_theme_root().
* FAQ lists the external requests.

= 1.0.5 =
* Freemius SDK moved to vendor/freemius.

= 1.0.4 =
* Plugin icon on licence and pricing screens; pricing label update.

= 1.0.3 =
* Unlimited scans in the free version (daily limit removed).

= 1.0.2 =
* Plugin Check fixes: WP_Filesystem for the vulnerability index, cleaner CSV export.

= 1.0.1 =
* Fix: the free and Pro versions can be installed side by side (Pro takes over cleanly).

= 1.0.0 =
* First public release: HTTP hardening, code scan, outdated and abandoned components, known vulnerabilities (CVE).
* Dashboard with health score, severity badges and charts.
