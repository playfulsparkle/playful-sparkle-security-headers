=== Playful Sparkle Security Headers ===
Contributors: playfulsparkle
Tags: security, http headers, content security policy, hsts, hardening
Requires at least: 6.6
Requires PHP: 7.4
Tested up to: 7.2
Stable tag: 1.0.6
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Configure, deliver, and inspect WordPress security headers, HSTS, and Content Security Policy from a native administration screen.

== Description ==

Configure, deliver, and inspect WordPress security headers, HSTS, and Content Security Policy from a native administration screen.

== Features ==

* Configure `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, HSTS, and `Permissions-Policy`.
* Configure Cross-Origin-Opener-Policy (COOP), Cross-Origin-Resource-Policy (CORP), and Cross-Origin-Embedder-Policy (COEP).
* Configure Content Security Policy (CSP) in Report-Only or enforcing mode, with starter presets.
* Review locally stored CSP violation summaries and optionally receive email notifications.
* Compare configured headers with the homepage and a representative static stylesheet using the on-demand Security Header Delivery Audit.
* Analyze detected CSP policies, directive recommendations, and grouped violation counts.
* Optionally manage a marked `.htaccess` block on supported Apache and LiteSpeed single-site installations.
* Generate manual configuration samples for Nginx and Microsoft IIS.

== Installation ==

1. Upload the plugin ZIP through **Plugins > Add New Plugin > Upload Plugin**.
2. Activate **Playful Sparkle Security Headers**.
3. Open **Settings > Playful Sparkle Security Headers**.
4. Review the Dashboard and Settings sections. HSTS and CSP are disabled by default.
5. Run the delivery audit or CSP analysis from the Dashboard when needed.
6. To use server-level delivery on a supported Apache or LiteSpeed site, review the notice in the Delivery section and explicitly apply the managed `.htaccess` configuration.

Activation does not modify `.htaccess`. Server-level configuration and diagnostic scans are initiated by an administrator; scans do not run automatically or save a scan history.

== Header Delivery ==

By default, the plugin sends supported headers on WordPress-generated responses when PHP can still modify response headers.

On supported Apache and LiteSpeed single-site installations, an administrator can apply a managed block in the website-root `.htaccess` file. This requires a writable file and WordPress direct filesystem access. The plugin preserves content outside its markers, stores an original backup, and verifies delivery using a cache-busted same-origin static asset. This is a limited check, not a full-site scan.

Updates use an adjacent persistent lock file and atomic replacement. Symbolic-link `.htaccess` files are not changed. The lock coordinates this plugin's own updates; other tools that ignore it can still race, so avoid editing the file concurrently. When a probe fails, the plugin attempts to restore the previous file and retains the backup if recovery cannot be confirmed.

If a verified block is missing, changed, or fails verification, PHP fallback resumes for affected headers. A failed update can leave an older server block in place; those server rules may still take precedence over or conflict with newer PHP headers until delivery is corrected. Review the Delivery status and retry the update.

The server block can apply supported headers to compatible static files and cached responses. CSP and `Reporting-Endpoints` remain PHP-managed, as does `X-Frame-Options: DENY` in automatic mode. In Customizer previews, the plugin does not add its own framing header or enforced CSP. Elsewhere, it appends CSP rather than replacing another PHP-sent CSP policy.

Nginx and IIS samples must be applied by the hosting administrator. The plugin does not edit Nginx, IIS, hosting-panel, reverse-proxy, or CDN configuration.

== Security Header Delivery Audit ==

The Dashboard audit compares enabled settings and configured values with response headers on the frontend homepage and a representative plugin stylesheet. It checks `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `Permissions-Policy`, COOP, CORP, COEP, CSP, and CSP Report-Only.

Results distinguish matches, missing or mismatched values, disabled headers detected externally, and inconclusive checks. Failed requests show the target and error rather than claiming that its headers are missing. A detected header may come from the web server, another plugin, a reverse proxy, or a CDN; the audit does not identify its source. HSTS verification is inconclusive over HTTP; use an HTTPS site URL to verify it.

This is a bounded spot check, not a crawler or complete delivery assessment. It does not inspect every page, file, cache variation, or CDN edge. A failed or inconclusive request does not by itself prove a header is broken.

== CSP Policy Analysis ==

Run **Analyze CSP** from the Dashboard to compare configured CSP with enforced and Report-Only response policies detected on the frontend homepage. Detected policies remain separate. The analysis parses directives, identifies duplicates, flags selected sources such as `'unsafe-inline'`, `'unsafe-eval'`, `*`, and `http:`, and suggests reviewing missing directives.

These advisory checks are not a complete CSP validator, browser simulation, or guarantee of safety or compatibility. Browsers apply enforced policies together; Report-Only policies report violations but do not block resources. Analysis does not modify the policy.

The analysis also groups stored CSP reports by directive and blocked origin, with counts for enforced and Report-Only violations. It does not crawl the site to generate reports. Both diagnostics use authenticated WordPress AJAX requests and display results without saving scan history.

== Important Configuration Notes ==

HSTS is disabled by default. Enable it only after confirming that the site works consistently over HTTPS. Browsers retain an HSTS policy until its `max-age` expires, even if the plugin stops sending it. `includeSubDomains` affects covered subdomains; the `preload` token has additional requirements and does not submit a domain to browser preload lists.

CSP is disabled by default. Start in **Report-Only**, review reports, and test important workflows before enforcement. Restrictive policies can block scripts, styles, frames, fonts, images, payment flows, analytics, embeds, or editor features. Invalid nonempty CSP or Permissions-Policy input retains the previous policy and displays an error; an empty field clears it.

`Permissions-Policy`, COOP, CORP, and COEP can affect browser features, third-party resources, authentication pop-ups, and embedded content. Test each policy against your site's functionality.

== CSP Reports and Privacy ==

The public report endpoint is unauthenticated. Reports must identify the site's `home_url()` origin; additional language domains can be allowed with the `playful_sparkle_security_headers_report_allowed_origins` filter. Origin matching is not authentication: a client can forge an allowed origin.

Reports are merged by directive and blocked origin, with up to 100 normalized summaries retained and no age-based expiry. The global limit is 60 requests per minute. Without a persistent object cache, limits are best-effort; visitors behind a proxy may share a client bucket. Forwarded address headers are not trusted.

Stored summaries include origins and directives, not full URLs, query strings, raw request bodies, or raw visitor IP addresses. A short-lived keyed hash derived from the remote address may be used for rate limiting. Optional email alerts use WordPress mail and a scheduled WP-Cron event, so delivery depends on the site's cron configuration.

== Changelog ==

= 1.0.6 =

* Preserve saved policies when invalid input is submitted, support multiline policies, and retain previously confirmed CSP enforcement and HSTS preload settings.
* Protect `.htaccess` lines during removal, use locked atomic updates, retain recovery data, and fall back to PHP after failed verification.
* Avoid adding framing restrictions or enforced CSP in Customizer previews, and preserve other PHP-sent CSP policies.
* Restrict report origins, combine duplicate violations, reduce the global request limit, and send optional notifications through WP-Cron.
* Improve settings accessibility, including focus indicators, descriptive controls, and shorter scan announcements.
* Reduce repeated migration and header-delivery checks, and clean up plugin data and scheduled notifications across multisite installations.
* Expand automated and WordPress integration tests, refresh translations and code documentation, and harden release workflows and dependency installation.

== Support ==

For plugin support, bug reports, or security concerns, contact [Playful Sparkle](https://playfulsparkle.com/) at [hello@playfulsparkle.com](mailto:hello@playfulsparkle.com).

Please report exploitable security issues privately rather than posting them in a public forum.

== License ==

GPL-2.0-or-later.
