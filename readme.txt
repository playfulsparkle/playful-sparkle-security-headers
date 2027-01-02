=== Playful Sparkle Security Headers ===
Contributors: playfulsparkle
Tags: security, http headers, content security policy, hsts, hardening
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.6
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Configure WordPress security headers, HSTS and Content Security Policy with cautious defaults, local CSP reporting and optional server delivery.

== Description ==

Configure WordPress HTTP security headers and Content Security Policy (CSP), inspect delivery and review browser violation reports. The administration screen includes Dashboard, Settings, Delivery, CSP, Notifications and FAQ sections.

PHP delivery is the default. Server-level delivery is optional and is never applied during activation.

== Features ==

* Configure `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` and HSTS.
* Configure Permissions-Policy with quick controls for common browser features, plus COOP, CORP and COEP.
* Configure CSP in Disabled, Report-Only or Enforce mode, with Safe default, Optimal baseline and Reset presets.
* Receive and locally store normalized CSP violation reports.
* Optionally receive rate-limited CSP email summaries through WordPress mail and WP-Cron; send a test email.
* Audit delivered headers and analyze detected CSP policies, recommendations and grouped violations.
* Optionally manage a marked `.htaccess` block on supported Apache and LiteSpeed single-site installations.
* Generate manual Nginx and Microsoft IIS snippets.
* Add suggested report-storage and server-backup information to the WordPress Privacy Policy Guide.

== Installation ==

1. Upload the ZIP through Plugins > Add New Plugin > Upload Plugin and activate it.
2. Open Settings > Playful Sparkle Security Headers, or use the plugin's Dashboard/Settings action link.
3. Review the Dashboard and configure headers in Settings.
4. HSTS and advanced policies are disabled by default. HSTS preload requires explicit confirmation, at least one year of max-age and includeSubDomains. CSP presets switch to Report-Only; enforcement requires explicit confirmation.
5. Use Delivery only when you need server-level delivery. Activation does not modify `.htaccess`.

== Header Settings ==

Permissions-Policy includes quick controls for accelerometer, autoplay, camera, screen capture, encrypted media, fullscreen, geolocation, gyroscope, magnetometer, microphone, MIDI, payment, picture-in-picture, passkey/credential access, screen wake lock, USB, Web Share and XR spatial tracking. The controls preserve custom allowlists and other directives.

PHP delivery applies enabled headers to eligible WordPress responses. `X-Content-Type-Options` and `Referrer-Policy` can also be sent on administration and login responses. `X-Frame-Options` and advanced browser policies apply to front-end HTML. In PHP mode, HSTS is sent only when WordPress recognizes HTTPS; the managed Apache/LiteSpeed block uses an HTTPS-only condition. CSP is limited to front-end HTML, not admin, login, REST, AJAX, feeds or non-HTML responses. The plugin appends CSP to other PHP-sent policies; browsers apply multiple enforced policies together.

== Header Delivery ==

On supported Apache and LiteSpeed single-site installations, an administrator can enable automatic server delivery. The plugin manages only its marked website-root `.htaccess` block, requires WordPress direct filesystem access, preserves unrelated content, stores a backup, uses locked atomic updates and verifies delivery on a cache-busted same-origin static asset. If verification fails, it attempts rollback and retains recovery data if cleanup cannot be confirmed.

After activation of server delivery, relevant setting changes regenerate and verify server-managed rules. If the block is missing or changed, PHP delivery resumes for affected headers. An older intact block can remain active after a failed update; review Delivery status.

Automatic `.htaccess` management is unavailable on Nginx, IIS and Multisite. CSP and `Reporting-Endpoints` remain PHP-managed; `X-Frame-Options: DENY` also remains PHP-managed in automatic mode. The Delivery screen generates Nginx and IIS snippets for a hosting administrator to review and apply. It does not edit proxies, CDNs or hosting-panel settings.

== Security Header Delivery Audit ==

Run Scan security headers to compare configured values with the homepage and a representative plugin stylesheet. It checks all supported headers and policies. Results distinguish matches, missing or mismatched values, externally detected disabled headers and inconclusive checks. The audit cannot identify whether a header came from PHP, the server, another plugin, a proxy or a CDN. HSTS cannot be verified over HTTP. This is a bounded spot check, not a full crawler.

== CSP Policy Analysis ==

Run Analyze CSP to compare the configured policy with enforced and Report-Only policies detected on the homepage. It parses directives, identifies duplicates, flags selected broad or potentially unsafe source expressions and recommends reviewing missing directives. It also groups stored reports by directive and blocked origin. Results are advisory, not a complete validator or browser simulation; analysis does not modify the policy.

== CSP Reports and Notifications ==

When CSP is enabled in Report-Only or Enforce mode, the plugin advertises a same-site Reporting API endpoint using `report-to` and legacy `report-uri`. Its public POST endpoint accepts browser reports, limits request size and batch processing, and checks the document origin against `home_url()`. Extra origins can be allowed with the `playful_sparkle_security_headers_report_allowed_origins` filter. Origin matching is not authentication.

Reports are normalized and merged by directive and blocked origin. Up to 100 summaries are retained without age-based expiry; the Notifications screen shows 20 per page and can clear them. Stored data excludes raw report bodies, full URLs, query strings and raw visitor IP addresses. A short-lived keyed IP hash may be used for rate limiting. Limits are 30 requests per client and 60 globally per minute; transient-backed limits are best-effort without a persistent object cache.

Optional email summaries use WordPress mail and WP-Cron, with one email attempt per hour. Configure the recipient, enable alerts and use Send test email in Notifications. The plugin adds suggested report-storage and `.htaccess` backup information to the Privacy Policy Guide.

== Important Configuration Notes ==

* **HSTS:** Enable only when the site and covered subdomains work over HTTPS. Browsers retain HSTS until `max-age` expires. Preload requires explicit confirmation, at least one year of `max-age` and `includeSubDomains`; the plugin does not submit a domain to preload lists.
* **CSP and advanced policies:** Start CSP in Report-Only. Applying Safe default or Optimal baseline replaces the policy field and switches CSP to Report-Only; Reset clears the policy and disables CSP. Enforcing a policy requires explicit confirmation. CSP, Permissions-Policy, COOP, CORP and COEP can affect scripts, embeds, payments, pop-ups or browser features; test before enforcement.
* **Delivery layers:** Other plugins, the server, a proxy or a CDN may send the same header. Server-level policies can affect static files and responses outside the public front end.

== Multisite ==

The plugin can be network-activated. Settings and CSP reports are stored per site. Automatic `.htaccess` management is not available on Multisite; PHP delivery remains available.

== Frequently Asked Questions ==

= Does activation modify `.htaccess`? =

No. PHP delivery is used by default. An administrator must explicitly enable automatic server-level delivery on a supported Apache or LiteSpeed single-site installation.

= Does the plugin configure Nginx or IIS automatically? =

No. It generates snippets that a hosting administrator must review and apply.

= Does CSP Report-Only block resources? =

No. Report-Only reports violations without blocking resources. Use it to review a policy before enabling enforcement.

= Does the audit check every page and CDN location? =

No. It checks the homepage and one plugin stylesheet, not every page or CDN edge.

= Does the plugin make a website completely secure? =

No. Security headers are one layer of defense-in-depth. They do not replace secure application code, updates, strong authentication, backups, input validation, output escaping or CSRF protection.

== Changelog ==

= 1.0.6 =
* Preserve saved policies when invalid input is submitted, support multiline policies, and retain previously confirmed CSP enforcement and HSTS preload settings.
* Protect `.htaccess` lines during removal, use locked atomic updates, retain recovery data, and fall back to PHP after failed verification.
* Avoid adding framing restrictions or enforced CSP in Customizer previews, and preserve other PHP-sent CSP policies.
* Restrict report origins, combine duplicate violations, reduce the global request limit, and send optional notifications through WP-Cron.
* Improve settings accessibility, reduce repeated migration and header-delivery checks, and clean up scheduled notifications across Multisite.
* Expand automated and WordPress integration tests, refresh translations and code documentation, and harden release workflows and dependency installation.

== Support ==

For support requests and bug reports, use the GitHub issue tracker:
https://github.com/playfulsparkle/playful-sparkle-security-headers/issues

For other enquiries, contact hello@playfulsparkle.com. Please report exploitable security vulnerabilities privately rather than posting exploit details in a public issue.

== License ==

GPL-2.0-or-later.
