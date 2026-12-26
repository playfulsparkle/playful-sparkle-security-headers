=== Playful Sparkle Security Headers ===
Contributors: playfulsparkle
Tags: security, http headers, content security policy, hsts, hardening
Requires at least: 6.6
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Manage modern HTTP security headers, HSTS and Content Security Policy with cautious defaults and a native WordPress settings interface.

== Description ==

Playful Sparkle Security Headers helps WordPress administrators configure modern browser security headers without replacing the familiar WordPress administration experience.

The plugin uses native WordPress administration styles and APIs. It does not require jQuery, a JavaScript framework, a remote account, an external monitoring service or a paid license.

Features in this initial release:

* Browser file-type protection using X-Content-Type-Options: nosniff, described in plain language in the settings.
* Referrer-Policy with selectable, validated values.
* X-Frame-Options with DENY and SAMEORIGIN options.
* Optional Permissions-Policy with feature checkboxes for common browser capabilities and an editable policy field for custom allowlists, plus Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy and Cross-Origin-Embedder-Policy.
* Explicitly opt-in HSTS configuration with short test durations and warnings for subdomains and preload.
* Content Security Policy in Report-Only or enforcing mode.
* A same-site CSP reporting endpoint with a read-only GET status check and POST report receiver using the modern Reporting API and legacy report-uri fallback.
* Local CSP report summaries (up to 100 records; older entries are displaced by newer reports) and optional, rate-limited WordPress email notifications.
* A factual dashboard, delivery diagnostics and practical FAQ.
* Optional, verified Apache/LiteSpeed `.htaccess` delivery for a limited set of static-safe headers, with PHP fallback.
* Manual Nginx and Microsoft IIS configuration snippets.

All features in this plugin are free. There are no paid features, activation keys, advertising, telemetry or external monitoring subscriptions.

== Important security and compatibility notes ==

Security headers are defense-in-depth. They do not replace secure application code, WordPress nonces, capability checks, software updates, backups or other security controls. This plugin does not automatically repair CSRF vulnerabilities in other plugins.

HSTS is disabled by default. Enabling HSTS changes how browsers connect to your site in the future. Browsers retain an HSTS policy until its max-age expires, even if the plugin is deactivated. Enable includeSubDomains only after verifying that every subdomain supports HTTPS. The preload directive has additional prerequisites and does not itself submit a domain to browser preload lists.

CSP is disabled by default. Start with Report-Only, review violation reports and test important site functions before enabling enforcement. A restrictive policy can block legitimate scripts, styles, frames, fonts, images, payment flows, analytics or editor features.

The plugin sends headers from WordPress-generated PHP responses. On supported Apache and LiteSpeed single-site installations, an administrator can explicitly enable a managed `.htaccess` block that follows saved settings for enabled `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options: SAMEORIGIN`, optional Permissions-Policy, optional COOP/CORP/COEP and HSTS. The HSTS directive is conditioned on the Apache HTTPS environment. Automatic server delivery keeps X-Frame-Options DENY in PHP to avoid applying a site-wide deny policy to WordPress previews. CSP and Reporting-Endpoints remain PHP-managed. The plugin preserves unrelated file content, stores the original `.htaccess` contents in a non-autoloaded WordPress option for rollback, verifies the server response on one cache-busted static WordPress asset, and falls back to PHP if the stored managed block is missing or changed. The backup remains until server delivery is removed or the plugin is uninstalled; it is retained if automatic cleanup fails. If a settings refresh fails but the previous block is still intact, the previous server values remain active and the Delivery tab marks the settings as stale rather than sending conflicting duplicate values. Newly enabled headers not present in the previous block continue through PHP. Automatic editing requires WordPress direct filesystem access. After server-level delivery has been explicitly enabled once, changes to server-compatible settings automatically refresh and verify the managed block. Before that first apply action, saving Settings updates PHP delivery and the manual samples but does not modify `.htaccess`. Nginx and IIS snippets are generated from saved settings when the Delivery page loads. CDN, reverse-proxy, hosting-panel and cache configuration is not changed automatically. The verification request is a limited capability check, not a full-site scan.

The plugin cannot guarantee that another plugin, web server, cache or CDN does not send duplicate or conflicting headers. Use one authoritative configuration for each header and verify the actual public response. When CSP reporting is enabled, normalized report summaries remain in the site's database until manually cleared or displaced by newer reports; the plugin stores no more than 100 records and does not apply time-based expiry. A short-lived keyed hash derived from the remote address may be used for rate limiting, but raw IP addresses are not included in report records.

== Installation ==

1. Upload the `ps-security-headers` folder to the `/wp-content/plugins/` directory, or install the ZIP through Plugins > Add New Plugin > Upload Plugin.
2. Activate Playful Sparkle Security Headers through the Plugins screen.
3. Open Settings > Playful Sparkle Security Headers.
4. Review the Dashboard and Settings tabs. Use the Delivery tab only if you explicitly want to configure supported Apache/LiteSpeed server-level delivery.
5. Keep HSTS and CSP disabled until you have reviewed the warnings and tested your site.

== Frequently Asked Questions ==

= Does this plugin make my website completely secure? =

No. Security headers are one layer of defense-in-depth. They do not replace secure WordPress code, timely updates, strong authentication, least-privilege permissions, backups, input validation, output escaping or CSRF protection.

= Why is HSTS disabled by default? =

HSTS instructs browsers to use HTTPS for future connections. If HTTPS or a certificate is not ready, visitors may be unable to reach the site. includeSubDomains can also affect every subdomain. Browsers retain an HSTS policy until its max-age expires, even after the plugin is deactivated.

= Should I enable CSP enforcement immediately? =

No. Start in Report-Only mode, review reports, identify legitimate resource sources and test critical workflows. Switch to enforcement only after the policy has been verified on the live site.

= How can I cover static files and cached responses? =

On supported Apache and LiteSpeed installations, open Settings > Playful Sparkle Security Headers > Delivery and explicitly apply the managed `.htaccess` block. It covers the enabled server-compatible headers on responses handled by that server, including compatible static resources and cached responses. Advanced Permissions-Policy and cross-origin policies apply to the server's response scope and can affect wp-admin or integrations, so enable them only after testing. Nginx and IIS administrators can use the generated manual snippets. CDN and reverse-proxy configuration must be handled separately. Verify actual public responses after changing infrastructure.

= Can this plugin prevent CSRF attacks in other plugins? =

No. CSRF protection must be implemented by the application handling each state-changing action, usually with WordPress nonces and capability checks. Security headers do not automatically add nonce verification to vulnerable plugins.

= Does the plugin modify .htaccess or server configuration? =

Only when an administrator explicitly applies server-level delivery on a supported Apache or LiteSpeed single-site installation. The plugin writes only its uniquely marked block in the website root `.htaccess`, uses the WordPress Filesystem API with direct filesystem access, keeps a first-apply backup, verifies a static asset response and provides a removal action. It does not automatically edit Nginx, IIS, hosting-panel, reverse-proxy or CDN configuration. Nginx and IIS snippets are provided for manual use.

= What happens to HSTS when I deactivate the plugin? =

The plugin stops emitting HSTS, but browsers that already received an HSTS header keep the policy until its max-age expires. To clear a policy for a browser, the HTTPS site must send max-age=0. This does not instantly clear every visitor's browser cache.

= Are any features paid or remotely locked? =

No. All features included in Playful Sparkle Security Headers are free. The plugin has no paid tier, activation key, license server, advertising, tracking or external monitoring subscription.

== Changelog ==

= 1.0.0 =
* Initial development release.
* Added native WordPress administration tabs for Dashboard, Settings, Content Security Policy, Notifications and FAQ.
* Added conservative default response header controls.
* Added opt-in HSTS and CSP configuration.
* Added CSP starter presets and synchronized Permissions-Policy feature controls.
* Added local CSP reporting and optional email notifications.
* Added opt-in hybrid server-level delivery for Apache/LiteSpeed, PHP fallback, manual Nginx/IIS snippets, file backups and response verification.

== Deliberately excluded legacy headers ==

The plugin does not offer obsolete headers such as X-XSS-Protection, Public-Key-Pins, Expect-CT, X-Content-Security-Policy or FLoC controls. It does not enable broad Access-Control-Allow-* CORS responses or Clear-Site-Data globally. CORS must be configured for the specific resource or API that needs it, and Clear-Site-Data belongs in carefully scoped logout or data-clearing flows.
