=== Playful Sparkle Security Headers ===
Contributors: playfulsparkle
Tags: security, http headers, content security policy, hsts, hardening
Requires at least: 6.6
Requires PHP: 7.4
Tested up to: 7.2
Stable tag: 1.0.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Configure HTTP security headers, HSTS and Content Security Policy through a native WordPress settings interface.

== Description ==

Playful Sparkle Security Headers helps WordPress administrators configure modern browser security headers using familiar WordPress administration components. All included functionality is free. The plugin has no paid tier, activation keys, advertising, telemetry, mandatory external services or remote account requirement.

Features:

* Configure X-Content-Type-Options, Referrer-Policy and X-Frame-Options.
* Configure HTTP Strict Transport Security (HSTS), with an explicit opt-in and safeguards for HTTPS, subdomains and preload.
* Configure Permissions-Policy using feature checkboxes and an editable policy field.
* Configure Cross-Origin-Opener-Policy (COOP), Cross-Origin-Resource-Policy (CORP) and Cross-Origin-Embedder-Policy (COEP).
* Configure Content Security Policy (CSP) in Report-Only or enforcing mode, with starter presets.
* Receive and review normalized CSP violation reports locally. Optionally receive rate-limited email notifications through WordPress mail.
* Review header settings, delivery state and diagnostics in a native WordPress administration interface.
* Optionally manage a marked .htaccess block on supported Apache and LiteSpeed single-site installations.
* Generate manual configuration samples for Nginx and Microsoft IIS.

The administration interface includes Dashboard, Settings, Delivery, Content Security Policy, Notifications and FAQ sections.

== Security and compatibility notes ==

Security headers are defense-in-depth. They do not replace secure code, updates, strong authentication, backups, validation, output escaping or CSRF protection. This plugin does not repair vulnerabilities in other plugins.

HSTS is disabled by default. Enable it only after confirming the site consistently works over HTTPS. Browsers retain HSTS until max-age expires, even after the plugin stops sending it. includeSubDomains affects every covered subdomain; preload has additional requirements and does not itself submit a domain to browser preload lists.

CSP is disabled by default. Start in Report-Only, review reports and test critical workflows before enforcement. A restrictive policy can block legitimate scripts, styles, frames, fonts, images, payment flows, analytics, embeds or editor features. CSP does not replace application-level CSRF protection.

Permissions-Policy, COOP, CORP and COEP can affect browser features, third-party resources, authentication pop-ups and embeds. Test them before enforcement, especially with server-level delivery, which can affect administration documents and static responses.

Headers are sent by PHP by default. On supported Apache/LiteSpeed single-site installations, administrators can explicitly apply a managed .htaccess block for enabled server-compatible headers. Activation does not modify the file. The plugin uses the WordPress Filesystem API, requires direct filesystem access, preserves content outside its markers, stores the original file for rollback and verifies one cache-busted static WordPress asset on the configured WordPress site origin only. If the managed block is missing or changed, PHP fallback resumes.

After server delivery is enabled, supported setting changes automatically regenerate and verify the block. If an update fails, previous verified rules are retained where possible and the Delivery tab marks settings as stale. CSP and Reporting-Endpoints remain PHP-managed. X-Frame-Options DENY also remains PHP-managed in automatic mode. HSTS uses an HTTPS-only Apache environment condition. Nginx/IIS samples must be applied manually; CDN, proxy and hosting-panel configuration is not changed. Verification is a limited capability check, not a full-site scan.

CSP reports are normalized before storage. Up to 100 summaries are retained; older reports are displaced by newer ones and are not deleted by age. Summaries contain origins and policy directives, not full URLs, query strings, raw request bodies or raw visitor IP addresses. A short-lived keyed hash derived from the remote address may be used for rate limiting. Optional alerts use WordPress mail.

== Installation ==

1. Upload the playful-sparkle-security-headers folder to the /wp-content/plugins/ directory, or install the ZIP through Plugins > Add New Plugin > Upload Plugin.
2. Activate Playful Sparkle Security Headers through the Plugins screen.
3. Open Settings > Playful Sparkle Security Headers.
4. Review the Dashboard and Settings tabs. HSTS and CSP are disabled by default; read their warnings before enabling them.
5. If you want server-level delivery on Apache or LiteSpeed, open the Delivery tab and explicitly apply the managed .htaccess configuration after reviewing the notice.

== Frequently Asked Questions ==

= Does this plugin make my website completely secure? =

No. Security headers are one layer of defense-in-depth. They do not replace secure WordPress code, timely updates, strong authentication, least-privilege permissions, backups, input validation, output escaping or CSRF protection. This plugin does not claim to fix vulnerabilities in other plugins.

= Why is HSTS disabled by default? =

HSTS tells browsers to use HTTPS for future connections. If HTTPS or a certificate is not ready, visitors may be unable to reach the site. includeSubDomains can also affect every subdomain. Browsers retain an HSTS policy until its max-age expires, even after the plugin stops sending it.

= Should I enable CSP enforcement immediately? =

No. Start in Report-Only mode, review reports, identify legitimate scripts, styles, frames, images and other resources, and test critical workflows. Switch to enforcement only after a policy has been verified on the live site.

= Do security headers cover static files and cached responses? =

With PHP-only delivery, headers are applied to responses that execute WordPress. On supported Apache and LiteSpeed single-site installations, explicitly applying the managed .htaccess block allows enabled server-managed headers to cover compatible static files and cached responses handled by that server. CSP and Reporting-Endpoints remain PHP-managed. Nginx and IIS administrators can use the generated manual samples. A CDN or upstream reverse proxy must be configured separately. The verification request checks one cache-busted static WordPress asset; it is not a full-site scan.

= Can this plugin prevent CSRF attacks in other plugins? =

No. CSRF protection must be implemented by the application handling each state-changing action, usually with WordPress nonces and capability checks. Security headers do not automatically add nonce verification to vulnerable plugins.

= Does the plugin modify .htaccess or server configuration? =

Only after an administrator explicitly applies server-level delivery. On supported Apache and LiteSpeed single-site installations, the plugin manages one clearly marked .htaccess block, backs up the previous file contents, verifies the resulting headers on a static WordPress asset and rolls back if verification fails. It never writes Nginx, IIS, hosting-panel or CDN configuration. CSP and Reporting-Endpoints remain PHP-managed. X-Frame-Options DENY also remains PHP-managed in automatic mode to avoid changing server-wide WordPress preview behavior.

= Do I need to update server rules after changing settings? =

No. After server-level delivery has been enabled successfully, changes to supported server-managed header settings automatically regenerate and verify the managed .htaccess block. You do not need to use the manual rebuild action after every save. If an automatic update fails, the Delivery tab marks the saved settings as stale and lets you retry. Nginx and IIS samples are generated from saved settings when the Delivery tab loads, but those configurations must be applied manually.

= What happens to HSTS when I deactivate the plugin? =

During deactivation, the plugin attempts to remove its managed .htaccess block. If cleanup succeeds, the server stops sending the plugin-managed HSTS header. If cleanup fails, the server directive may remain in the file and must be removed manually or by restoring the verified backup after checking for other file changes. Browsers that already received HSTS retain the policy until its max-age expires. To clear a policy for a browser, the HTTPS site must send max-age=0.

= Are any features paid or remotely locked? =

No. All features included in Playful Sparkle Security Headers are free. The plugin has no paid tier, activation key, license server, advertising, tracking or external monitoring subscription.

== Source Code ==

The complete development source, including the PHP files, tests, Composer and npm manifests, packaging script and GitHub Actions workflows, is maintained at https://github.com/playfulsparkle/playful-sparkle-security-headers. Download installation packages from the project releases at https://github.com/playfulsparkle/playful-sparkle-security-headers/releases.

== Changelog ==

= 1.0.0 =
* Initial release.
* Added a native WordPress administration interface for dashboard, settings, delivery, CSP, notifications and FAQ.
* Added conservative response-header controls, opt-in HSTS and CSP configuration.
* Added CSP presets, local reporting, and optional email notifications.
* Added opt-in hybrid server-level delivery for Apache/LiteSpeed, PHP fallback, manual Nginx/IIS samples, file backups and response verification.

