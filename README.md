# Playful Sparkle Security Headers

[GitHub repository](https://github.com/playfulsparkle/playful-sparkle-security-headers) · [Playful Sparkle](https://playfulsparkle.com/)

Playful Sparkle Security Headers lets you configure WordPress HTTP security headers, HSTS and Content Security Policy (CSP), inspect delivered response headers, review CSP violations and optionally deliver selected headers at the web-server level.

**Version:** 1.0.6  
**Requirements:** WordPress 6.6+ · PHP 7.4+  
**License:** GPL-2.0-or-later

## Features

- **Standard security headers:** Configure `X-Content-Type-Options`, `Referrer-Policy` and `X-Frame-Options`.
- **HSTS:** Configure `Strict-Transport-Security`, including `max-age`, `includeSubDomains` and the `preload` directive. HSTS is disabled by default. In PHP mode it is sent only when WordPress recognizes HTTPS; the managed Apache/LiteSpeed block uses an HTTPS-only server condition.
- **Permissions Policy:** Configure the policy directly or use quick controls for accelerometer, autoplay, camera, screen capture, encrypted media, fullscreen, geolocation, gyroscope, magnetometer, microphone, MIDI, payment, picture-in-picture, passkey/credential access, screen wake lock, USB, Web Share and XR spatial tracking. The controls add or remove `feature=()` directives while preserving custom allowlists and other directives.
- **Cross-origin policies:** Configure Cross-Origin-Opener-Policy (COOP), Cross-Origin-Resource-Policy (CORP) and Cross-Origin-Embedder-Policy (COEP).
- **Content Security Policy:** Use CSP in Disabled, Report-Only or Enforce mode. The Safe default and Optimal baseline presets provide starting points; Reset clears the policy and disables CSP. Applying a preset replaces the policy field and switches CSP to Report-Only. Enforcing a policy requires separate explicit confirmation.
- **Local CSP reporting:** Receive legacy CSP reports and Reporting API reports through a same-site REST endpoint. Reports are normalized, merged and stored locally.
- **CSP email notifications:** Optionally receive rate-limited email summaries through the site's WordPress mail system. A test-email action is available.
- **Security Header Delivery Audit:** Compare configured headers with responses from the homepage and a representative plugin stylesheet.
- **CSP Policy Analysis:** Review configured and detected CSP policies, duplicate directives, selected potentially unsafe sources, recommendations and grouped stored violations.
- **Server-level delivery:** Optionally manage a marked `.htaccess` block on supported Apache and LiteSpeed single-site installations. Nginx and Microsoft IIS configuration samples are generated for manual use.
- **Privacy information:** Adds a suggested privacy-policy statement describing local CSP report storage, notifications and the optional `.htaccess` backup.

## Installation and setup

1. Upload the plugin ZIP through **Plugins → Add New Plugin → Upload Plugin**.
2. Activate **Playful Sparkle Security Headers**.
3. Open **Settings → Playful Sparkle Security Headers**. A Dashboard and Settings shortcut is also available on the Installed Plugins screen.
4. Review the Dashboard and configure the headers you need in **Settings**.
5. HSTS, Permissions-Policy, COOP, CORP, COEP and CSP are disabled by default. The conservative defaults enable `X-Content-Type-Options`, `Referrer-Policy` and `X-Frame-Options`.
6. Use **Delivery** only if you need server-level delivery. Activation does not modify `.htaccess`.
7. Use **Content Security Policy** to configure a policy and its reporting mode. Start with Report-Only and test important site workflows before enforcement.

The plugin does not modify WordPress core files. It uses WordPress hooks for PHP delivery and does not require rewrite-rule changes.

## Settings and header scope

The plugin provides Dashboard, Settings, Delivery, Content Security Policy, Notifications and FAQ sections.

The standard settings include:

- `X-Content-Type-Options: nosniff`.
- A selectable `Referrer-Policy`, including `strict-origin-when-cross-origin`, `same-origin` and `no-referrer`.
- `X-Frame-Options: SAMEORIGIN` or `DENY`.

Advanced settings include:

- `Permissions-Policy`, with a policy editor and controls for selected browser features.
- COOP values: `same-origin`, `same-origin-allow-popups` and `unsafe-none`.
- CORP values: `same-origin`, `same-site` and `cross-origin`.
- COEP values: `unsafe-none`, `require-corp` and `credentialless`.
- HSTS duration, subdomain coverage and preload options. Enabling preload requires explicit confirmation, a `max-age` of at least one year and `includeSubDomains`; the plugin does not submit domains to browser preload lists.
- CSP in Disabled, Report-Only or Enforce mode.

By default, PHP delivery adds the enabled standard headers to WordPress-generated responses where PHP can still set headers. Advanced browser policies and `X-Frame-Options` are limited to front-end HTML. HSTS is sent only when WordPress recognizes the request as HTTPS. CSP is limited to front-end HTML and is not sent on administration, login, REST, AJAX, feed or non-HTML responses.

The plugin appends its CSP header rather than replacing another PHP-sent CSP policy. Multiple enforced CSP policies are applied together by browsers and can make a site more restrictive than expected.

## Header Delivery

PHP delivery is used by default. On supported Apache and LiteSpeed single-site installations, an administrator can explicitly enable automatic server-level delivery.

The automatic server integration:

- Manages only a clearly marked block in the website-root `.htaccess` file.
- Requires WordPress direct filesystem access and a writable supported file.
- Preserves content outside the plugin's markers and stores the original file contents as a backup.
- Uses a persistent lock and atomic file replacement for updates.
- Verifies delivery by requesting a cache-busted, same-origin static WordPress asset before accepting the configuration.
- Attempts to restore the previous file if verification fails. Recovery data is retained if cleanup cannot be confirmed.
- Automatically regenerates and verifies server-managed rules after relevant settings change, once server-level delivery has been enabled.

Automatic `.htaccess` delivery is not available on Nginx, IIS or Multisite. The plugin does not edit hosting-panel, reverse-proxy or CDN configuration.

The automatic server block can deliver supported headers to compatible static files and cached responses. CSP and `Reporting-Endpoints` remain PHP-managed. `X-Frame-Options: DENY` also remains PHP-managed in automatic mode; the managed server layer uses `SAMEORIGIN` for framing protection.

The Delivery screen generates Nginx and Microsoft IIS snippets from saved settings. These must be reviewed, placed in the correct server or virtual-host context and applied by the hosting administrator. The plugin does not install or reload those configurations.

If a verified managed block is missing or changed, PHP delivery resumes for affected headers. If an update fails while an older managed block remains intact, its previously verified values may still be active; review the Delivery status and resolve stale rules before assuming the saved settings are being served.

## Security Header Delivery Audit

Run **Scan security headers** from the Dashboard to compare configured values with response headers returned by:

- The frontend homepage.
- A representative static stylesheet shipped with the plugin.

The audit checks `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `Permissions-Policy`, COOP, CORP, COEP, CSP and CSP Report-Only.

Results distinguish matching, missing or mismatched values, externally detected headers that are disabled in the plugin, and inconclusive checks. A detected header may come from PHP, the web server, another plugin, a reverse proxy or a CDN; the audit does not identify its source.

HSTS cannot be verified over HTTP. Use an HTTPS site URL for that check. The audit is a bounded spot check, not a crawler or a complete test of every page, file, cache variation or CDN edge.

## CSP Policy Analysis

Run **Analyze CSP** from the Dashboard to compare the configured policy with enforced and Report-Only CSP headers detected on the homepage.

The analysis:

- Keeps detected enforced and Report-Only policies separate.
- Parses policy directives and identifies duplicate directives.
- Flags selected source expressions such as `'unsafe-inline'`, `'unsafe-eval'`, `*`, `http:`, `https:`, `data:` and `blob:`.
- Recommends reviewing missing directives such as `default-src`, `object-src`, `base-uri`, `frame-ancestors` and `form-action`.
- Groups stored CSP reports by directive and blocked origin, including separate enforced and Report-Only occurrence counts.

These are advisory checks, not a complete CSP validator, browser simulation or guarantee of compatibility. Analysis does not modify the policy. Browsers enforce enforced policies; Report-Only policies report violations without blocking resources.

## CSP Reports, notifications and privacy

When CSP is enabled in Report-Only or Enforce mode, the plugin advertises a same-site Reporting API endpoint and includes both `report-to` and the legacy `report-uri` reporting directives in the policy.

The report endpoint is public because browsers submit reports without a WordPress login. It accepts supported CSP report formats, limits request size and batch processing, checks the reported document origin against the site's `home_url()` origin, and supports additional allowed origins through the `playful_sparkle_security_headers_report_allowed_origins` filter. Origin matching is not authentication; a client can forge an allowed origin.

Reports are normalized and merged by directive and blocked origin. The plugin retains up to 100 summaries and does not expire them by age. The Notifications screen shows 20 reports per page and lets an administrator clear stored reports.

Stored records contain origins, directives, disposition, status and timestamps. They do not contain the raw report body, full URLs, query strings or raw visitor IP addresses. A short-lived keyed hash derived from the remote address may be used for rate limiting. Limits are 30 requests per client and 60 requests globally per minute. Without a persistent object cache, transient-backed counters are best-effort; visitors behind a proxy may share a client bucket. Forwarded address headers are not trusted.

When enabled, email summaries are sent through WordPress mail and scheduled with WP-Cron. Email attempts are limited to one per hour. The Notifications screen includes a test-email action and a configurable recipient. Delivery depends on the site's WordPress mail and cron configuration.

The plugin adds suggested content to the WordPress Privacy Policy Guide. It describes local report storage, optional email notifications and the `.htaccess` backup created when server-level delivery is explicitly enabled.

## Important configuration notes

- **HSTS:** Enable it only after confirming that the complete site works consistently over HTTPS. Browsers retain an HSTS policy until its `max-age` expires, even after the plugin stops sending it. `includeSubDomains` affects every covered subdomain. The `preload` directive has additional requirements; adding the token does not submit a domain to browser preload lists.
- **CSP:** Start in Report-Only, review reports and test critical workflows before enabling enforcement. Restrictive policies can block scripts, styles, images, fonts, frames, payments, analytics, embeds or editor features. Applying a preset replaces the policy field and switches CSP to Report-Only; presets are not enforced automatically.
- **Permissions-Policy, COOP, CORP and COEP:** These policies can affect browser capabilities, third-party resources, authentication pop-ups and embedded content. Test them against the site's integrations.
- **Other header sources:** A web server, another plugin, reverse proxy or CDN may send the same header. Review all delivery layers and avoid conflicting policies.
- **Server-level scope:** Server rules can affect static files, cached responses and responses outside the public front end. Review advanced policies before applying them at server scope.

## Multisite

The plugin can be network-activated. Settings and CSP reports are stored per site. Automatic `.htaccess` management is not available on Multisite; PHP delivery remains available, and manual Nginx/IIS guidance can be reviewed where relevant.

## Development

The repository includes Composer, Node.js, PHPUnit, JavaScript tests, PHP/JavaScript/CSS linting, translation scripts and ZIP packaging.

**Development requirements:**

- PHP 7.4 or later and Composer.
- Node.js 20 or later (the CI workflow currently uses Node.js 22.19).
- npm 10 or later.
- WP-CLI for the WordPress translation commands.

Install dependencies:

```bash
composer install
npm ci
```

Run linting and tests:

```bash
npm run lint
composer test
npm test
```

Generate and update translations:

```bash
npm run make-pot
npm run update-po
npm run make-mo
```

Build and package:

```bash
npm run build
```

To create the distribution ZIP without running the complete build sequence:

```bash
npm run zip
```

The build validates Composer configuration, runs linting and tests, then creates the installation ZIP. GitHub Actions also runs PHP tests on PHP 7.4 and 8.4 and WordPress integration checks using WordPress 6.6 and the latest available WordPress release.

## Translation maintenance

The translation template is `languages/playful-sparkle-security-headers.pot`. Update existing PO files incrementally after source changes; source line-number changes alone do not require retranslating unchanged strings.

Bundled translations are provided for German (`de_DE`), Hungarian (`hu_HU`) and Slovak (`sk_SK`). The repository includes PO and MO files for these locales.

## Support and security reports

For support requests and bug reports, use the [GitHub issue tracker](https://github.com/playfulsparkle/playful-sparkle-security-headers/issues) or contact [Playful Sparkle](https://playfulsparkle.com/) at [hello@playfulsparkle.com](mailto:hello@playfulsparkle.com).

Please report exploitable security vulnerabilities privately by email rather than posting exploit details in a public issue.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
