# Playful Sparkle Security Headers

A free WordPress plugin for configuring HTTP security headers, HSTS and Content Security Policy through a familiar, native WordPress administration interface.

**Developer:** [Playful Sparkle](https://playfulsparkle.com/)
**Plugin slug / text domain:** `playful-sparkle-security-headers`
**Source repository:** [github.com/playfulsparkle/playful-sparkle-security-headers](https://github.com/playfulsparkle/playful-sparkle-security-headers)
**License:** GPL-2.0-or-later

All features are free. The plugin has no paid tier, activation key, license server, advertising, telemetry or mandatory external service.

## Features

- Configure `X-Content-Type-Options`, `Referrer-Policy` and `X-Frame-Options`.
- Configure HTTP Strict Transport Security (HSTS), with an explicit opt-in and safeguards for HTTPS, subdomains and preload.
- Configure Permissions-Policy using feature checkboxes and an editable policy field.
- Configure Cross-Origin-Opener-Policy (COOP), Cross-Origin-Resource-Policy (CORP) and Cross-Origin-Embedder-Policy (COEP).
- Configure Content Security Policy (CSP) in Report-Only or enforcing mode, with starter presets.
- Receive and review normalized CSP violation reports locally. Optionally receive rate-limited email notifications through WordPress mail.
- Review header settings, delivery state and diagnostics in a native WordPress administration interface.
- Optionally manage a marked `.htaccess` block on supported Apache and LiteSpeed single-site installations.
- Generate manual configuration samples for Nginx and Microsoft IIS.

## Requirements

- WordPress 6.6 or later.
- PHP 7.4 or later.
- HTTPS is required for browsers to honor HSTS. It is not required for the other baseline headers.
- Automatic `.htaccess` management requires a supported Apache/LiteSpeed front-facing server, a single-site WordPress installation, a writable website-root `.htaccess` file and WordPress direct filesystem access.

The plugin does not require Node.js, npm, Composer, JavaScript frameworks or external runtime libraries when installed on a WordPress site. Those tools are only used for development and quality checks.

## Installation

1. Download `playful-sparkle-security-headers.zip` from the [GitHub Releases](https://github.com/playfulsparkle/playful-sparkle-security-headers/releases) page or obtain it from the WordPress Plugin Directory when published.
2. In WordPress, open **Plugins → Add New Plugin → Upload Plugin**.
3. Select the ZIP, install it and activate **Playful Sparkle Security Headers**.
4. Open **Settings → Playful Sparkle Security Headers**.
5. Review the Dashboard and Settings tabs. HSTS and CSP are disabled by default; read their warnings before enabling them.
6. If you want server-level delivery on Apache or LiteSpeed, open the Delivery tab and explicitly apply the managed `.htaccess` configuration after reviewing the notice.

Activation does not modify `.htaccess`. Server-level configuration is an explicit administrator action.

## Administration

The plugin uses native WordPress administration patterns and provides these sections:

- **Dashboard:** Current configuration and delivery overview.
- **Settings:** Standard response headers, HSTS, Permissions-Policy and cross-origin policies.
- **Delivery:** PHP delivery status, optional Apache/LiteSpeed management, verification, removal and Nginx/IIS samples.
- **Content Security Policy:** CSP mode, policy presets, policy editor and reporting endpoint information.
- **Notifications:** Optional email alerts and locally stored CSP report summaries.
- **FAQ:** Explanations of the plugin's behavior and security-header limitations.

## Header delivery model

### WordPress / PHP delivery

By default, the plugin sends supported headers from WordPress-generated responses. This works when the request loads WordPress and PHP can still modify response headers.

### Apache and LiteSpeed

On supported single-site installations, an administrator can explicitly apply a plugin-managed block in the website-root `.htaccess` file. The plugin:

- Uses the WordPress Filesystem API and requires direct filesystem access.
- Preserves content outside its unique begin/end markers.
- Stores the original file contents for rollback.
- Verifies delivery against one cache-busted static WordPress asset on the configured WordPress site origin only before considering server delivery active. A filtered CDN or other cross-origin asset URL is rejected to avoid third-party verification requests.
- Synchronizes supported server-managed header settings after server-level delivery has been enabled.
- Falls back to PHP when the managed block is missing or no longer matches its verified state.
- Retains the backup if cleanup fails.

The verification request is a limited capability check. It is not a full scan of every route, status code, static file, cache, proxy or CDN. Another plugin or server rule can still add conflicting headers, so verify the actual public response.

The managed server block can cover compatible static files and cached responses handled by Apache/LiteSpeed without bootstrapping WordPress. It cannot configure an upstream CDN or a reverse proxy in front of the server.

The automatic server layer supports the plugin's server-compatible header set. `X-Frame-Options: DENY` remains PHP-managed in automatic mode to avoid applying a site-wide deny rule to WordPress previews. CSP and `Reporting-Endpoints` remain PHP-managed because they are tied to WordPress-generated HTML and reporting behavior. HSTS is written with an HTTPS-only Apache environment condition.

### Nginx, IIS and CDNs

The Delivery tab generates Nginx and IIS configuration samples from the currently saved settings. These samples are guidance only; the hosting administrator must merge and apply them in the correct server configuration. The plugin does not edit Nginx, IIS, hosting-panel, reverse-proxy or CDN configuration.

## Security guidance

Security headers are defense-in-depth. They do not replace secure application code, WordPress nonces, capability checks, software updates, backups, input validation, output escaping or other security controls. The plugin cannot repair CSRF vulnerabilities in other plugins.

### HSTS

HSTS is disabled by default. Enable it only after confirming that the site consistently works over HTTPS. Browsers retain an HSTS policy until its `max-age` expires, even if the plugin stops sending it. `includeSubDomains` affects every covered subdomain. The `preload` token has additional requirements and does not itself submit a domain to browser preload lists.

### Content Security Policy

CSP is disabled by default. Start in **Report-Only**, review reports, identify legitimate resource sources and test important workflows before switching to enforcement. A restrictive policy can block scripts, styles, frames, fonts, images, payment flows, analytics, embeds or editor features. CSP is not a substitute for application-level CSRF protection.

### Cross-origin policies

Permissions-Policy, COOP, CORP and COEP can affect browser features, third-party resources, authentication pop-ups and embedded content. They are configurable rather than enabled as restrictive defaults. Test each policy against the site's functionality before enforcing it, especially when using server-level delivery whose scope may include administration documents and static responses.

### Reporting and privacy

The CSP reporting endpoint accepts browser reports only when CSP is configured in Report-Only or Enforce mode. Reports are normalized before storage. The plugin keeps up to 100 report summaries; older records are displaced by newer reports. It does not apply time-based expiry. Stored summaries retain origins and policy directives, not full URLs, query strings, raw request bodies or raw visitor IP addresses. A short-lived keyed hash derived from the remote address may be used for rate limiting. Optional email alerts use the site's configured WordPress mail system.

## Translations

The text domain is `playful-sparkle-security-headers`. The source translation template is `languages/playful-sparkle-security-headers.pot`.

To add a bundled translation:

1. Generate or refresh the POT template after changing translatable source strings.
2. Create or update a PO file using the locale suffix, for example `languages/playful-sparkle-security-headers-sk_SK.po` for Slovak.
3. Compile it to `languages/playful-sparkle-security-headers-sk_SK.mo`.
4. Commit both PO and MO files. The installation packaging script includes `.po` and `.mo` files from `languages/`.

With WP-CLI installed, run these commands from the plugin root. Update each locale catalog after regenerating the POT template:

```bash
npm run make-pot
wp i18n update-po languages/playful-sparkle-security-headers.pot languages/playful-sparkle-security-headers-de_DE.po
wp i18n update-po languages/playful-sparkle-security-headers.pot languages/playful-sparkle-security-headers-hu_HU.po
wp i18n update-po languages/playful-sparkle-security-headers.pot languages/playful-sparkle-security-headers-sk_SK.po
npm run make-mo
```

WordPress.org language packs are handled by WordPress when the plugin is distributed through the Plugin Directory. The `/languages` directory also supports translations bundled with GitHub or manually installed ZIP releases. Use the exact text-domain and locale filename format; do not rename the text domain for individual languages.

See the [WordPress internationalization handbook](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/) and [WP-CLI i18n commands](https://developer.wordpress.org/cli/commands/i18n/).

## Development

### Requirements

- PHP 7.4 or later.
- Node.js 20 or later and npm 10 or later.
- Composer, if you want to run the PHPCS/WordPress Coding Standards checks.
- WP-CLI, if you want to generate or update translation catalogs.

### Install development dependencies

```bash
npm ci
composer install
```

Composer dependencies are development-only and are not included in the WordPress installation ZIP.

### Quality checks

```bash
npm run lint:php
npm run lint:js
npm test
npm run build
composer phpcs
```

`npm test` runs the PHP validation suite and JavaScript administration-helper tests. `npm run build` runs the project's lint and test checks and validates the release metadata and required source files. This is a PHP plugin; it has no JavaScript bundling step.

### Create the WordPress installation ZIP

```bash
npm run zip
```

The packaging script uses the `adm-zip` Node.js library. It stages the runtime PHP files, administration assets, `readme.txt`, the license and bundled PO/MO translations, then creates `dist/playful-sparkle-security-headers.zip` with the `playful-sparkle-security-headers/` plugin folder at the archive root. It verifies the required archive entries, enforces the 10 MB limit and writes a SHA-256 checksum. Development dependencies and test tooling are excluded from the installation ZIP.

## Support

For plugin support, bug reports or security concerns, contact [Playful Sparkle](https://playfulsparkle.com/) at [hello@playfulsparkle.com](mailto:hello@playfulsparkle.com).

Please do not publish an exploitable security issue in a public forum. Use the contact address to report it privately.

## License

Playful Sparkle Security Headers is licensed under the GNU General Public License, version 2 or (at your option) any later version. See [LICENSE](LICENSE).
