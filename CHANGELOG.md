# Changelog

## 1.0.5

- Fixed PHPUnit test compatibility with array and object inputs in the WordPress sanitization stub.
- Locked development dependencies against the minimum supported PHP version.

## 1.0.4

- Added pagination and WordPress-style controls to the recent CSP reports list.
- Removed the diagnostic GET status response while retaining CSP report submission and rate limiting.
- Improved WordPress integration and JavaScript tests for endpoint behavior and admin functionality.

## 1.0.3

- Improved security header configuration and delivery, including cached managed-header snapshots, clearer frontend/static audit results, nonce and tab handling, and frontend-only loading outside the admin context.
- Hardened CSP reporting and rate limiting, with report-origin validation, transient write failure handling, external-cache counter rejection, and cleanup of CSP client counters during uninstall.
- Added comprehensive PHPUnit coverage for snapshot updates and invalidation, dashboard and CSP diagnostics, multiple CSP policies, audit status precedence, HTTP status handling, uninstall cleanup, and transient failure scenarios.
- Expanded test and build compatibility for JSON encoding, cache and transient handling, locked PHP dependencies, packaging exclusions, and translation catalogs.

## 1.0.2

- Added an on-demand Security Header Delivery Audit that compares configured values with headers detected on the frontend homepage and a representative same-origin static stylesheet.
- Added CSP Policy Analysis for configured and detected enforced and Report-Only policies, including directive parsing, selected policy recommendations, and grouped CSP violation summaries.
- Optimized managed `.htaccess` integrity checks to avoid unnecessary file-content reads and hashing when cached file metadata remains unchanged.

## 1.0.1

- Code cleanup.
- Updated WordPress naming conventions.

## 1.0.0

- Initial release.
