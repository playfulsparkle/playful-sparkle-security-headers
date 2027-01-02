<?php
/**
 * Local Content Security Policy violation reporting.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

namespace PlayfulSparkle\SecurityHeaders;

use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Receives, normalizes, stores and optionally emails CSP violation summaries.
 *
 * The public endpoint is intentionally unauthenticated because browsers send
 * reports without a WordPress login. Payload size, accepted fields, retention,
 * and request rates are bounded. Reports are stored in an option, and optional
 * notifications are scheduled through WP-Cron.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */
final class Reports {

	const OPTION_NAME = 'playful_sparkle_security_headers_csp_reports';

	const MAX_BODY_BYTES = 16384;

	const MAX_REPORTS = 100;

	const MAX_REPORTS_PER_REQUEST = 10;

	const NOTIFICATION_HOOK = 'playful_sparkle_security_headers_send_report_notification';

	/** @var int|null Test override for transient counter expiration. */
	private static $rate_limit_now_override = null;

	/**
	 * Register REST, notification cron, and administrative action callbacks.
	 *
	 * @return void
	 */
	public static function init(): void {
		add_action( 'rest_api_init', array( __CLASS__, 'register_route' ) );
		add_action( self::NOTIFICATION_HOOK, array( __CLASS__, 'send_scheduled_notification' ) );
		if ( is_admin() ) {
			add_action( 'admin_post_playful_sparkle_security_headers_clear_reports', array( __CLASS__, 'clear_reports_action' ) );
			add_action( 'admin_post_playful_sparkle_security_headers_send_test_email', array( __CLASS__, 'send_test_email_action' ) );
		}
	}

	/**
	 * Register the unauthenticated POST endpoint on rest_api_init.
	 *
	 * Both legacy CSP reports and Reporting API CSP violation reports are
	 * accepted by receive_report().
	 *
	 * @return void
	 */
	public static function register_route(): void {
		register_rest_route(
			'playful-sparkle-security-headers/v1',
			'/csp-report',
			array(
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( __CLASS__, 'receive_report' ),
					'permission_callback' => '__return_true',
				),
			)
		);
	}

	/**
	 * Validate, rate-limit, and store a public CSP report request.
	 *
	 * Recognized reports require a directive and an allowed document origin.
	 * Origin matching is not authentication: clients can forge an allowed
	 * origin. Raw payloads and client IP addresses are not stored in records.
	 * A notification scheduling error can be returned after storage succeeds.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response|WP_Error Accepted response or a validation, rate-limit, or storage error.
	 */
	public static function receive_report( WP_REST_Request $request ) {
		$settings = Settings::get();

		if ( ! in_array( $settings['csp_mode'], array( 'report-only', 'enforce' ), true ) || '' === $settings['csp_policy'] ) {
			return new WP_Error(
				'playful_sparkle_security_headers_reporting_disabled',
				__( 'CSP reporting is disabled. Enable CSP in Report-Only or Enforce mode before submitting reports.', 'playful-sparkle-security-headers' ),
				array( 'status' => 410 )
			);
		}

		$content_type = $request->get_header( 'content-type' );
		$content_type = is_string( $content_type ) ? strtolower( trim( explode( ';', $content_type, 2 )[0] ) ) : '';
		$allowed_types = array( 'application/reports+json', 'application/csp-report', 'application/json' );

		if ( ! in_array( $content_type, $allowed_types, true ) ) {
			return new WP_Error(
				'playful_sparkle_security_headers_invalid_report_content_type',
				__( 'The report content type is not supported.', 'playful-sparkle-security-headers' ),
				array( 'status' => 415 )
			);
		}

		$body = $request->get_body();

		// WordPress/PHP may already have buffered the ingress body before this
		// application-level length check. It does not replace web-server or PHP
		// request-body limits, but avoids decoding or retaining oversized bodies
		// once WordPress exposes them to the plugin.

		if ( ! is_string( $body ) || '' === $body || strlen( $body ) > self::MAX_BODY_BYTES ) {
			return new WP_Error(
				'playful_sparkle_security_headers_invalid_report_size',
				__( 'The report payload is empty or too large.', 'playful-sparkle-security-headers' ),
				array( 'status' => 413 )
			);
		}

		$decoded = json_decode( $body, true );

		if ( ! is_array( $decoded ) ) {
			return new WP_Error(
				'playful_sparkle_security_headers_invalid_report',
				__( 'The report body must contain valid JSON.', 'playful-sparkle-security-headers' ),
				array( 'status' => 400 )
			);
		}

		$raw_reports = self::extract_reports( $decoded );

		if ( empty( $raw_reports ) ) {
			return new WP_Error(
				'playful_sparkle_security_headers_unsupported_report',
				__( 'The report format is not a supported CSP violation report.', 'playful-sparkle-security-headers' ),
				array( 'status' => 400 )
			);
		}

		/**
		 * Filter the document origins accepted by the public CSP report endpoint.
		 *
		 * URL paths are ignored when values are normalized to HTTP(S) origins.
		 *
		 * @param array<int,string> $origins URLs or origins; defaults to home_url().
		 */
		$allowed_origins = apply_filters( 'playful_sparkle_security_headers_report_allowed_origins', array( home_url( '/' ) ) );
		$allowed_origins = is_array( $allowed_origins ) ? $allowed_origins : array();
		$allowed_origins = self::normalize_allowed_origins( $allowed_origins );
		$reports = self::filter_allowed_reports( $raw_reports, $allowed_origins );

		if ( empty( $reports ) ) {
			return new WP_Error(
				'playful_sparkle_security_headers_missing_report_data',
				__( 'The report does not contain recognizable violation information.', 'playful-sparkle-security-headers' ),
				array( 'status' => 400 )
			);
		}

		if ( ! self::allow_request() ) {
			return new WP_Error(
				'playful_sparkle_security_headers_report_rate_limited',
				__( 'Too many reports were received. Try again later.', 'playful-sparkle-security-headers' ),
				array( 'status' => 429 )
			);
		}

		if ( ! self::store_reports( $reports ) ) {
			return new WP_Error(
				'playful_sparkle_security_headers_report_storage_busy',
				__( 'The report could not be stored. Try again later.', 'playful-sparkle-security-headers' ),
				array( 'status' => 503 )
			);
		}
		if ( ! self::schedule_notification( $settings ) ) {
			return new WP_Error(
				'playful_sparkle_security_headers_notification_schedule_failed',
				__( 'The report was stored, but its notification could not be scheduled.', 'playful-sparkle-security-headers' ),
				array( 'status' => 503 )
			);
		}

		return new WP_REST_Response(
			array(
				'received' => true,
				'stored'   => count( $reports ),
			),
			202
		);
	}

	/**
	 * Normalize filter-supplied report origins and discard invalid values.
	 *
	 * @param array<mixed> $origins Filter-supplied origins.
	 * @return array<int,string> Canonical HTTP(S) origins.
	 */
	private static function normalize_allowed_origins( array $origins ): array {
		$normalized = array();

		foreach ( $origins as $origin ) {
			if ( ! is_string( $origin ) ) {
				continue;
			}

			$origin = self::canonical_origin( $origin );
			if ( '' !== $origin ) {
				$normalized[] = $origin;
			}
		}

		return array_values( array_unique( $normalized ) );
	}

	/**
	 * Normalize and retain only reports matching an allowed document origin.
	 *
	 * @param array<int,array<mixed>> $raw_reports Supported raw report bodies.
	 * @param array<int,string>       $allowed_origins Canonical allowed origins.
	 * @return array<int,array<string,string>> Normalized accepted reports.
	 */
	private static function filter_allowed_reports( array $raw_reports, array $allowed_origins ): array {
		$reports = array();

		foreach ( $raw_reports as $raw_report ) {
			$report = self::normalize_report( $raw_report );
			$document_origin = self::canonical_origin( $report['document_origin'] );

			if ( '' === $document_origin
				|| ! in_array( $document_origin, $allowed_origins, true )
				|| '' === $report['directive']
			) {
				continue;
			}

			$reports[] = $report;
		}

		return $reports;
	}

	/**
	 * Extract supported reports from legacy and Reporting API payloads.
	 *
	 * The Reporting API may batch multiple reports in one request. Process a
	 * bounded number so a single request cannot create unbounded work.
	 *
	 * @param array<mixed> $decoded Decoded JSON object or batch.
	 * @return array<int,array<mixed>> Supported raw report bodies, limited for batches.
	 */
	private static function extract_reports( array $decoded ): array {
		if ( isset( $decoded['csp-report'] ) && is_array( $decoded['csp-report'] ) ) {
			return array( $decoded['csp-report'] );
		}

		if ( isset( $decoded['type'] ) && 'csp-violation' === $decoded['type'] && isset( $decoded['body'] ) && is_array( $decoded['body'] ) ) {
			return array( $decoded['body'] );
		}

		$reports = array();

		foreach ( $decoded as $item ) {
			if ( ! is_array( $item ) || ! isset( $item['type'], $item['body'] ) || 'csp-violation' !== $item['type'] || ! is_array( $item['body'] ) ) {
				continue;
			}

			$reports[] = $item['body'];

			if ( count( $reports ) >= self::MAX_REPORTS_PER_REQUEST ) {
				break;
			}
		}

		return $reports;
	}

	/**
	 * Normalize a report to a small, privacy-conscious record.
	 *
	 * Full URLs, query strings, fragments, IP addresses and raw JSON are not
	 * retained. Origins and directive identifiers are sufficient for triage.
	 *
	 * @param array<mixed> $raw Legacy or Reporting API report body.
	 * @return array{
	 *     time:string,
	 *     document_origin:string,
	 *     blocked_origin:string,
	 *     directive:string,
	 *     disposition:string,
	 *     status_code:string
	 * } Normalized report record.
	 */
	private static function normalize_report( array $raw ): array {
		$document = self::first_value( $raw, array( 'document-uri', 'documentURL', 'documentUrl' ) );
		$blocked  = self::first_value( $raw, array( 'blocked-uri', 'blockedURL', 'blockedUrl' ) );
		$directive = self::first_value( $raw, array( 'effective-directive', 'effectiveDirective', 'violated-directive', 'violatedDirective' ) );
		$disposition = self::first_value( $raw, array( 'disposition' ) );
		$status = self::first_value( $raw, array( 'status-code', 'statusCode' ) );

		$directive = strtolower( sanitize_key( $directive ) );
		$disposition = in_array( $disposition, array( 'enforce', 'report' ), true ) ? $disposition : 'report';
		$status_code = absint( $status );

		return array(
			'time'            => gmdate( 'Y-m-d H:i:s' ),
			'document_origin' => self::origin_only( $document ),
			'blocked_origin'  => self::origin_only( $blocked ),
			'directive'       => substr( $directive, 0, 100 ),
			'disposition'     => $disposition,
			'status_code'     => (string) ( $status_code >= 100 && $status_code <= 599 ? $status_code : 0 ),
		);
	}

	/**
	 * Find and sanitize the first present scalar value in a report.
	 *
	 * @param array<mixed> $data Source report body.
	 * @param string[]     $keys Candidate keys in priority order.
	 * @return string Sanitized first scalar value, truncated to 2048 bytes, or an empty string.
	 */
	private static function first_value( array $data, array $keys ): string {
		foreach ( $keys as $key ) {
			if ( isset( $data[ $key ] ) && is_scalar( $data[ $key ] ) ) {
				return substr( sanitize_text_field( (string) $data[ $key ] ), 0, 2048 );
			}
		}

		return '';
	}

	/**
	 * Reduce a URL to its origin, or retain a safe non-URL CSP source label.
	 *
	 * @param string $value URL or CSP source label.
	 * @return string HTTP(S) origin, recognized source label, or an empty string.
	 */
	private static function origin_only( string $value ): string {
		$value = trim( $value );

		if ( '' === $value ) {
			return '';
		}

		if ( in_array( $value, array( 'inline', 'eval', 'data', 'blob', 'filesystem', 'self' ), true ) ) {
			return $value;
		}

		$parts = wp_parse_url( $value );

		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) ) {
			// Unknown values may contain paths or query strings. Do not retain them.
			return '';
		}

		$scheme = strtolower( $parts['scheme'] );

		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return '';
		}

		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return '';
		}

		$host = strtolower( trim( (string) $parts['host'] ) );

		if ( '' === $host || strlen( $host ) > 253 ) {
			return '';
		}

		$is_ipv6 = false !== strpos( $host, ':' );
		if ( $is_ipv6 ) {
			$ip_host = trim( $host, '[]' );
			if ( ! filter_var( $ip_host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
				return '';
			}
			$host = '[' . strtolower( $ip_host ) . ']';
		} elseif ( false !== strpos( $host, '.' ) && filter_var( $host, FILTER_VALIDATE_IP ) ) {
			if ( ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
				return '';
			}
		} else {
			if ( preg_match( '/^[0-9.]+$/', $host ) ) {
				return '';
			}
			if ( strlen( $host ) > 253 ) {
				return '';
			}
			foreach ( explode( '.', $host ) as $label ) {
				if ( '' === $label || strlen( $label ) > 63
					|| 0 === preg_match( '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label )
				) {
					return '';
				}
			}
		}

		if ( isset( $parts['port'] ) ) {
			$port_number = (int) $parts['port'];
			if ( $port_number < 1 || $port_number > 65535 ) {
				return '';
			}
			$port = ':' . $port_number;
		} else {
			$port = '';
		}

		return $scheme . '://' . $host . $port;
	}

	/**
	 * Canonicalize an HTTP(S) origin for comparison.
	 *
	 * @param string $url URL or origin.
	 * @return string Canonical HTTP(S) origin without a default port, or an empty string.
	 */
	private static function canonical_origin( string $url ): string {
		$origin = self::origin_only( $url );
		$parts = wp_parse_url( $origin );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		if ( isset( $parts['port'] ) && ( ( 'https' === $parts['scheme'] && 443 === $parts['port'] ) || ( 'http' === $parts['scheme'] && 80 === $parts['port'] ) ) ) {
			return substr( $origin, 0, -strlen( ':' . $parts['port'] ) );
		}
		return $origin;
	}

	/**
	 * Apply per-client and site-wide report request limits.
	 *
	 * The client address is hashed with a site secret and is never stored in
	 * the report record or as a transient value. A persistent object cache uses
	 * atomic counters; transient-backed counters are best-effort.
	 *
	 * @return bool Whether the applicable client and global counters accepted the request.
	 */
	private static function allow_request(): bool {
		$address = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$key     = '';

		if ( filter_var( $address, FILTER_VALIDATE_IP ) ) {
			$secret = wp_salt( 'nonce' );
			$key    = 'playful_sparkle_security_headers_csp_ip_' . substr( hash_hmac( 'sha256', $address, $secret ), 0, 32 );
		}

		// Preflight both limits. A client already over its own limit must not
		// consume the site's shared request budget.
		if ( '' !== $key && self::counter_value( $key ) >= 30 ) {
			return false;
		}
		if ( self::counter_value( 'playful_sparkle_security_headers_csp_global_rate' ) >= 60 ) {
			return false;
		}

		// Persistent object caches provide atomic add/increment operations.
		// Transients remain supported as a fallback; WordPress transient storage
		// cannot guarantee atomic read-modify-write across PHP processes. Transient
		// counters store their original expiration and preserve remaining lifetime.
		if ( '' !== $key && ! self::increment_counter( $key, 30 ) ) {
			return false;
		}
		if ( ! self::increment_counter( 'playful_sparkle_security_headers_csp_global_rate', 60 ) ) {
			return false;
		}

		return true;
	}

	/**
	 * Read the current count for a report rate-limit counter.
	 *
	 * Uses the external object cache when available and falls back to a
	 * transient. Expired transient-shaped values are treated as having a zero
	 * count.
	 *
	 * @param string $key Rate-limit counter key.
	 * @return int Current counter value.
	 */
	private static function counter_value( string $key ): int {
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache()
			&& function_exists( 'wp_cache_get' )
		) {
			$value = wp_cache_get( $key, 'playful-sparkle-security-headers' );
			return false === $value ? 0 : (int) $value;
		}

		$value = get_transient( $key );
		if ( is_array( $value ) && isset( $value['count'] ) ) {
			if ( isset( $value['expires'] ) && (int) $value['expires'] <= self::rate_limit_now() ) {
				return 0;
			}
			return (int) $value['count'];
		}
		return (int) $value;
	}

	/**
	 * Atomically or best-effort increment a report rate-limit counter.
	 *
	 * External object caches use cache add/increment operations. Transient
	 * storage retains an explicit count and fixed sixty-second expiry because
	 * WordPress transient writes are not guaranteed to be atomic.
	 *
	 * @param string $key   Rate-limit counter key.
	 * @param int    $limit Maximum accepted count for the counter window.
	 * @return bool Whether the request may consume this counter.
	 */
	private static function increment_counter( string $key, int $limit ): bool {
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache()
			&& function_exists( 'wp_cache_add' )
			&& function_exists( 'wp_cache_incr' )
		) {
			$existing = wp_cache_get( $key, 'playful-sparkle-security-headers' );
			if ( false === $existing ) {
				if ( true !== wp_cache_add( $key, 1, 'playful-sparkle-security-headers', MINUTE_IN_SECONDS ) ) {
					$count = wp_cache_incr( $key, 1, 'playful-sparkle-security-headers' );
					if ( false === $count ) {
						return false;
					}
				} else {
					return true;
				}
			} else {
				$count = wp_cache_incr( $key, 1, 'playful-sparkle-security-headers' );
				if ( false === $count ) {
					return false;
				}
			}
			$count = (int) $count;
			if ( $count > $limit ) {
				return false;
			}
			return true;
		}

		$now = self::rate_limit_now();
		$value = get_transient( $key );
		$count = 0;
		$expires = $now + MINUTE_IN_SECONDS;

		if ( is_array( $value ) && isset( $value['count'], $value['expires'] ) ) {
			$count = (int) $value['count'];
			$expires = (int) $value['expires'];
			if ( $expires <= $now ) {
				$count = 0;
				$expires = $now + MINUTE_IN_SECONDS;
			}
		}

		if ( $count >= $limit ) {
			return false;
		}
		$remaining = max( 1, $expires - $now );
		return false !== set_transient(
			$key,
			array(
				'count' => $count + 1,
				'expires' => $expires,
			),
			$remaining
		);
	}

	/**
	 * Return the current time, allowing tests to control the rate-limit clock.
	 *
	 * @return int Unix timestamp used for rate-limit windows.
	 */
	private static function rate_limit_now(): int {
		return null !== self::$rate_limit_now_override
			? (int) self::$rate_limit_now_override
			: time();
	}

	/**
	 * Merge reports by directive and blocked origin under a database advisory lock.
	 *
	 * Disposition counters are aggregated, new records precede stored records,
	 * and storage is limited to MAX_REPORTS. The lock is released even when
	 * the option update fails.
	 *
	 * @param array<int,array<string,string>> $new_reports Normalized reports.
	 * @return bool Whether storage succeeded or already contained the resulting value.
	 */
	private static function store_reports( array $new_reports ): bool {
		global $wpdb;
		$lock_name = 'pssh_reports_' . substr( hash( 'sha256', $wpdb->options ), 0, 40 );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- MySQL advisory-lock queries must bypass the object cache.
		if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, 1 ) ) ) {
			return false;
		}
		try {
			$stored = get_option( self::OPTION_NAME, array() );
			$stored = is_array( $stored ) ? array_filter( $stored, 'is_array' ) : array();
			$merged = array();
			foreach ( array_merge( $new_reports, $stored ) as $report ) {
				$key = ( $report['directive'] ?? '' ) . "\n" . ( $report['blocked_origin'] ?? '' );
				$enforce_count = isset( $report['enforce_count'] ) ? max( 0, (int) $report['enforce_count'] ) : ( 'enforce' === ( $report['disposition'] ?? '' ) ? 1 : 0 );
				$report_count = isset( $report['report_count'] ) ? max( 0, (int) $report['report_count'] ) : ( 'enforce' === ( $report['disposition'] ?? '' ) ? 0 : 1 );
				if ( ! isset( $merged[ $key ] ) ) {
					$merged[ $key ] = $report;
					$merged[ $key ]['enforce_count'] = 0;
					$merged[ $key ]['report_count'] = 0;
				}
				$merged[ $key ]['enforce_count'] = min( 1000000000, $merged[ $key ]['enforce_count'] + $enforce_count );
				$merged[ $key ]['report_count'] = min( 1000000000, $merged[ $key ]['report_count'] + $report_count );
			}
			$reports = array_slice( array_values( $merged ), 0, self::MAX_REPORTS );
			$result = update_option( self::OPTION_NAME, $reports, false );
			return $result || get_option( self::OPTION_NAME, array() ) === $reports;
		} finally {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- MySQL advisory-lock queries must bypass the object cache.
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
		}
	}

	/**
	 * Schedule at most one notification without sending mail in the report request.
	 *
	 * Disabled notifications, a recent attempt, an invalid email, and an
	 * already-scheduled event are treated as successful no-ops.
	 *
	 * @param array<string,mixed> $settings Normalized plugin settings.
	 * @return bool Whether scheduling succeeded or was unnecessary.
	 */
	private static function schedule_notification( array $settings ): bool {
		if ( empty( $settings['notifications_enabled'] ) || get_transient( 'playful_sparkle_security_headers_notification_attempt' ) ) {
			return true;
		}
		if ( ! is_email( $settings['notification_email'] ) ) {
			return true;
		}
		if ( wp_next_scheduled( self::NOTIFICATION_HOOK ) ) {
			return true;
		}
		return (bool) wp_schedule_single_event( time() + 1, self::NOTIFICATION_HOOK ) || (bool) wp_next_scheduled( self::NOTIFICATION_HOOK );
	}

	/**
	 * Send the latest retained report when the notification cron hook fires.
	 *
	 * @return void
	 */
	public static function send_scheduled_notification(): void {
		$reports = self::get_reports();
		if ( ! empty( $reports ) ) {
			self::maybe_send_notification( $reports[0] );
		}
	}

	/**
	 * Remove pending notification events during plugin deactivation.
	 *
	 * Network deactivation visits sites in batches and restores the original
	 * site context after clearing each site's event.
	 *
	 * @param bool $network_wide Whether the network is being deactivated.
	 * @return void
	 */
	public static function deactivate( bool $network_wide = false ): void {
		if ( ! $network_wide || ! is_multisite() ) {
			wp_clear_scheduled_hook( self::NOTIFICATION_HOOK );
			return;
		}
		$offset = 0;
		do {
			$site_ids = get_sites( array( 'fields' => 'ids', 'number' => 100, 'offset' => $offset ) );
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				try {
					wp_clear_scheduled_hook( self::NOTIFICATION_HOOK );
				} finally {
					restore_current_blog();
				}
			}
			$offset += count( $site_ids );
		} while ( 100 === count( $site_ids ) );
	}

	/**
	 * Attempt to throttle enabled notifications to one mail attempt per hour.
	 *
	 * The throttle transient is written before wp_mail(), including when mail
	 * delivery subsequently fails; the transient write result is not checked.
	 *
	 * @param array<string,mixed>      $report Normalized report.
	 * @param array<string,mixed>|null $settings Optional settings snapshot; null reloads it.
	 * @return void
	 */
	private static function maybe_send_notification( array $report, $settings = null ): void {
		$settings = is_array( $settings ) ? $settings : Settings::get();

		if ( empty( $settings['notifications_enabled'] ) || get_transient( 'playful_sparkle_security_headers_notification_attempt' ) ) {
			return;
		}

		$recipient = isset( $settings['notification_email'] ) ? sanitize_email( $settings['notification_email'] ) : '';

		if ( ! is_email( $recipient ) ) {
			return;
		}

		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] Content Security Policy report received', 'playful-sparkle-security-headers' ),
			sanitize_text_field( get_bloginfo( 'name' ) )
		);

		$message = implode(
			"\n",
			array(
				__( 'A Content Security Policy violation report was received.', 'playful-sparkle-security-headers' ),
				'',
				sprintf(
					/* translators: %s: Content Security Policy directive name. */
					__( 'Directive: %s', 'playful-sparkle-security-headers' ),
					$report['directive'] ? $report['directive'] : __( 'Not supplied', 'playful-sparkle-security-headers' )
				),
				sprintf(
					/* translators: %s: Origin of the resource blocked by the Content Security Policy. */
					__( 'Blocked origin: %s', 'playful-sparkle-security-headers' ),
					$report['blocked_origin'] ? $report['blocked_origin'] : __( 'Not supplied', 'playful-sparkle-security-headers' )
				),
				sprintf(
					/* translators: %s: Origin of the document that reported the Content Security Policy violation. */
					__( 'Document origin: %s', 'playful-sparkle-security-headers' ),
					$report['document_origin'] ? $report['document_origin'] : __( 'Not supplied', 'playful-sparkle-security-headers' )
				),
				sprintf(
					/* translators: %s: Content Security Policy report disposition, such as report or enforce. */
					__( 'Disposition: %s', 'playful-sparkle-security-headers' ),
					$report['disposition']
				),
				'',
				admin_url( 'options-general.php?page=playful-sparkle-security-headers&tab=notifications' ),
			)
		);

		// Set the throttle before calling wp_mail() so a mail transport failure
		// cannot cause every incoming report to trigger another send attempt.
		set_transient( 'playful_sparkle_security_headers_notification_attempt', 1, HOUR_IN_SECONDS );

		wp_mail( $recipient, $subject, $message );
	}

	/**
	 * Read retained reports from the option and normalize their display fields.
	 *
	 * Older individual records without occurrence counts are treated as one
	 * occurrence of their stored disposition.
	 *
	 * @return array<int,array{
	 *     time:string,
	 *     document_origin:string,
	 *     blocked_origin:string,
	 *     directive:string,
	 *     disposition:string,
	 *     status_code:string,
	 *     enforce_count:int,
	 *     report_count:int
	 * }> At most MAX_REPORTS report summaries.
	 */
	public static function get_reports(): array {
		$stored = get_option( self::OPTION_NAME, array() );

		if ( ! is_array( $stored ) ) {
			return array();
		}

		$reports = array();

		foreach ( array_slice( $stored, 0, self::MAX_REPORTS ) as $item ) {
			if ( ! is_array( $item ) ) {
				continue;
			}

			$disposition = isset( $item['disposition'] ) && is_string( $item['disposition'] ) ? $item['disposition'] : 'report';

			if ( ! in_array( $disposition, array( 'enforce', 'report' ), true ) ) {
				$disposition = 'report';
			}

			$reports[] = array(
				'time'            => isset( $item['time'] ) && is_string( $item['time'] ) ? sanitize_text_field( $item['time'] ) : '',
				'document_origin' => isset( $item['document_origin'] ) && is_string( $item['document_origin'] ) ? self::origin_only( $item['document_origin'] ) : '',
				'blocked_origin'  => isset( $item['blocked_origin'] ) && is_string( $item['blocked_origin'] ) ? self::origin_only( $item['blocked_origin'] ) : '',
				'directive'       => isset( $item['directive'] ) && is_string( $item['directive'] ) ? substr( sanitize_key( $item['directive'] ), 0, 100 ) : '',
				'disposition'     => $disposition,
				'status_code'     => isset( $item['status_code'] ) && is_scalar( $item['status_code'] ) ? (string) min( 599, max( 0, absint( $item['status_code'] ) ) ) : '0',
				'enforce_count'   => isset( $item['enforce_count'] ) ? max( 0, (int) $item['enforce_count'] ) : ( 'enforce' === $disposition ? 1 : 0 ),
				'report_count'    => isset( $item['report_count'] ) ? max( 0, (int) $item['report_count'] ) : ( 'enforce' === $disposition ? 0 : 1 ),
			);
		}

		return $reports;
	}

	/**
	 * Handle the clear-reports admin-post action after capability and nonce checks.
	 *
	 * Deletes the report option, redirects to the notifications tab, and exits.
	 *
	 * @return void
	 */
	public static function clear_reports_action(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to perform this action.', 'playful-sparkle-security-headers' ) );
		}

		check_admin_referer( 'playful_sparkle_security_headers_clear_reports' );

		delete_option( self::OPTION_NAME );

		$redirect = admin_url( 'options-general.php?page=playful-sparkle-security-headers&tab=notifications&reports-cleared=1' );
		$redirect = add_query_arg( 'playful_sparkle_security_headers_notice_nonce', wp_create_nonce( 'playful_sparkle_security_headers_admin_notice' ), $redirect );

		wp_safe_redirect( $redirect );

		exit;
	}

	/**
	 * Handle the test-email admin-post action after capability and nonce checks.
	 *
	 * Attempts a test message, redirects with its result, and exits.
	 *
	 * @return void
	 */
	public static function send_test_email_action(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to perform this action.', 'playful-sparkle-security-headers' ) );
		}

		check_admin_referer( 'playful_sparkle_security_headers_send_test_email' );

		$settings  = Settings::get();

		$recipient = isset( $settings['notification_email'] ) ? sanitize_email( $settings['notification_email'] ) : '';

		$sent      = is_email( $recipient ) && wp_mail(
			$recipient,
			__( 'Playful Sparkle Security Headers: test notification', 'playful-sparkle-security-headers' ),
			__( 'Your WordPress site successfully requested a test notification from Playful Sparkle Security Headers.', 'playful-sparkle-security-headers' )
		);

		$flag = $sent ? 'test-sent' : 'test-failed';

		$redirect = admin_url( 'options-general.php?page=playful-sparkle-security-headers&tab=notifications&' . $flag . '=1' );
		$redirect = add_query_arg( 'playful_sparkle_security_headers_notice_nonce', wp_create_nonce( 'playful_sparkle_security_headers_admin_notice' ), $redirect );

		wp_safe_redirect( $redirect );

		exit;
	}
}
