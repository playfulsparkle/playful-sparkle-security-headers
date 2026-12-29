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
 * and request rates are therefore strictly limited.
 */
final class Reports {

	const OPTION_NAME = 'playful_sparkle_security_headers_csp_reports';

	const MAX_BODY_BYTES = 16384;

	const MAX_REPORTS = 100;

	const MAX_REPORTS_PER_REQUEST = 10;

	/**
	 * Register the public reporting route and admin actions.
	 *
	 * @return void
	 */
	public static function init(): void {
		add_action( 'rest_api_init', array( __CLASS__, 'register_route' ) );
		if ( is_admin() ) {
			add_action( 'admin_post_playful_sparkle_security_headers_clear_reports', array( __CLASS__, 'clear_reports_action' ) );
			add_action( 'admin_post_playful_sparkle_security_headers_send_test_email', array( __CLASS__, 'send_test_email_action' ) );
		}
	}

	/**
	 * Register a local endpoint compatible with Reporting API CSP reports.
	 *
	 * @return void
	 */
	public static function register_route(): void {
		// Register the read-only status endpoint unconditionally so administrators
		// can open the URL in a browser to verify REST routing. Reports are accepted
		// only while CSP reporting is enabled, as checked by receive_report().
		register_rest_route(
			'playful-sparkle-security-headers/v1',
			'/csp-report',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( __CLASS__, 'endpoint_status' ),
					'permission_callback' => '__return_true',
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( __CLASS__, 'receive_report' ),
					'permission_callback' => '__return_true',
				),
			)
		);
	}

	/**
	 * Return a non-sensitive status response for browser-based endpoint checks.
	 *
	 * Browsers submit CSP reports using POST. GET is intentionally read-only and
	 * returns status information rather than attempting to accept a report.
	 *
	 * @return WP_REST_Response
	 */
	public static function endpoint_status(): WP_REST_Response {
		$settings = Settings::get();
		$enabled  = in_array( $settings['csp_mode'], array( 'report-only', 'enforce' ), true ) && '' !== $settings['csp_policy'];

		return new WP_REST_Response(
			array(
				'name'                  => 'Playful Sparkle Security Headers CSP reporting endpoint',
				'status'                => $enabled ? 'ready' : 'disabled',
				'enabled'               => $enabled,
				'report_method'         => 'POST',
				'accepted_content_types' => array( 'application/reports+json', 'application/csp-report', 'application/json' ),
				'message'               => $enabled
					? __( 'The CSP reporting endpoint is ready to receive browser reports using POST.', 'playful-sparkle-security-headers' )
					: __( 'The endpoint is available, but CSP reporting is currently disabled. Enable CSP in Report-Only or Enforce mode to accept reports.', 'playful-sparkle-security-headers' ),
			),
			200,
			array( 'Cache-Control' => 'no-store, no-cache, must-revalidate, max-age=0' )
		);
	}

	/**
	 * Receive a CSP report without storing its raw payload or client IP address.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response|WP_Error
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

		$reports = array();

		foreach ( $raw_reports as $raw_report ) {
			$report = self::normalize_report( $raw_report );

			if ( empty( $report['directive'] ) && empty( $report['document_origin'] ) ) {
				continue;
			}

			$reports[] = $report;
		}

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

		self::store_reports( $reports );
		self::maybe_send_notification( $reports[0], $settings );

		return new WP_REST_Response(
			array(
				'received' => true,
				'stored'   => count( $reports ),
			),
			202
		);
	}

	/**
	 * Extract supported reports from legacy and Reporting API payloads.
	 *
	 * The Reporting API may batch multiple reports in one request. Process a
	 * bounded number so a single request cannot create unbounded work.
	 *
	 * @param array $decoded Decoded JSON.
	 * @return array<int,array>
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
	 * @param array $raw Raw report data.
	 * @return array<string,string>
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
	 * Find the first present string value in a report.
	 *
	 * @param array  $data Source array.
	 * @param array  $keys Candidate keys.
	 * @return string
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
	 * @return string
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
	 * Apply per-client and site-wide transient rate limits.
	 *
	 * The client address is hashed with a site secret and is never stored in
	 * the report record or as a transient value.
	 *
	 * @return bool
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
		if ( self::counter_value( 'playful_sparkle_security_headers_csp_global_rate' ) >= 300 ) {
			return false;
		}

		// Run bounded, throttled registry cleanup before incrementing counters
		// so cleanup can never erase a counter created by this request.
		self::maybe_cleanup_client_counters( $key );

		// Persistent object caches provide atomic add/increment operations.
		// Transients remain supported as a fallback; WordPress transient storage
		// cannot guarantee atomic read-modify-write across PHP processes.
		if ( '' !== $key && ! self::increment_counter( $key, 30 ) ) {
			return false;
		}
		if ( ! self::increment_counter( 'playful_sparkle_security_headers_csp_global_rate', 300 ) ) {
			return false;
		}

		return true;
	}

	private static function counter_value( string $key ): int {
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache()
			&& function_exists( 'wp_cache_get' )
		) {
			$value = wp_cache_get( $key, 'playful-sparkle-security-headers' );
			return false === $value ? 0 : (int) $value;
		}
		return (int) get_transient( $key );
	}

	private static function increment_counter( string $key, int $limit ): bool {
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache()
			&& function_exists( 'wp_cache_add' )
			&& function_exists( 'wp_cache_incr' )
		) {
			wp_cache_add( $key, 0, 'playful-sparkle-security-headers', MINUTE_IN_SECONDS );
			$count = wp_cache_incr( $key, 1, 'playful-sparkle-security-headers' );
			if ( false === $count ) {
				// A failed atomic increment must not silently bypass the limit.
				return false;
			}
			$count = (int) $count;
			if ( $count > $limit ) {
				return false;
			}
			return true;
		}

		$count = (int) get_transient( $key );
		if ( $count >= $limit ) {
			return false;
		}
		return false !== set_transient( $key, $count + 1, MINUTE_IN_SECONDS );
	}

	/**
	 * Perform throttled cleanup of the bounded keyed-counter registry.
	 *
	 * This registry is used only to find transient client keys for cleanup.
	 * It is not read or written on every report; cleanup is attempted at most
	 * every ten minutes. External object-cache keys expire independently.
	 *
	 * @param string $current_key Keyed client counter for the current request.
	 * @return void
	 */
	private static function maybe_cleanup_client_counters( string $current_key ): void {
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
			return;
		}

		$marker = 'playful_sparkle_security_headers_csp_counter_cleanup';
		if ( get_transient( $marker ) ) {
			return;
		}

		$registry = get_option( 'playful_sparkle_security_headers_csp_client_counters', array() );
		if ( ! is_array( $registry ) ) {
			$registry = array();
		}

		$now = time();
		$changed = false;
		foreach ( $registry as $key => $expires ) {
			if ( (int) $expires <= $now ) {
				delete_transient( $key );
				unset( $registry[ $key ] );
				$changed = true;
			}
		}

		if ( '' !== $current_key ) {
			$registry[ $current_key ] = $now + MINUTE_IN_SECONDS;
			$changed = true;
		}

		if ( count( $registry ) > 200 ) {
			$registry = array_slice( $registry, -200, 200, true );
			$changed = true;
		}

		if ( $changed ) {
			update_option( 'playful_sparkle_security_headers_csp_client_counters', $registry, false );
		}

		set_transient( $marker, 1, 10 * MINUTE_IN_SECONDS );
	}

	/**
	 * Store normalized reports in one option update with bounded retention.
	 *
	 * @param array<int,array<string,string>> $new_reports Normalized reports.
	 * @return void
	 */
	private static function store_reports( array $new_reports ): void {
		$stored = get_option( self::OPTION_NAME, array() );

		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		$stored = array_values( array_filter( $stored, 'is_array' ) );
		$reports = array_slice( array_merge( $new_reports, $stored ), 0, self::MAX_REPORTS );

		update_option( self::OPTION_NAME, $reports, false );
	}

	/**
	 * Send at most one notification per hour when notifications are enabled.
	 *
	 * @param array $report Normalized report.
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
	 * Return stored normalized reports.
	 *
	 * @return array<int,array<string,string>>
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
			);
		}

		return $reports;
	}

	/**
	 * Delete stored reports after an authorized admin action.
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
	 * Send a test notification to the configured recipient.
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
