<?php

use PHPUnit\Framework\TestCase;
use PlayfulSparkle\SecurityHeaders\Admin;
use PlayfulSparkle\SecurityHeaders\Reports;
use PlayfulSparkle\SecurityHeaders\Server_Delivery;
use PlayfulSparkle\SecurityHeaders\Settings;

/**
 * PHPUnit coverage for settings, reporting, delivery and administration behavior.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */
final class SecurityHeadersTest extends TestCase {
	/**
	 * Verify notification report pagination and invalid-page clamping.
	 *
	 * @return void
	 */
	public function test_recent_reports_are_paginated_and_invalid_pages_are_clamped(): void {
		$render = new \ReflectionMethod( Admin::class, 'render_notifications' );
		if ( PHP_VERSION_ID < 80500 ) {
			$render->setAccessible( true );
		}

		$original_get = $_GET;
		$original_options = $GLOBALS['security_headers_test_options'];
		$reports = array();
		for ( $i = 1; $i <= 45; ++$i ) {
			$reports[] = array( 'directive' => sprintf( 'report-%02d', $i ) );
		}
		$GLOBALS['security_headers_test_options'][ Reports::OPTION_NAME ] = $reports;
		/**
		 * Render notification report rows and return their visible text.
		 *
		 * @return string[] Parsed table-row text.
		 */
		$render_rows = static function () use ( $render ): array {
			ob_start();
			$render->invoke( null );
			$html = ob_get_clean();
			$document = new \DOMDocument();
			$document->loadHTML( $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING );
			$xpath = new \DOMXPath( $document );
			$rows = array();
			foreach ( $xpath->query( '//table[thead/tr/th[normalize-space(.)="Directive"]]/tbody/tr' ) as $row ) {
				$rows[] = trim( $row->textContent );
			}
			return $rows;
		};

		try {
			$cases = array(
				array( '1', 1, 20 ),
				array( '2', 21, 20 ),
				array( '3', 41, 5 ),
				array( '999', 41, 5 ),
				array( '0', 1, 20 ),
				array( '-1', 1, 20 ),
				array( 'abc', 1, 20 ),
				array( array( '2' ), 1, 20 ),
			);
			foreach ( $cases as $case ) {
				$_GET['reports_page'] = $case[0];
				$rows = $render_rows();
				$this->assertCount( $case[2], $rows );
				preg_match_all( '/\breport-\d{2}\b/', implode( "\n", $rows ), $matches );
				$expected = array_map(
					/**
					 * Format one report directive label from a numeric index.
					 *
					 * @param int $number Report index.
					 * @return string
					 */
					static function ( $number ) {
						return sprintf( 'report-%02d', $number );
					},
					range( $case[1], $case[1] + $case[2] - 1 )
				);
				$this->assertSame( $expected, $matches[0] );
			}

			$GLOBALS['security_headers_test_options'][ Reports::OPTION_NAME ] = array_slice( $reports, 0, 20 );
			$this->assertCount( 20, $render_rows() );

			$GLOBALS['security_headers_test_options'][ Reports::OPTION_NAME ] = array();
			$rows = $render_rows();
			$this->assertCount( 1, $rows );
			$this->assertStringContainsString( 'No CSP reports have been received.', $rows[0] );
		} finally {
			$_GET = $original_get;
			$GLOBALS['security_headers_test_options'] = $original_options;
		}
	}

	/**
	 * Verify the CSP reporting REST route accepts only POST requests.
	 *
	 * @return void
	 */
	public function test_csp_reporting_route_only_accepts_post(): void {
		Reports::register_route();
		list( $namespace, $route, $handlers ) = $GLOBALS['security_headers_test_rest_route'];

		$this->assertSame( 'playful-sparkle-security-headers/v1', $namespace );
		$this->assertSame( '/csp-report', $route );
		$this->assertCount( 1, $handlers );
		$this->assertSame( 'POST', $handlers[0]['methods'] );
		$this->assertSame( array( Reports::class, 'receive_report' ), $handlers[0]['callback'] );
		$this->assertSame( '__return_true', $handlers[0]['permission_callback'] );
	}

	/**
	 * Verify recognized web-server software families are detected.
	 *
	 * @return void
	 */
	public function test_detects_supported_server_families(): void {
		$this->assertSame( 'apache', Server_Delivery::detect_server( 'Apache/2.4.62' ) );
		$this->assertSame( 'litespeed', Server_Delivery::detect_server( 'LiteSpeed' ) );
		$this->assertSame( 'nginx', Server_Delivery::detect_server( 'nginx/1.26.0' ) );
		$this->assertSame( 'iis', Server_Delivery::detect_server( 'Microsoft-IIS/10.0' ) );
		$this->assertSame( 'unknown', Server_Delivery::detect_server( '' ) );
	}

	/**
	 * Verify server delivery includes only headers suitable for static server rules.
	 *
	 * @return void
	 */
	public function test_builds_only_static_safe_headers(): void {
		$settings = Settings::defaults();
		$settings['enable_hsts'] = true;
		$settings['hsts_max_age'] = 31536000;
		$settings['hsts_include_subdomains'] = true;
		$settings['hsts_preload'] = true;
		$settings['enable_permissions_policy'] = true;
		$settings['permissions_policy'] = 'camera=(), microphone=()';

		$headers = Server_Delivery::get_server_managed_headers( $settings );

		$this->assertSame( 'nosniff', $headers['X-Content-Type-Options'] );
		$this->assertSame( 'camera=(), microphone=()', $headers['Permissions-Policy'] );
		$this->assertSame( 'max-age=31536000; includeSubDomains; preload', $headers['Strict-Transport-Security'] );
		$this->assertArrayNotHasKey( 'Content-Security-Policy', $headers );
	}

	/**
	 * Verify invalid persisted values fall back to conservative settings.
	 *
	 * @return void
	 */
	public function test_rejects_invalid_stored_security_values(): void {
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = array(
			'hsts_max_age'       => '-1',
			'x_frame_options'    => 'ALLOW-FROM https://attacker.example',
			'csp_policy'         => "default-src 'self'\r\nX-Test: injected",
			'permissions_policy' => "camera=()\r\nX-Test: injected",
		);

		$stored = Settings::get();

		$this->assertSame( 300, $stored['hsts_max_age'] );
		$this->assertSame( 'SAMEORIGIN', $stored['x_frame_options'] );
		$this->assertSame( '', $stored['csp_policy'] );
		$this->assertSame( '', $stored['permissions_policy'] );
	}

	/**
	 * Verify duplicate CSP source tokens are removed during normalization.
	 *
	 * @return void
	 */
	public function test_removes_duplicate_csp_source_tokens(): void {
		$policy = "default-src 'self' https://cdn.example https://cdn.example; script-src 'self' 'self'";

		$this->assertSame(
			"default-src 'self' https://cdn.example; script-src 'self'",
			Settings::sanitize_csp_policy( $policy )
		);
	}

	/**
	 * Verify duplicate Permissions-Policy tokens are removed during normalization.
	 *
	 * @return void
	 */
	public function test_removes_duplicate_permissions_policy_tokens(): void {
		$policy = 'camera=("https://camera.example" "https://camera.example"), microphone=(*)';

		$this->assertSame(
			'camera=("https://camera.example"), microphone=(*)',
			Settings::sanitize_permissions_policy( $policy )
		);
	}

	/**
	 * Verify the managed Apache block replaces plugin rules without removing host rules.
	 *
	 * @return void
	 */
	public function test_managed_apache_block_preserves_and_replaces_host_rules(): void {
		$block = Server_Delivery::build_htaccess_block(
			array( 'X-Content-Type-Options' => 'nosniff' )
		);
		$original = "Options -Indexes\n# Host-owned rule\n";
		$updated = Server_Delivery::replace_managed_block( $original, $block );
		$stripped = Server_Delivery::strip_managed_block( $updated );

		$this->assertStringContainsString( '# BEGIN PLAYFUL_SPARKLE_SECURITY_HEADERS', $updated );
		$this->assertStringContainsString( 'Header always set X-Content-Type-Options "nosniff"', $updated );
		$this->assertStringContainsString( 'Options -Indexes', $updated );
		$this->assertTrue( $stripped['ok'] );
		$this->assertSame( $original, $stripped['contents'] );
	}

	/**
	 * Verify CSP audit comparison ignores plugin-appended reporting directives.
	 *
	 * @return void
	 */
	public function test_csp_delivery_comparison_ignores_appended_reporting_directives(): void {
		$method = new \ReflectionMethod( Admin::class, 'normalize_csp_comparison_value' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$configured = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'";
		$detected = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'; report-to playful-sparkle-security-headers-csp; report-uri http://127.0.0.1/wp-json/playful-sparkle-security-headers/v1/csp-report";

		$this->assertSame(
			$method->invoke( null, $configured ),
			$method->invoke( null, $detected )
		);
	}

	/**
	 * Verify delivery audit state is calculated independently per response target.
	 *
	 * @return void
	 */
	public function test_audit_evaluates_each_target_independently(): void {
		$method = new \ReflectionMethod( Admin::class, 'evaluate_audit_target' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$config = array( 'enabled' => true, 'value' => 'nosniff' );

		$frontend = $method->invoke( null, array( 'ok' => true ), array( 'nosniff' ), $config, 'X-Content-Type-Options' );
		$static = $method->invoke( null, array( 'ok' => true ), array(), $config, 'X-Content-Type-Options' );

		$this->assertSame( 'match', $frontend['state'] );
		$this->assertSame( 'missing', $static['state'] );
	}

	/**
	 * Verify normalized CSP report origins accept valid addresses and reject malformed values.
	 *
	 * @return void
	 */
	public function test_report_origins_accept_valid_addresses_and_reject_malformed_values(): void {
		$method = new \ReflectionMethod( Reports::class, 'origin_only' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}

		$this->assertSame( 'https://example.com', $method->invoke( null, 'https://example.com/path?q=1#fragment' ) );
		$this->assertSame( 'http://192.0.2.10:8080', $method->invoke( null, 'http://192.0.2.10:8080/path' ) );
		$this->assertSame( 'https://[2001:db8::1]:8443', $method->invoke( null, 'https://[2001:db8::1]:8443/path' ) );
		$this->assertSame( 'https://a.example', $method->invoke( null, 'https://a.example/path' ) );
		$this->assertSame( 'https://x1.ab-c.example', $method->invoke( null, 'https://x1.ab-c.example/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://user:pass@example.com/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://bad_host.example/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://-bad.example/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://bad-.example/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://999.1.1.1/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://example.com:70000/path' ) );
	}

	/**
	 * Verify settings updates invalidate delivery snapshots consistently.
	 *
	 * @return void
	 */
	public function test_settings_update_invalidates_snapshot_for_changed_and_unchanged_settings(): void {
		$original_options = $GLOBALS['security_headers_test_options'];
		$old = Settings::defaults();
		$old['enable_x_content_type_options'] = false;
		$new = Settings::defaults();
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $new;
		$GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = array();

		try {
			foreach ( array( $old, $new ) as $previous ) {
				$cached = Server_Delivery::get_response_managed_snapshot( $old );
				$this->assertArrayNotHasKey( 'X-Content-Type-Options', $cached['headers'] );

				Server_Delivery::settings_updated( $previous, $new );

				$updated = Server_Delivery::get_response_managed_snapshot();
				$this->assertSame( 'nosniff', $updated['headers']['X-Content-Type-Options'] );
			}
		} finally {
			$GLOBALS['security_headers_test_options'] = $original_options;
			Server_Delivery::invalidate_response_managed_snapshot();
		}
	}

	/**
	 * Verify conflicting audit states follow the documented precedence.
	 *
	 * @return void
	 */
	public function test_delivery_audit_status_precedence(): void {
		$method = new \ReflectionMethod( Admin::class, 'delivery_audit_status' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$config = array( 'enabled' => true );

		$cases = array(
			array( 'match', 'match', 'Enabled and detected with matching value' ),
			array( 'match', 'missing', 'Enabled and matching on the frontend only' ),
			array( 'match', 'mismatch', 'Enabled with a mismatched or conflicting value' ),
			array( 'match', 'conflict', 'Enabled with a mismatched or conflicting value' ),
			array( 'inconclusive', 'match', 'Inconclusive because verification could not be completed' ),
		);

		foreach ( $cases as $case ) {
			$result = $method->invoke( null, $config, array(
				'frontend' => array( 'state' => $case[0], 'detected' => array() ),
				'static' => array( 'state' => $case[1], 'detected' => array() ),
			) );
			$this->assertSame( $case[2], $result['status'] );
		}
	}

	/**
	 * Verify multiple and duplicate detected CSP policies retain distinct status.
	 *
	 * @return void
	 */
	public function test_multiple_csp_policies_and_identical_duplicates_are_distinguished(): void {
		$method = new \ReflectionMethod( Admin::class, 'evaluate_audit_target' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$config = array( 'enabled' => true, 'value' => "default-src 'self'" );

		$identical = $method->invoke( null, array( 'ok' => true ), array(
			"default-src 'self'",
			"default-src 'self'",
		), $config, 'Content-Security-Policy' );
		$this->assertSame( 'match', $identical['state'] );

		$additional = $method->invoke( null, array( 'ok' => true ), array(
			"default-src 'self'",
			"default-src 'none'",
		), $config, 'Content-Security-Policy' );
		$this->assertSame( 'additional', $additional['state'] );
	}

	/**
	 * Verify CSP multiplicity preserves report-only and missing-policy distinctions.
	 *
	 * @return void
	 */
	public function test_csp_multiplicity_preserves_report_only_and_missing_configured_policy(): void {
		$method = new \ReflectionMethod( Admin::class, 'evaluate_audit_target' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$config = array( 'enabled' => true, 'value' => "default-src 'self'" );

		$report_only = $method->invoke( null, array( 'ok' => true ), array(
			"default-src 'self'",
			"default-src 'none'",
		), $config, 'Content-Security-Policy-Report-Only' );
		$this->assertSame( 'additional', $report_only['state'] );
		$this->assertCount( 2, $report_only['detected'] );

		$missing = $method->invoke( null, array( 'ok' => true ), array(
			"default-src 'none'",
			"object-src 'none'",
		), $config, 'Content-Security-Policy' );
		$this->assertSame( 'mismatch', $missing['state'] );
	}

	/**
	 * Verify delivery probes distinguish successful, redirected and failed responses.
	 *
	 * @return void
	 */
	public function test_audit_http_status_handling_distinguishes_success_redirect_and_failure(): void {
		$method = new \ReflectionMethod( Admin::class, 'bounded_same_origin_request' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}

		$GLOBALS['security_headers_test_http_response'] = array(
			'response' => array( 'code' => 200 ),
			'headers' => array( 'X-Test' => 'yes' ),
		);
		$success = $method->invoke( null, 'https://example.test/' );
		$this->assertTrue( $success['ok'] );

		$GLOBALS['security_headers_test_http_response'] = array(
			'response' => array( 'code' => 302 ),
			'headers' => array(),
		);
		$redirect = $method->invoke( null, 'https://example.test/' );
		$this->assertFalse( $redirect['ok'] );
		$this->assertStringContainsString( 'redirect status', $redirect['error'] );

		$GLOBALS['security_headers_test_http_response'] = array(
			'response' => array( 'code' => 500 ),
			'headers' => array(),
		);
		$failure = $method->invoke( null, 'https://example.test/' );
		$this->assertFalse( $failure['ok'] );
		unset( $GLOBALS['security_headers_test_http_response'] );
	}

	/**
	 * Verify a failed transient counter write rejects the report request.
	 *
	 * @return void
	 */
	public function test_failed_transient_counter_write_rejects_request(): void {
		$GLOBALS['security_headers_test_transient_write_failure'] = true;
		unset( $GLOBALS['security_headers_test_transients']['test-rate-key'] );

		$method = new \ReflectionMethod( Reports::class, 'increment_counter' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}

		$this->assertFalse( $method->invoke( null, 'test-rate-key', 30 ) );
		$this->assertArrayNotHasKey( 'test-rate-key', $GLOBALS['security_headers_test_transients'] );

		unset( $GLOBALS['security_headers_test_transient_write_failure'] );
	}

	/**
	 * Verify a failed transient write cannot bypass the global report limit.
	 *
	 * @return void
	 */
	public function test_failed_transient_write_does_not_bypass_global_limit(): void {
		$GLOBALS['security_headers_test_transient_write_failure'] = true;
		$transients = $GLOBALS['security_headers_test_transients'];
		unset( $GLOBALS['security_headers_test_transients']['playful_sparkle_security_headers_csp_global_rate'] );

		$method = new \ReflectionMethod( Reports::class, 'allow_request' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$remote_address = $_SERVER['REMOTE_ADDR'] ?? null;
		unset( $_SERVER['REMOTE_ADDR'] );
		try {
			$this->assertFalse( $method->invoke( null ) );
		} finally {
			unset( $GLOBALS['security_headers_test_transient_write_failure'] );
			$GLOBALS['security_headers_test_transients'] = $transients;
			if ( null !== $remote_address ) {
				$_SERVER['REMOTE_ADDR'] = $remote_address;
			}
		}
	}

	/**
	 * Verify failed external-object-cache increments reject report requests.
	 *
	 * @return void
	 */
	public function test_external_object_cache_failed_increment_is_rejected(): void {
		$GLOBALS['security_headers_test_external_cache'] = true;
		$GLOBALS['security_headers_test_cache_incr_result'] = false;
		$GLOBALS['security_headers_test_cache']['test-rate-key'] = 1;
		$GLOBALS['security_headers_test_cache_expirations']['test-rate-key'] = time() + 60;

		$method = new \ReflectionMethod( Reports::class, 'increment_counter' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}

		$result = $method->invoke( null, 'test-rate-key', 30 );
		unset(
			$GLOBALS['security_headers_test_external_cache'],
			$GLOBALS['security_headers_test_cache_incr_result'],
			$GLOBALS['security_headers_test_cache']['test-rate-key'],
			$GLOBALS['security_headers_test_cache_expirations']['test-rate-key']
		);
		$this->assertFalse( $result );
	}

	/**
	 * Verify transient report counters retain a fixed sixty-second window.
	 *
	 * @return void
	 */
	public function test_transient_counter_uses_fixed_sixty_second_window(): void {
		$property = new \ReflectionProperty( Reports::class, 'rate_limit_now_override' );
		if ( PHP_VERSION_ID < 80500 ) {
			$property->setAccessible( true );
		}
		$method = new \ReflectionMethod( Reports::class, 'increment_counter' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		unset( $GLOBALS['security_headers_test_transients']['fixed-window-key'] );

		$property->setValue( null, 1000 );
		$this->assertTrue( $method->invoke( null, 'fixed-window-key', 30 ) );
		$first = $GLOBALS['security_headers_test_transients']['fixed-window-key'];
		$this->assertSame( 1060, $first['expires'] );

		$property->setValue( null, 1010 );
		$this->assertTrue( $method->invoke( null, 'fixed-window-key', 30 ) );
		$second = $GLOBALS['security_headers_test_transients']['fixed-window-key'];
		$this->assertSame( 1060, $second['expires'] );
		$this->assertSame( 2, $second['count'] );

		$property->setValue( null, 1061 );
		$this->assertTrue( $method->invoke( null, 'fixed-window-key', 30 ) );
		$reset = $GLOBALS['security_headers_test_transients']['fixed-window-key'];
		$this->assertSame( 1121, $reset['expires'] );
		$this->assertSame( 1, $reset['count'] );

		$property->setValue( null, null );
	}

	/**
	 * Verify client and global rate-limit counter windows remain independent.
	 *
	 * @return void
	 */
	public function test_client_and_global_counter_windows_are_independent(): void {
		$property = new \ReflectionProperty( Reports::class, 'rate_limit_now_override' );
		if ( PHP_VERSION_ID < 80500 ) {
			$property->setAccessible( true );
		}
		$property->setValue( null, 2000 );
		$GLOBALS['security_headers_test_transients']['client-window'] = array( 'count' => 1, 'expires' => 2060 );
		$GLOBALS['security_headers_test_transients']['global-window'] = array( 'count' => 299, 'expires' => 2050 );

		$method = new \ReflectionMethod( Reports::class, 'counter_value' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$this->assertSame( 1, $method->invoke( null, 'client-window' ) );
		$this->assertSame( 299, $method->invoke( null, 'global-window' ) );

		$property->setValue( null, 2051 );
		$this->assertSame( 1, $method->invoke( null, 'client-window' ) );
		$this->assertSame( 0, $method->invoke( null, 'global-window' ) );
		$property->setValue( null, 2061 );
		$this->assertSame( 0, $method->invoke( null, 'client-window' ) );
		$property->setValue( null, null );
	}

	/**
	 * Verify the first external-cache increment preserves the window expiry.
	 *
	 * @return void
	 */
	public function test_external_object_cache_first_increment_preserves_initial_expiry(): void {
		$GLOBALS['security_headers_test_external_cache'] = true;
		unset( $GLOBALS['security_headers_test_cache_incr_result'] );
		unset( $GLOBALS['security_headers_test_cache']['object-window'] );
		unset( $GLOBALS['security_headers_test_cache_expirations']['object-window'] );

		$method = new \ReflectionMethod( Reports::class, 'increment_counter' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$this->assertTrue( $method->invoke( null, 'object-window', 30 ) );
		$expiry = $GLOBALS['security_headers_test_cache_expirations']['object-window'];

		$this->assertTrue( $method->invoke( null, 'object-window', 30 ) );
		$this->assertSame( $expiry, $GLOBALS['security_headers_test_cache_expirations']['object-window'] );
		$this->assertSame( 2, $GLOBALS['security_headers_test_cache']['object-window'] );

		unset( $GLOBALS['security_headers_test_external_cache'] );
		unset( $GLOBALS['security_headers_test_cache']['object-window'], $GLOBALS['security_headers_test_cache_expirations']['object-window'] );
	}


	/**
	 * Verify managed .htaccess block integrity detects external modifications.
	 *
	 * @return void
	 */
	public function test_managed_block_integrity_detects_external_modification(): void {
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'pssh-integrity-' . bin2hex( random_bytes( 6 ) );
		mkdir( $directory );
		$path = $directory . DIRECTORY_SEPARATOR . '.htaccess';
		$block = Server_Delivery::build_htaccess_block(
			array( 'X-Content-Type-Options' => 'nosniff' )
		);
		file_put_contents( $path, "Options -Indexes\n" . $block );

		$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
		$GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = array(
			'active'                 => true,
			'server'                 => 'apache',
			'managed_block_hash'     => hash( 'sha256', $block ),
			'file_path'              => $path,
			'path_hash'              => hash( 'sha256', wp_normalize_path( $path ) ),
			'installation_path_hash' => hash( 'sha256', wp_normalize_path( ABSPATH ) ),
			'home_option_hash'       => hash( 'sha256', '' ),
		);

		$method = new \ReflectionMethod( Server_Delivery::class, 'is_managed_block_current' );
		$property = new \ReflectionProperty( Server_Delivery::class, 'managed_block_current' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
			$property->setAccessible( true );
		}

		$state = $GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ];
		$property->setValue( null, null );
		$this->assertTrue( $method->invoke( null, $state ) );

		$state = $GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ];
		$property->setValue( null, null );
		$this->assertTrue( $method->invoke( null, $state ) );

		file_put_contents( $path, "Options -Indexes\n# externally modified\n" );
		clearstatcache( true, $path );
		$property->setValue( null, null );
		$this->assertFalse( $method->invoke( null, $state ) );

		unlink( $path );
		rmdir( $directory );
		unset( $GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] );
	}

	/**
	 * Verify legacy option migration preserves existing current settings.
	 *
	 * @return void
	 */
	public function test_migrates_legacy_settings_without_overwriting_current_settings(): void {
		unset( $GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] );
		$GLOBALS['security_headers_test_options']['pssh_settings'] = array(
			'csp_mode'   => 'report-only',
			'csp_policy' => "default-src 'self'",
		);

		Settings::migrate_legacy_options();

		$this->assertSame( 'report-only', get_option( Settings::OPTION_NAME )['csp_mode'] );
		$this->assertNull( get_option( 'pssh_settings', null ) );

		$current = array( 'csp_mode' => 'enforce', 'csp_policy' => "default-src 'self'" );
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $current;
		$GLOBALS['security_headers_test_options']['pssh_settings'] = array( 'csp_mode' => 'off' );
		Settings::migrate_legacy_options();

		$this->assertSame( $current, get_option( Settings::OPTION_NAME ) );
		$this->assertNull( get_option( 'pssh_settings', null ) );
	}
}
