<?php
/**
 * Isolated regression tests for the security headers plugin.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

use PHPUnit\Framework\TestCase;
use PlayfulSparkle\SecurityHeaders\Admin;
use PlayfulSparkle\SecurityHeaders\Headers;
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
	 * Verify the Delivery tab loads its stylesheet only on the plugin page.
	 *
	 * @return void
	 */
	public function test_delivery_tab_enqueues_admin_styles(): void {
		$original_get = $_GET;
		$original_styles = $GLOBALS['security_headers_test_enqueued_styles'] ?? array();

		try {
			$_GET['tab'] = 'delivery';
			$GLOBALS['security_headers_test_enqueued_styles'] = array();

			Admin::enqueue_admin_assets( 'settings_page_unrelated' );
			$this->assertEmpty( $GLOBALS['security_headers_test_enqueued_styles'] );

			Admin::enqueue_admin_assets( 'settings_page_playful-sparkle-security-headers' );
			$this->assertStringEndsWith(
				'/assets/css/admin.css',
				$GLOBALS['security_headers_test_enqueued_styles']['playful-sparkle-security-headers-admin']
			);
		} finally {
			$_GET = $original_get;
			$GLOBALS['security_headers_test_enqueued_styles'] = $original_styles;
		}
	}

	/**
	 * Verify accessible permission controls, HSTS grouping, status, and focus styling.
	 *
	 * @return void
	 */
	public function test_accessible_settings_controls_and_analysis_status_are_rendered(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = array( 'permissions_policy' => 'camera=(self)' );
		try {
			$render = new \ReflectionMethod( Admin::class, 'render_settings' );
			if ( PHP_VERSION_ID < 80500 ) { $render->setAccessible( true ); }
			ob_start();
			$render->invoke( null );
			$html = ob_get_clean();
			$document = new \DOMDocument();
			$document->loadHTML( $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING );
			$xpath = new \DOMXPath( $document );
			$button = $xpath->query( '//*[@id="playful-sparkle-security-headers-permission-camera"]' )->item( 0 );
			$this->assertSame( 'Camera', trim( $button->textContent ) );
			$this->assertFalse( $button->hasAttribute( 'aria-label' ) );
			$this->assertSame( 'true', $button->getAttribute( 'aria-disabled' ) );
			$this->assertNotSame( '', $button->getAttribute( 'aria-describedby' ) );
			$this->assertSame( 1, $xpath->query( '//fieldset[legend[normalize-space(.)="Subdomains and preload"]]//input[contains(@name,"hsts_preload_confirm")]' )->length );

			$render = new \ReflectionMethod( Admin::class, 'render_dashboard' );
			if ( PHP_VERSION_ID < 80500 ) { $render->setAccessible( true ); }
			ob_start();
			$render->invoke( null );
			$document->loadHTML( ob_get_clean(), LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING );
			$xpath = new \DOMXPath( $document );
			$this->assertSame( 1, $xpath->query( '//*[@id="playful-sparkle-security-headers-csp-analysis-status" and @aria-live="polite"]' )->length );
			$this->assertSame( 0, $xpath->query( '//*[@id="playful-sparkle-security-headers-csp-analysis-results" and @aria-live]' )->length );
			$css = file_get_contents( dirname( __DIR__ ) . '/assets/css/admin.css' );
			$this->assertMatchesRegularExpression( '/\\.button(?:\\.active)?:focus-visible\\s*\\{[^}]*outline\\s*:/s', $css );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			Server_Delivery::invalidate_response_managed_snapshot();
		}
	}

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
	 * Verify multiline policies, invalid-value preservation, errors, and explicit clearing.
	 *
	 * @return void
	 */
	public function test_multiline_policies_are_normalized_and_invalid_policies_preserve_saved_values(): void {
		$original = $GLOBALS['security_headers_test_options'];
		$GLOBALS['security_headers_test_settings_errors'] = array();
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = array(
			'csp_policy' => "default-src 'self'",
			'csp_mode' => 'enforce',
			'permissions_policy' => 'camera=()',
		);
		try {
			$valid = Settings::sanitize( array(
				'csp_policy' => "default-src 'self';\r\n\tscript-src 'self'",
				'permissions_policy' => "camera=(),\n microphone=(self)",
			) );
			$this->assertSame( "default-src 'self'; script-src 'self'", $valid['csp_policy'] );
			$this->assertSame( 'camera=(), microphone=(self)', $valid['permissions_policy'] );

			$invalid = Settings::sanitize( array(
				'csp_policy' => "default-src 'self'; report-uri https://example.test",
				'csp_mode' => 'off',
				'permissions_policy' => 'camera=invalid',
			) );
			$this->assertSame( "default-src 'self'", $invalid['csp_policy'] );
			$this->assertSame( 'enforce', $invalid['csp_mode'] );
			$this->assertSame( 'camera=()', $invalid['permissions_policy'] );
			$this->assertCount( 2, $GLOBALS['security_headers_test_settings_errors'] );

			$controls = Settings::sanitize( array( 'csp_policy' => "\0", 'permissions_policy' => "\x0b" ) );
			$this->assertSame( "default-src 'self'", $controls['csp_policy'] );
			$this->assertSame( 'camera=()', $controls['permissions_policy'] );
			$this->assertCount( 4, $GLOBALS['security_headers_test_settings_errors'] );

			$cleared = Settings::sanitize( array( 'csp_policy' => " \n ", 'permissions_policy' => '' ) );
			$this->assertSame( '', $cleared['csp_policy'] );
			$this->assertSame( 'off', $cleared['csp_mode'] );
			$this->assertSame( '', $cleared['permissions_policy'] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $original;
		}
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
	 * Verify confirmation transitions and repeated sanitization preserve intended states.
	 *
	 * @return void
	 */
	public function test_existing_confirmed_settings_remain_enabled_and_sanitization_is_idempotent(): void {
		$options = $GLOBALS['security_headers_test_options'];
		try {
			$existing = Settings::defaults();
			$existing['csp_mode'] = 'enforce';
			$existing['csp_policy'] = "default-src 'self'";
			$existing['hsts_include_subdomains'] = true;
			$existing['hsts_max_age'] = 31536000;
			$existing['hsts_preload'] = true;
			$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $existing;
			$saved = Settings::sanitize( $existing );
			$this->assertSame( 'enforce', $saved['csp_mode'] );
			$this->assertTrue( $saved['hsts_preload'] );
			$disabled = Settings::sanitize( array( 'csp_mode' => 'off', 'hsts_preload' => false ) );
			$this->assertSame( 'off', $disabled['csp_mode'] );
			$this->assertFalse( $disabled['hsts_preload'] );

			unset( $GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] );
			$input = array(
				'csp_policy' => "default-src 'self'",
				'csp_mode' => 'enforce',
				'csp_enforce_confirm' => '1',
				'hsts_include_subdomains' => '1',
				'hsts_max_age' => '31536000',
				'hsts_preload' => '1',
				'hsts_preload_confirm' => '1',
			);
			$first = Settings::sanitize( $input );
			$this->assertSame( 'enforce', $first['csp_mode'] );
			$this->assertTrue( $first['hsts_preload'] );
			$this->assertSame( $first, Settings::sanitize( $first ) );
			unset( $input['csp_enforce_confirm'], $input['hsts_preload_confirm'] );
			$unconfirmed = Settings::sanitize( $input );
			$this->assertSame( 'report-only', $unconfirmed['csp_mode'] );
			$this->assertFalse( $unconfirmed['hsts_preload'] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
		}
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
	 * Verify block removal preserves surrounding LF and CRLF lines and is repeatable.
	 *
	 * @return void
	 */
	public function test_managed_block_removal_preserves_surrounding_lines(): void {
		$block = Server_Delivery::build_htaccess_block( array( 'X-Content-Type-Options' => 'nosniff' ) );
		foreach ( array( "\n", "\r\n" ) as $newline ) {
			$native_block = str_replace( "\n", $newline, $block );
			foreach ( array( '', 'Options -Indexes' . $newline ) as $before ) {
				foreach ( array( '', 'RewriteEngine On' . $newline ) as $after ) {
					foreach ( array( '', $newline ) as $separator ) {
						$contents = $before . $separator . $native_block . $after;
						$result = Server_Delivery::strip_managed_block( $contents );
						$this->assertTrue( $result['ok'] );
						$this->assertSame( $before . ( '' === $before ? $separator : '' ) . $after, $result['contents'] );
					}
				}
			}
			$original = 'Options -Indexes' . $newline . 'RewriteEngine On' . $newline;
			$updated = $original;
			for ( $i = 0; $i < 3; ++$i ) {
				$updated = Server_Delivery::replace_managed_block( $updated, $block );
			}
			$this->assertSame( $original, Server_Delivery::strip_managed_block( $updated )['contents'] );
		}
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
	 * Verify HSTS audit results explain the HTTP limitation without masking HTTPS results.
	 *
	 * @return void
	 */
	public function test_hsts_delivery_audit_explains_http_limitation(): void {
		$method = new \ReflectionMethod( Admin::class, 'build_delivery_audit_row' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$config = array( 'enabled' => true, 'value' => 'max-age=300' );
		$responses = array(
			'frontend' => array( 'ok' => true, 'headers' => array(), 'error' => '' ),
			'static' => array( 'ok' => true, 'headers' => array(), 'error' => '' ),
		);
		try {
			$GLOBALS['security_headers_test_home_url'] = 'http://example.test';
			$http = $method->invoke( null, 'Strict-Transport-Security', $config, $responses );
			$this->assertSame( 'HSTS cannot be verified over HTTP. Verify using an HTTPS site URL.', $http['status'] );
			$this->assertSame( 'warning', $http['status_type'] );

			$GLOBALS['security_headers_test_home_url'] = 'https://example.test';
			$https = $method->invoke( null, 'Strict-Transport-Security', $config, $responses );
			$this->assertSame( 'Enabled but not detected', $https['status'] );
		} finally {
			unset( $GLOBALS['security_headers_test_home_url'] );
		}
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
	 * Verify allowed origins, duplicate merging, batch filtering, and lock failure.
	 *
	 * @return void
	 */
	public function test_reports_require_site_origin_and_merge_duplicate_directive_and_blocked_origin(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$transients = $GLOBALS['security_headers_test_transients'];
		$settings = Settings::defaults();
		$settings['csp_mode'] = 'report-only';
		$settings['csp_policy'] = "default-src 'self'";
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $settings;
		unset( $GLOBALS['security_headers_test_options'][ Reports::OPTION_NAME ] );
		/**
		 * Fake database that reports successful advisory-lock operations.
		 */
		$GLOBALS['wpdb'] = new class() {
			public $options = 'wp_options';
			/**
			 * Return the query unchanged.
			 *
			 * @param string $query Query template.
			 * @param mixed ...$args Unused substitutions.
			 * @return string Original query.
			 */
			public function prepare( $query, ...$args ) { return $query; }
			/**
			 * Simulate successful lock acquisition and release.
			 *
			 * @param string $query Unused query.
			 * @return string Always 1.
			 */
			public function get_var( $query ) { return '1'; }
		};
		/**
		 * Build a legacy CSP report with a chosen document origin and disposition.
		 *
		 * @param string $origin Document origin.
		 * @param string $disposition Report disposition.
		 * @return array<string,array<string,string>> Legacy report payload.
		 */
		$report = static function ( $origin, $disposition = 'report' ) {
			return array( 'csp-report' => array(
				'document-uri' => $origin . '/page',
				'blocked-uri' => 'https://blocked.test/script.js',
				'effective-directive' => 'script-src',
				'disposition' => $disposition,
			) );
		};
		try {
			$this->assertTrue( is_wp_error( Reports::receive_report( new \WP_REST_Request( json_encode( $report( 'https://forged.test' ) ) ) ) ) );
			$this->assertFalse( get_option( Reports::OPTION_NAME, false ) );
			$first = Reports::receive_report( new \WP_REST_Request( json_encode( $report( 'https://example.test' ) ) ) );
			$this->assertInstanceOf( \WP_REST_Response::class, $first );
			$GLOBALS['security_headers_test_filters']['playful_sparkle_security_headers_report_allowed_origins'] = array( 'https://language.test' );
			$second = Reports::receive_report( new \WP_REST_Request( json_encode( $report( 'https://language.test', 'enforce' ) ) ) );
			$this->assertInstanceOf( \WP_REST_Response::class, $second );
			$stored = Reports::get_reports();
			$this->assertCount( 1, $stored );
			$this->assertSame( 1, $stored[0]['report_count'] );
			$this->assertSame( 1, $stored[0]['enforce_count'] );
			$batch = array(
				array( 'type' => 'csp-violation', 'body' => $report( 'https://language.test' )['csp-report'] ),
				array( 'type' => 'csp-violation', 'body' => $report( 'https://language.test' )['csp-report'] ),
				array( 'type' => 'csp-violation', 'body' => $report( 'https://forged.test' )['csp-report'] ),
			);
			$this->assertInstanceOf( \WP_REST_Response::class, Reports::receive_report( new \WP_REST_Request( json_encode( $batch ) ) ) );
			$stored = Reports::get_reports();
			$this->assertCount( 1, $stored );
			$this->assertSame( 3, $stored[0]['report_count'] );
			$this->assertSame( 1, $stored[0]['enforce_count'] );
			/**
			 * Fake database that refuses advisory-lock acquisition.
			 */
			$GLOBALS['wpdb'] = new class() {
				public $options = 'wp_options';
				/**
				 * Return the query unchanged.
				 *
				 * @param string $query Query template.
				 * @param mixed ...$args Unused substitutions.
				 * @return string Original query.
				 */
				public function prepare( $query, ...$args ) { return $query; }
				/**
				 * Simulate failure to acquire the lock.
				 *
				 * @param string $query Unused query.
				 * @return string Always 0.
				 */
				public function get_var( $query ) { return '0'; }
			};
			$this->assertTrue( is_wp_error( Reports::receive_report( new \WP_REST_Request( json_encode( $report( 'https://language.test' ) ) ) ) ) );
			$this->assertSame( 3, Reports::get_reports()[0]['report_count'] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			$GLOBALS['security_headers_test_transients'] = $transients;
			unset( $GLOBALS['wpdb'], $GLOBALS['security_headers_test_filters'] );
		}
	}

	/**
	 * Verify report submissions schedule one event and notification delivery is throttled.
	 *
	 * @return void
	 */
	public function test_report_notifications_are_sent_by_one_scheduled_event(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$transients = $GLOBALS['security_headers_test_transients'];
		$settings = Settings::defaults();
		$settings['csp_mode'] = 'report-only';
		$settings['csp_policy'] = "default-src 'self'";
		$settings['notifications_enabled'] = true;
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $settings;
		$GLOBALS['security_headers_test_scheduled'] = array();
		$GLOBALS['security_headers_test_mail'] = array();
		/**
		 * Fake database that reports successful advisory-lock operations.
		 */
		$GLOBALS['wpdb'] = new class() {
			public $options = 'wp_options';
			/**
			 * Return the query unchanged.
			 *
			 * @param string $query Query template.
			 * @param mixed ...$args Unused substitutions.
			 * @return string Original query.
			 */
			public function prepare( $query, ...$args ) { return $query; }
			/**
			 * Simulate successful lock acquisition and release.
			 *
			 * @param string $query Unused query.
			 * @return string Always 1.
			 */
			public function get_var( $query ) { return '1'; }
		};
		unset( $GLOBALS['security_headers_test_transients']['playful_sparkle_security_headers_notification_attempt'] );
		$body = json_encode( array( 'csp-report' => array(
			'document-uri' => 'https://example.test/page',
			'blocked-uri' => 'https://blocked.test/script',
			'effective-directive' => 'script-src',
		) ) );
		try {
			$this->assertInstanceOf( \WP_REST_Response::class, Reports::receive_report( new \WP_REST_Request( $body ) ) );
			$this->assertInstanceOf( \WP_REST_Response::class, Reports::receive_report( new \WP_REST_Request( $body ) ) );
			$this->assertCount( 1, $GLOBALS['security_headers_test_scheduled'] );
			$this->assertCount( 0, $GLOBALS['security_headers_test_mail'] );
			Reports::send_scheduled_notification();
			$this->assertCount( 1, $GLOBALS['security_headers_test_mail'] );
			Reports::send_scheduled_notification();
			$this->assertCount( 1, $GLOBALS['security_headers_test_mail'] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			$GLOBALS['security_headers_test_transients'] = $transients;
			unset( $GLOBALS['wpdb'], $GLOBALS['security_headers_test_scheduled'], $GLOBALS['security_headers_test_mail'] );
		}
	}

	/**
	 * Verify network deactivation clears notification events on each fake site.
	 *
	 * @return void
	 */
	public function test_network_deactivation_clears_notifications_on_every_site(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$GLOBALS['security_headers_test_multisite'] = true;
		$GLOBALS['security_headers_test_sites'] = array( 1 => array(), 2 => array() );
		$GLOBALS['security_headers_test_cleared_sites'] = array();
		try {
			Reports::deactivate( true );
			$this->assertSame( array( 1, 2 ), $GLOBALS['security_headers_test_cleared_sites'] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			unset( $GLOBALS['security_headers_test_multisite'], $GLOBALS['security_headers_test_sites'], $GLOBALS['security_headers_test_cleared_sites'], $GLOBALS['security_headers_test_current_site'], $GLOBALS['security_headers_test_site_stack'] );
		}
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
	 * Verify unknown and unsupported servers do not discard active delivery state.
	 *
	 * @return void
	 */
	public function test_settings_update_preserves_server_delivery_when_detection_or_apply_fails(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$server = $_SERVER;
		$old = Settings::defaults();
		$new = $old;
		$new['enable_referrer_policy'] = false;
		$state = array( 'active' => true, 'path_hash' => hash( 'sha256', 'other path' ), 'last_error' => '' );
		$backup = array( 'contents' => 'previous contents' );
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $new;
		$GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = $state;
		$GLOBALS['security_headers_test_options'][ Server_Delivery::BACKUP_OPTION ] = $backup;
		try {
			unset( $_SERVER['SERVER_SOFTWARE'] );
			Server_Delivery::settings_updated( $old, $new );
			$this->assertSame( $state, get_option( Server_Delivery::STATE_OPTION ) );
			$this->assertSame( $backup, get_option( Server_Delivery::BACKUP_OPTION ) );

			$_SERVER['SERVER_SOFTWARE'] = 'nginx';
			Server_Delivery::settings_updated( $old, $new );
			$after = get_option( Server_Delivery::STATE_OPTION );
			$this->assertTrue( $after['active'] );
			$this->assertNotSame( '', $after['last_error'] );
			$this->assertArrayNotHasKey( 'cleanup_pending', $after );
			$this->assertSame( $backup, get_option( Server_Delivery::BACKUP_OPTION ) );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			$_SERVER = $server;
			Server_Delivery::invalidate_response_managed_snapshot();
		}
	}

	/**
	 * Verify managed-header lookups reuse the response-local delivery state.
	 *
	 * @return void
	 */
	public function test_header_managed_status_reads_delivery_state_once_per_response(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = array();
		$GLOBALS['security_headers_test_option_reads'] = array();
		Server_Delivery::invalidate_response_managed_snapshot();
		try {
			$this->assertFalse( Server_Delivery::is_header_managed( 'X-Frame-Options' ) );
			$this->assertFalse( Server_Delivery::is_header_managed( 'Referrer-Policy' ) );
			$this->assertSame( 1, $GLOBALS['security_headers_test_option_reads'][ Server_Delivery::STATE_OPTION ] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			Server_Delivery::invalidate_response_managed_snapshot();
		}
	}

	/**
	 * Verify probe failure enables fallback and successful HTTP probes exclude HSTS.
	 *
	 * @return void
	 */
	public function test_failed_verification_disables_server_ownership_until_success_and_skips_http_hsts(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$server = $_SERVER;
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'pssh-verify-' . bin2hex( random_bytes( 6 ) );
		mkdir( $directory );
		$path = $directory . DIRECTORY_SEPARATOR . '.htaccess';
		$settings = Settings::defaults();
		$settings['enable_hsts'] = true;
		$headers = Server_Delivery::get_server_managed_headers( $settings );
		$block = Server_Delivery::build_htaccess_block( $headers );
		file_put_contents( $path, $block );
		$_SERVER['SERVER_SOFTWARE'] = 'Apache';
		$GLOBALS['security_headers_test_includes_url'] = 'http://example.test/wp-includes/';
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $settings;
		$GLOBALS['security_headers_test_options']['siteurl'] = 'http://example.test';
		$GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = array(
			'active' => true,
			'server' => 'apache',
			'managed_headers' => array_keys( $headers ),
			'settings_hash' => hash( 'sha256', wp_json_encode( $headers ) ),
			'managed_block_hash' => hash( 'sha256', $block ),
			'file_path' => $path,
			'path_hash' => hash( 'sha256', wp_normalize_path( $path ) ),
			'installation_path_hash' => hash( 'sha256', wp_normalize_path( ABSPATH ) ),
			'home_option_hash' => hash( 'sha256', '' ),
		);
		try {
			$GLOBALS['security_headers_test_http_response'] = new \WP_Error( 'transport', 'offline' );
			$this->assertTrue( is_wp_error( Server_Delivery::verify() ) );
			$state = get_option( Server_Delivery::STATE_OPTION );
			$this->assertTrue( $state['unverified'] );
			$this->assertNotSame( '', $state['last_error'] );
			$this->assertFalse( Server_Delivery::is_header_managed( 'X-Content-Type-Options' ) );

			$GLOBALS['security_headers_test_http_response'] = array( 'response' => array( 'code' => 200 ), 'headers' => $headers );
			$this->assertTrue( Server_Delivery::verify() );
			$state = get_option( Server_Delivery::STATE_OPTION );
			$this->assertFalse( $state['unverified'] );
			$this->assertNotContains( 'Strict-Transport-Security', $state['managed_headers'] );
			$this->assertTrue( Server_Delivery::is_header_managed( 'X-Content-Type-Options' ) );
			$this->assertFalse( Server_Delivery::is_header_managed( 'Strict-Transport-Security' ) );

			$headers['X-Content-Type-Options'] = array( 'nosniff', 'nosniff' );
			$GLOBALS['security_headers_test_http_response']['headers'] = $headers;
			$this->assertTrue( is_wp_error( Server_Delivery::verify() ) );
			$this->assertTrue( get_option( Server_Delivery::STATE_OPTION )['unverified'] );
			$this->assertFalse( Server_Delivery::is_header_managed( 'X-Content-Type-Options' ) );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			$_SERVER = $server;
			unset( $GLOBALS['security_headers_test_includes_url'], $GLOBALS['security_headers_test_http_response'] );
			Server_Delivery::invalidate_response_managed_snapshot();
			unlink( $path );
			rmdir( $directory );
		}
	}

	/**
	 * Verify a failed synchronization probe restores the prior block and retains backup.
	 *
	 * @return void
	 */
	public function test_failed_sync_probe_restores_previous_block_and_state(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$server = $_SERVER;
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'pssh-sync-' . bin2hex( random_bytes( 6 ) );
		mkdir( $directory );
		$GLOBALS['security_headers_test_home_path'] = $directory;
		$old = Settings::defaults();
		$new = $old;
		$new['enable_referrer_policy'] = false;
		$previous = "Options -Indexes\n" . Server_Delivery::build_htaccess_block( Server_Delivery::get_server_managed_headers( $old ) );
		$path = wp_normalize_path( trailingslashit( $directory ) . '.htaccess' );
		file_put_contents( $path, $previous );
		$state = array( 'active' => true, 'path_hash' => hash( 'sha256', $path ), 'last_error' => '' );
		$backup = array( 'contents' => "Options -Indexes\n", 'path_hash' => hash( 'sha256', $path ) );
		/**
		 * Direct filesystem fake for the failed-probe rollback test.
		 */
		$GLOBALS['wp_filesystem'] = new class() {
			/**
			 * Read test file contents.
			 *
			 * @param string $path File path.
			 * @return string|false File bytes or false.
			 */
			public function get_contents( $path ) { return file_get_contents( $path ); }
			/**
			 * Write test file contents, ignoring the supplied mode.
			 *
			 * @param string $path File path.
			 * @param string $contents File bytes.
			 * @param int $permissions Unused mode.
			 * @return bool Whether the write succeeded.
			 */
			public function put_contents( $path, $contents, $permissions ) { return false !== file_put_contents( $path, $contents ); }
			/**
			 * Return a fixed test file mode.
			 *
			 * @param string $path Unused file path.
			 * @return int Always 0644.
			 */
			public function getchmod( $path ) { return 0644; }
		};
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $new;
		$GLOBALS['security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = $state;
		$GLOBALS['security_headers_test_options'][ Server_Delivery::BACKUP_OPTION ] = $backup;
		$GLOBALS['security_headers_test_options']['siteurl'] = 'https://example.test';
		$GLOBALS['security_headers_test_includes_url'] = 'https://example.test/wp-includes/';
		$GLOBALS['security_headers_test_http_response'] = new \WP_Error( 'transport', 'offline' );
		$_SERVER['SERVER_SOFTWARE'] = 'Apache';
		try {
			Server_Delivery::settings_updated( $old, $new );
			$this->assertSame( $previous, file_get_contents( $path ) );
			$this->assertSame( $backup, get_option( Server_Delivery::BACKUP_OPTION ) );
			$after = get_option( Server_Delivery::STATE_OPTION );
			$this->assertTrue( $after['active'] );
			$this->assertNotSame( '', $after['last_error'] );
			$this->assertArrayNotHasKey( 'cleanup_pending', $after );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			$_SERVER = $server;
			unset( $GLOBALS['wp_filesystem'], $GLOBALS['security_headers_test_includes_url'], $GLOBALS['security_headers_test_http_response'], $GLOBALS['security_headers_test_home_path'] );
			Server_Delivery::invalidate_response_managed_snapshot();
			unlink( $path );
			if ( file_exists( $path . '.pssh.lock' ) ) {
				unlink( $path . '.pssh.lock' );
			}
			rmdir( $directory );
		}
	}

	/**
	 * Verify an occupied delivery lock prevents file updates.
	 *
	 * @return void
	 */
	public function test_server_delivery_refuses_update_when_another_operation_holds_lock(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$server = $_SERVER;
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'pssh-lock-' . bin2hex( random_bytes( 6 ) );
		mkdir( $directory );
		$path = $directory . DIRECTORY_SEPARATOR . '.htaccess';
		file_put_contents( $path, "Options -Indexes\n" );
		$lock = fopen( $path . '.pssh.lock', 'c' );
		flock( $lock, LOCK_EX );
		$GLOBALS['security_headers_test_home_path'] = $directory;
		/**
		 * Direct filesystem fake used while another operation holds the lock.
		 */
		$GLOBALS['wp_filesystem'] = new class() {
			/**
			 * Read test file contents.
			 *
			 * @param string $path File path.
			 * @return string|false File bytes or false.
			 */
			public function get_contents( $path ) { return file_get_contents( $path ); }
			/**
			 * Write test file contents, ignoring the supplied mode.
			 *
			 * @param string $path File path.
			 * @param string $contents File bytes.
			 * @param int $permissions Unused mode.
			 * @return bool Whether the write succeeded.
			 */
			public function put_contents( $path, $contents, $permissions ) { return false !== file_put_contents( $path, $contents ); }
		};
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = Settings::defaults();
		$GLOBALS['security_headers_test_options']['siteurl'] = 'https://example.test';
		$GLOBALS['security_headers_test_includes_url'] = 'https://example.test/wp-includes/';
		$GLOBALS['security_headers_test_http_response'] = array( 'response' => array( 'code' => 200 ), 'headers' => Server_Delivery::get_server_managed_headers() );
		$_SERVER['SERVER_SOFTWARE'] = 'Apache';
		try {
			$this->assertTrue( is_wp_error( Server_Delivery::apply() ) );
			$this->assertSame( "Options -Indexes\n", file_get_contents( $path ) );
		} finally {
			flock( $lock, LOCK_UN );
			fclose( $lock );
			unlink( $path . '.pssh.lock' );
			unlink( $path );
			rmdir( $directory );
			$GLOBALS['security_headers_test_options'] = $options;
			$_SERVER = $server;
			unset( $GLOBALS['wp_filesystem'], $GLOBALS['security_headers_test_home_path'], $GLOBALS['security_headers_test_includes_url'], $GLOBALS['security_headers_test_http_response'] );
			Server_Delivery::invalidate_response_managed_snapshot();
		}
	}

	/**
	 * Verify an intervening external edit prevents replacement and survives cleanup.
	 *
	 * @return void
	 */
	public function test_atomic_write_rejects_an_intervening_file_change(): void {
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'pssh-write-' . bin2hex( random_bytes( 6 ) );
		mkdir( $directory );
		$path = $directory . DIRECTORY_SEPARATOR . '.htaccess';
		file_put_contents( $path, "original\n" );
		/**
		 * Filesystem fake that changes the target during temporary-file staging.
		 */
		$filesystem = new class( $path ) {
			private $target;
			/**
			 * Retain the target to modify during staging.
			 *
			 * @param string $target Target path.
			 */
			public function __construct( $target ) { $this->target = $target; }
			/**
			 * Read test file contents.
			 *
			 * @param string $path File path.
			 * @return string|false File bytes or false.
			 */
			public function get_contents( $path ) { return file_get_contents( $path ); }
			/**
			 * Modify the target and write the staged file.
			 *
			 * @param string $path Temporary file path.
			 * @param string $contents Replacement bytes.
			 * @param int $permissions Unused mode.
			 * @return bool Whether the staged write succeeded.
			 */
			public function put_contents( $path, $contents, $permissions ) {
				file_put_contents( $this->target, "external change\n" );
				return false !== file_put_contents( $path, $contents );
			}
		};
		$method = new \ReflectionMethod( Server_Delivery::class, 'write_file' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		try {
			$this->assertFalse( $method->invoke( null, $filesystem, $path, "new\n", "original\n" ) );
			$this->assertSame( "external change\n", file_get_contents( $path ) );
			$this->assertCount( 1, array_diff( scandir( $directory ), array( '.', '..' ) ) );
		} finally {
			unlink( $path );
			rmdir( $directory );
		}
	}

	/**
	 * Verify atomic replacement preserves the original until rename and retains its mode.
	 *
	 * @return void
	 */
	public function test_atomic_write_keeps_original_visible_until_replacement(): void {
		$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'pssh-atomic-' . bin2hex( random_bytes( 6 ) );
		mkdir( $directory );
		$path = $directory . DIRECTORY_SEPARATOR . '.htaccess';
		file_put_contents( $path, "original\n" );
		$permissions = fileperms( $path ) & 07777;
		/**
		 * Filesystem fake that observes the target during temporary-file staging.
		 */
		$filesystem = new class( $path ) {
			private $target;
			public $observed;
			/**
			 * Retain the target to inspect during staging.
			 *
			 * @param string $target Target path.
			 */
			public function __construct( $target ) { $this->target = $target; }
			/**
			 * Read test file contents.
			 *
			 * @param string $path File path.
			 * @return string|false File bytes or false.
			 */
			public function get_contents( $path ) { return file_get_contents( $path ); }
			/**
			 * Observe the original target and write the staged replacement.
			 *
			 * @param string $path Temporary file path.
			 * @param string $contents Replacement bytes.
			 * @param int $permissions Unused mode.
			 * @return bool Whether the staged write succeeded.
			 */
			public function put_contents( $path, $contents, $permissions ) {
				$this->observed = file_get_contents( $this->target );
				return false !== file_put_contents( $path, $contents );
			}
		};
		$method = new \ReflectionMethod( Server_Delivery::class, 'write_file' );
		if ( PHP_VERSION_ID < 80500 ) { $method->setAccessible( true ); }
		try {
			$this->assertTrue( $method->invoke( null, $filesystem, $path, "replacement\n", "original\n" ) );
			$this->assertSame( "original\n", $filesystem->observed );
			$this->assertSame( "replacement\n", file_get_contents( $path ) );
			clearstatcache( true, $path );
			$this->assertSame( $permissions, fileperms( $path ) & 07777 );
			$this->assertCount( 1, array_diff( scandir( $directory ), array( '.', '..' ) ) );
		} finally {
			unlink( $path );
			rmdir( $directory );
		}
	}

	/**
	 * Verify preview framing/CSP omissions and normal CSP append behavior.
	 *
	 * @return void
	 */
	public function test_customizer_preview_does_not_send_framing_or_enforced_csp_and_normal_csp_is_appended(): void {
		$options = $GLOBALS['security_headers_test_options'];
		$settings = Settings::defaults();
		$settings['x_frame_options'] = 'DENY';
		$settings['csp_mode'] = 'enforce';
		$settings['csp_policy'] = "default-src 'self'; frame-ancestors 'none'";
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $settings;
		$sent = new \ReflectionProperty( Headers::class, 'sent' );
		if ( PHP_VERSION_ID < 80500 ) {
			$sent->setAccessible( true );
		}
		try {
			foreach ( array( true, false ) as $preview ) {
				$GLOBALS['security_headers_test_customize_preview'] = $preview;
				$GLOBALS['security_headers_test_sent_headers'] = array();
				$sent->setValue( null, false );
				Headers::send();
				$headers = $GLOBALS['security_headers_test_sent_headers'];
				$framing = array_values( array_filter( $headers, /**
				 * Select recorded X-Frame-Options header operations.
				 *
				 * @param array $header Header line and replacement flag.
				 * @return bool Whether the operation targets framing.
				 */
				static function ( $header ) { return 0 === strpos( $header[0], 'X-Frame-Options:' ); } ) );
				$csp = array_values( array_filter( $headers, /**
				 * Select recorded enforced CSP header operations.
				 *
				 * @param array $header Header line and replacement flag.
				 * @return bool Whether the operation targets enforced CSP.
				 */
				static function ( $header ) { return 0 === strpos( $header[0], 'Content-Security-Policy:' ); } ) );
				if ( $preview ) {
					$this->assertCount( 0, $framing );
					$this->assertCount( 0, $csp );
				} else {
					$this->assertSame( array( 'X-Frame-Options: DENY', true ), $framing[0] );
					$this->assertCount( 1, $csp );
					$this->assertFalse( $csp[0][1] );
				}
			}
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
			unset( $GLOBALS['security_headers_test_customize_preview'], $GLOBALS['security_headers_test_sent_headers'] );
			$sent->setValue( null, false );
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
		$writes = $GLOBALS['security_headers_test_option_writes'];
		$this->assertTrue( $method->invoke( null, $state ) );
		$this->assertSame( $writes, $GLOBALS['security_headers_test_option_writes'] );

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
		unset( $GLOBALS['security_headers_test_options']['playful_sparkle_security_headers_migration_version'] );
		unset( $GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] );
		$GLOBALS['security_headers_test_options']['pssh_settings'] = array(
			'csp_mode'   => 'report-only',
			'csp_policy' => "default-src 'self'",
		);

		Settings::migrate_legacy_options();

		$this->assertSame( 'report-only', get_option( Settings::OPTION_NAME )['csp_mode'] );
		$this->assertNull( get_option( 'pssh_settings', null ) );

		$current = array( 'csp_mode' => 'enforce', 'csp_policy' => "default-src 'self'" );
		unset( $GLOBALS['security_headers_test_options']['playful_sparkle_security_headers_migration_version'] );
		$GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] = $current;
		$GLOBALS['security_headers_test_options']['pssh_settings'] = array( 'csp_mode' => 'off' );
		Settings::migrate_legacy_options();

		$this->assertSame( $current, get_option( Settings::OPTION_NAME ) );
		$this->assertNull( get_option( 'pssh_settings', null ) );
	}

	/**
	 * Verify completed migration avoids subsequent legacy-option lookups.
	 *
	 * @return void
	 */
	public function test_legacy_migration_does_not_repeat_missing_option_lookups(): void {
		$options = $GLOBALS['security_headers_test_options'];
		try {
			unset( $GLOBALS['security_headers_test_options']['playful_sparkle_security_headers_migration_version'] );
			unset( $GLOBALS['security_headers_test_options']['pssh_settings'] );
			$GLOBALS['security_headers_test_option_reads'] = array();
			Settings::migrate_legacy_options();
			$reads = $GLOBALS['security_headers_test_option_reads']['pssh_settings'];
			Settings::migrate_legacy_options();
			$this->assertSame( $reads, $GLOBALS['security_headers_test_option_reads']['pssh_settings'] );
		} finally {
			$GLOBALS['security_headers_test_options'] = $options;
		}
	}

	/**
	 * Verify uninstall removes plugin options from every fake multisite site.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 * @return void
	 */
	public function test_uninstall_cleans_each_multisite_site(): void {
		define( 'WP_UNINSTALL_PLUGIN', true );
		$GLOBALS['security_headers_test_multisite'] = true;
		$GLOBALS['security_headers_test_sites'] = array(
			1 => array( Settings::OPTION_NAME => array( 'csp_mode' => 'off' ), Reports::OPTION_NAME => array( 'report' ), Settings::MIGRATION_OPTION => 1 ),
			2 => array( Settings::OPTION_NAME => array( 'csp_mode' => 'off' ), Reports::OPTION_NAME => array( 'report' ), Settings::MIGRATION_OPTION => 1 ),
		);
		require dirname( __DIR__ ) . '/uninstall.php';
		foreach ( $GLOBALS['security_headers_test_sites'] as $options ) {
			$this->assertArrayNotHasKey( Settings::OPTION_NAME, $options );
			$this->assertArrayNotHasKey( Reports::OPTION_NAME, $options );
			$this->assertArrayNotHasKey( Settings::MIGRATION_OPTION, $options );
		}
	}
}
