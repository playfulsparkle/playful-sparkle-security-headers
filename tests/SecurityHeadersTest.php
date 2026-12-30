<?php

use PHPUnit\Framework\TestCase;
use PlayfulSparkle\SecurityHeaders\Admin;
use PlayfulSparkle\SecurityHeaders\Reports;
use PlayfulSparkle\SecurityHeaders\Server_Delivery;
use PlayfulSparkle\SecurityHeaders\Settings;

final class SecurityHeadersTest extends TestCase {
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

	public function test_detects_supported_server_families(): void {
		$this->assertSame( 'apache', Server_Delivery::detect_server( 'Apache/2.4.62' ) );
		$this->assertSame( 'litespeed', Server_Delivery::detect_server( 'LiteSpeed' ) );
		$this->assertSame( 'nginx', Server_Delivery::detect_server( 'nginx/1.26.0' ) );
		$this->assertSame( 'iis', Server_Delivery::detect_server( 'Microsoft-IIS/10.0' ) );
		$this->assertSame( 'unknown', Server_Delivery::detect_server( '' ) );
	}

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

	public function test_removes_duplicate_csp_source_tokens(): void {
		$policy = "default-src 'self' https://cdn.example https://cdn.example; script-src 'self' 'self'";

		$this->assertSame(
			"default-src 'self' https://cdn.example; script-src 'self'",
			Settings::sanitize_csp_policy( $policy )
		);
	}

	public function test_removes_duplicate_permissions_policy_tokens(): void {
		$policy = 'camera=("https://camera.example" "https://camera.example"), microphone=(*)';

		$this->assertSame(
			'camera=("https://camera.example"), microphone=(*)',
			Settings::sanitize_permissions_policy( $policy )
		);
	}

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

	public function test_multiple_csp_policies_are_not_a_single_match(): void {
		$method = new \ReflectionMethod( Admin::class, 'evaluate_audit_target' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$config = array( 'enabled' => true, 'value' => "default-src 'self'" );

		$result = $method->invoke(
			null,
			array( 'ok' => true ),
			array( "default-src 'self'", "default-src 'none'" ),
			$config,
			'Content-Security-Policy'
		);

		$this->assertSame( 'additional', $result['state'] );
	}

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

	public function test_response_managed_snapshot_invalidation_clears_all_caches(): void {
		$properties = array(
			'response_managed_headers',
			'response_managed_hash',
			'managed_block_current',
			'managed_block_current_key',
		);

		foreach ( $properties as $name ) {
			$property = new \ReflectionProperty( Server_Delivery::class, $name );
			if ( PHP_VERSION_ID < 80500 ) {
				$property->setAccessible( true );
			}
			$property->setValue( null, 'set' );
		}

		Server_Delivery::invalidate_response_managed_snapshot();

		$property_names = array(
			'response_managed_headers' => null,
			'response_managed_hash' => null,
			'managed_block_current' => null,
			'managed_block_current_key' => '',
		);
		foreach ( $property_names as $name => $expected ) {
			$property = new \ReflectionProperty( Server_Delivery::class, $name );
			if ( PHP_VERSION_ID < 80500 ) {
				$property->setAccessible( true );
			}
			$this->assertSame( $expected, $property->getValue( null ) );
		}
	}

	public function test_settings_update_invalidates_snapshot_for_changed_and_unchanged_settings(): void {
		$old = Settings::defaults();
		$new = Settings::defaults();
		Server_Delivery::settings_updated( $old, $new );

		$property = new \ReflectionProperty( Server_Delivery::class, 'response_managed_headers' );
		if ( PHP_VERSION_ID < 80500 ) {
			$property->setAccessible( true );
		}
		$this->assertNull( $property->getValue( null ) );

		$new['enable_x_content_type_options'] = true;
		Server_Delivery::settings_updated( $old, $new );
		$this->assertNull( $property->getValue( null ) );
	}

	public function test_diagnostic_nonce_is_localized_on_dashboard_and_csp_tabs(): void {
		$source = file_get_contents( dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-admin.php' );

		$this->assertStringContainsString( "array( 'dashboard', 'csp' )", $source );
		$this->assertStringContainsString( "wp_create_nonce( 'playful_sparkle_security_headers_dashboard_diagnostics' )", $source );
	}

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

	public function test_uninstall_removes_csp_client_counter_registry(): void {
		$source = file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );
		$this->assertStringNotContainsString( 'csp_client_counters', $source );
		$this->assertStringNotContainsString( 'csp_counter_cleanup', $source );
	}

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

	public function test_failed_transient_write_does_not_bypass_global_limit(): void {
		$GLOBALS['security_headers_test_transient_write_failure'] = true;

		$method = new \ReflectionMethod( Reports::class, 'allow_request' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}
		$_SERVER['REMOTE_ADDR'] = '192.0.2.50';

		$this->assertFalse( $method->invoke( null ) );

		unset( $GLOBALS['security_headers_test_transient_write_failure'], $_SERVER['REMOTE_ADDR'] );
	}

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

		$property->setValue( null, 2061 );
		$this->assertSame( 0, $method->invoke( null, 'client-window' ) );
		$this->assertSame( 0, $method->invoke( null, 'global-window' ) );
		$property->setValue( null, null );
	}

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


	public function test_translation_catalogs_contain_new_audit_status_strings(): void {
		$strings = array(
			'Frontend',
			'Static asset',
			'Matching value',
			'Header missing',
			'Mismatched value',
			'Conflicting values',
			'Verification inconclusive',
			'Enabled with a mismatched or conflicting value',
			'The target returned HTTP redirect status %d. Redirects are not followed during verification.',
		);

		$pot = file_get_contents( dirname( __DIR__ ) . '/languages/playful-sparkle-security-headers.pot' );
		foreach ( $strings as $string ) {
			$this->assertStringContainsString( 'msgid "' . $string . '"', $pot );
		}

		foreach ( array( 'de_DE', 'hu_HU', 'sk_SK' ) as $locale ) {
			$po = file_get_contents( dirname( __DIR__ ) . '/languages/playful-sparkle-security-headers-' . $locale . '.po' );
			foreach ( $strings as $string ) {
				$this->assertStringContainsString( 'msgid "' . $string . '"', $po );
			}
		}
	}

	public function test_new_interface_translations_are_populated(): void {
		$strings = array(
			'Verification failed.',
			'Enabled and matching on the frontend only',
			'Enabled and matching on the static asset only',
			'Configured policy present with additional policies',
			'Enabled and matching, with additional policies detected',
		);

		foreach ( array( 'de_DE', 'hu_HU', 'sk_SK' ) as $locale ) {
			$po = file_get_contents( dirname( __DIR__ ) . '/languages/playful-sparkle-security-headers-' . $locale . '.po' );
			foreach ( $strings as $string ) {
				$pattern = '/msgid "' . preg_quote( $string, '/' ) . '"\nmsgstr "([^"]*)"/';
				$this->assertMatchesRegularExpression( $pattern, $po );
				preg_match( $pattern, $po, $matches );
				$this->assertNotSame( '', $matches[1] ?? '', $locale . ' translation is empty: ' . $string );
			}
		}
	}

	public function test_managed_block_integrity_uses_cached_metadata_before_full_read(): void {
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
		$this->assertArrayHasKey( 'file_metadata', $state );
		$this->assertArrayHasKey( 'integrity_checked_at', $state );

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

	public function test_migrates_legacy_settings_without_overwriting_current_settings(): void {
		unset( $GLOBALS['security_headers_test_options'][ Settings::OPTION_NAME ] );
		$GLOBALS['security_headers_test_options']['pssh_settings'] = array(
			'csp_mode'   => 'report-only',
			'csp_policy' => "default-src 'self'",
		);

		Settings::migrate_legacy_options();

		$this->assertSame( 'report-only', get_option( Settings::OPTION_NAME )['csp_mode'] );
		$this->assertNull( get_option( 'pssh_settings', null ) );
	}
}
