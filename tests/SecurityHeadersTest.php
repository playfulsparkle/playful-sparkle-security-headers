<?php

use PHPUnit\Framework\TestCase;
use PlayfulSparkle\SecurityHeaders\Admin;
use PlayfulSparkle\SecurityHeaders\Reports;
use PlayfulSparkle\SecurityHeaders\Server_Delivery;
use PlayfulSparkle\SecurityHeaders\Settings;

final class SecurityHeadersTest extends TestCase {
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

		$this->assertSame( 'conflict', $result['state'] );
	}

	public function test_report_origins_accept_valid_addresses_and_reject_malformed_values(): void {
		$method = new \ReflectionMethod( Reports::class, 'origin_only' );
		if ( PHP_VERSION_ID < 80500 ) {
			$method->setAccessible( true );
		}

		$this->assertSame( 'https://example.com', $method->invoke( null, 'https://example.com/path?q=1#fragment' ) );
		$this->assertSame( 'http://192.0.2.10:8080', $method->invoke( null, 'http://192.0.2.10:8080/path' ) );
		$this->assertSame( 'https://[2001:db8::1]:8443', $method->invoke( null, 'https://[2001:db8::1]:8443/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://user:pass@example.com/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://bad_host.example/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://999.1.1.1/path' ) );
		$this->assertSame( '', $method->invoke( null, 'https://example.com:70000/path' ) );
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
