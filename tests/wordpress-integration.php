<?php
/**
 * WordPress integration tests for Playful Sparkle Security Headers.
 * Run only against an isolated local WordPress database with WP-CLI.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) ) {
	fwrite( STDERR, "WordPress is not loaded.\n" );
	exit( 1 );
}

if ( '1' !== getenv( 'PSSH_INTEGRATION_DESTRUCTIVE' ) || 'local' !== wp_get_environment_type() ) {
	fwrite( STDERR, "Lifecycle tests require an isolated local WordPress installation and PSSH_INTEGRATION_DESTRUCTIVE=1.\n" );
	exit( 1 );
}

require_once ABSPATH . 'wp-admin/includes/plugin.php';

$failures = array();
/**
 * Add a failed assertion message to the integration-test accumulator.
 *
 * @param bool   $condition Whether the assertion passed.
 * @param string $message Failure description.
 * @return void
 */
$assert   = static function ( $condition, $message ) use ( &$failures ) {
	if ( ! $condition ) {
		$failures[] = $message;
	}
};

$route = '/playful-sparkle-security-headers/v1/csp-report';
$plugin = 'playful-sparkle-security-headers/playful-sparkle-security-headers.php';
$settings_option = \PlayfulSparkle\SecurityHeaders\Settings::OPTION_NAME;
$assert( is_plugin_active( $plugin ), 'The plugin was activated.' );
$assert( is_array( get_option( $settings_option, false ) ), 'Activation created the settings option.' );

\PlayfulSparkle\SecurityHeaders\Settings::register();
delete_option( $settings_option );
update_option(
	$settings_option,
	array(
		'csp_policy' => "default-src 'self'",
		'csp_mode' => 'enforce',
		'csp_enforce_confirm' => '1',
		'hsts_max_age' => '31536000',
		'hsts_include_subdomains' => '1',
		'hsts_preload' => '1',
		'hsts_preload_confirm' => '1',
	)
);
$saved = get_option( $settings_option, array() );
$assert( 'enforce' === $saved['csp_mode'], 'Saving a new option retains confirmed CSP enforcement.' );
$assert( ! empty( $saved['hsts_preload'] ), 'Saving a new option retains confirmed HSTS preload.' );

$current_user_id = get_current_user_id();
wp_set_current_user( 0 );

try {
	$get_response = rest_do_request( new WP_REST_Request( 'GET', $route ) );
	$assert(
		404 === $get_response->get_status(),
		'The CSP reporting endpoint does not accept GET requests.'
	);

	$post_request = new WP_REST_Request( 'POST', $route );
	$post_request->set_header( 'Content-Type', 'text/plain' );
	$post_response = rest_do_request( $post_request );
	$assert(
		in_array( $post_response->get_status(), array( 410, 415 ), true ),
		'The CSP reporting endpoint accepts public POST requests and rejects disabled reporting or unsupported content types.'
	);

	$report_body = array(
		'csp-report' => array(
			'document-uri' => home_url( '/page' ),
			'blocked-uri' => 'https://blocked.example/script.js',
			'effective-directive' => 'script-src',
		),
	);
	for ( $i = 0; $i < 2; ++$i ) {
		$report_request = new WP_REST_Request( 'POST', $route );
		$report_request->set_header( 'Content-Type', 'application/csp-report' );
		$report_request->set_body( wp_json_encode( $report_body ) );
		$report_response = rest_do_request( $report_request );
		$assert( 202 === $report_response->get_status(), 'A same-origin browser report was accepted.' );
	}
	$reports = \PlayfulSparkle\SecurityHeaders\Reports::get_reports();
	$assert( 1 === count( $reports ) && 2 === $reports[0]['report_count'], 'Duplicate reports were merged.' );
	$report_body['csp-report']['document-uri'] = 'https://unrelated.example/page';
	$report_request = new WP_REST_Request( 'POST', $route );
	$report_request->set_header( 'Content-Type', 'application/csp-report' );
	$report_request->set_body( wp_json_encode( $report_body ) );
	$assert( 400 === rest_do_request( $report_request )->get_status(), 'A report from an unrelated document origin was rejected.' );
} finally {
	wp_set_current_user( $current_user_id );
}

wp_schedule_single_event( time() + 60, \PlayfulSparkle\SecurityHeaders\Reports::NOTIFICATION_HOOK );
deactivate_plugins( $plugin );
$assert( ! is_plugin_active( $plugin ), 'Deactivation removed the plugin from the active list.' );
$assert( ! wp_next_scheduled( \PlayfulSparkle\SecurityHeaders\Reports::NOTIFICATION_HOOK ), 'Deactivation removed pending notifications.' );
$assert( true === uninstall_plugin( $plugin ), 'WordPress ran the uninstall routine.' );
$assert( false === get_option( $settings_option, false ), 'Uninstall removed the settings option.' );
$assert( false === get_option( \PlayfulSparkle\SecurityHeaders\Reports::OPTION_NAME, false ), 'Uninstall removed report data.' );
$assert( false === get_option( \PlayfulSparkle\SecurityHeaders\Settings::MIGRATION_OPTION, false ), 'Uninstall removed the migration flag.' );

if ( $failures ) {
	fwrite( STDERR, implode( PHP_EOL, $failures ) . PHP_EOL );
	exit( 1 );
}

echo "WordPress integration checks passed.\n";
