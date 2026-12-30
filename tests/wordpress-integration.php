<?php
/**
 * WordPress integration tests for Playful Sparkle Security Headers.
 * Run inside WordPress with WP-CLI: wp eval-file tests/wordpress-integration.php.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) ) {
	fwrite( STDERR, "WordPress is not loaded.\n" );
	exit( 1 );
}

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
} finally {
	wp_set_current_user( $current_user_id );
}
if ( $failures ) {
	fwrite( STDERR, implode( PHP_EOL, $failures ) . PHP_EOL );
	exit( 1 );
}

echo "WordPress integration checks passed.\n";
