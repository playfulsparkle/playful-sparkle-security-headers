<?php
/**
 * WordPress integration smoke tests for Playful Sparkle Security Headers.
 * Run inside WordPress with WP-CLI: wp eval-file tests/wordpress-integration.php.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) ) {
	fwrite( STDERR, "WordPress is not loaded.\n" );
	exit( 1 );
}

$failures = array();
$assert   = static function ( $condition, $message ) use ( &$failures ) {
	if ( ! $condition ) {
		$failures[] = $message;
	}
};

$assert(
	class_exists( '\PlayfulSparkle\SecurityHeaders\Settings' ),
	'The settings service is loaded.'
);
$assert(
	class_exists( '\PlayfulSparkle\SecurityHeaders\Headers' ),
	'The headers service is loaded.'
);
$assert(
	class_exists( '\PlayfulSparkle\SecurityHeaders\Server_Delivery' ),
	'The server delivery service is loaded.'
);
$assert(
	class_exists( '\PlayfulSparkle\SecurityHeaders\Reports' ),
	'The reports service is loaded.'
);
$assert(
	false !== has_action( 'plugins_loaded', '\PlayfulSparkle\SecurityHeaders\init' ),
	'The plugins_loaded bootstrap is registered.'
);
$assert(
	false !== has_action( 'init', '\PlayfulSparkle\SecurityHeaders\maybe_load_bundled_translations' ),
	'The bundled translation fallback is registered.'
);
$assert(
	defined( 'PLAYFUL_SPARKLE_SECURITY_HEADERS_VERSION' ),
	'The plugin version constant is defined.'
);

if ( $failures ) {
	fwrite( STDERR, implode( PHP_EOL, $failures ) . PHP_EOL );
	exit( 1 );
}

echo "WordPress integration checks passed.\n";
