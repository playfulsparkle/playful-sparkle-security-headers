<?php
/**
 * Remove plugin data on uninstall.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/includes/class-playful-sparkle-security-headers-settings.php';
require_once __DIR__ . '/includes/class-playful-sparkle-security-headers-server-delivery.php';

\PlayfulSparkle\SecurityHeaders\Settings::migrate_legacy_options();

$playful_sparkle_security_headers_remove_result = \PlayfulSparkle\SecurityHeaders\Server_Delivery::remove();

// Keep the backup option if filesystem access prevents cleanup so the
// administrator retains the original contents for manual recovery.
if ( ! is_wp_error( $playful_sparkle_security_headers_remove_result ) ) {
	delete_option( 'playful_sparkle_security_headers_server_delivery_state' );
	delete_option( 'playful_sparkle_security_headers_server_delivery_backup' );
}

delete_option( 'playful_sparkle_security_headers_settings' );
delete_option( 'playful_sparkle_security_headers_csp_reports' );
delete_option( 'playful_sparkle_security_headers_csp_client_counters' );
delete_transient( 'playful_sparkle_security_headers_csp_counter_cleanup' );

// Per-client rate-limit transients contain only keyed hashes, not raw IPs.
// They expire automatically within one minute and are not enumerated here.
