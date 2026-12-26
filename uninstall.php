<?php
/**
 * Remove plugin data on uninstall.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/includes/class-pssh-server-delivery.php';

$pssh_remove_result = \PlayfulSparkle\SecurityHeaders\Server_Delivery::remove();

// Keep the backup option if filesystem access prevents cleanup so the
// administrator retains the original contents for manual recovery.
if ( ! is_wp_error( $pssh_remove_result ) ) {
	delete_option( 'pssh_server_delivery_state' );
	delete_option( 'pssh_server_delivery_backup' );
}

delete_option( 'pssh_settings' );
delete_option( 'pssh_csp_reports' );

delete_transient( 'pssh_csp_global_rate' );
delete_transient( 'pssh_notification_attempt' );

// Per-client rate-limit transients contain only keyed hashes, not raw IPs.
// They expire automatically within one minute and are not enumerated here.
