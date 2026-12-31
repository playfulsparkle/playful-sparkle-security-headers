<?php
/**
 * Remove plugin data on uninstall.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
	exit;
}

require_once __DIR__ . '/includes/class-playful-sparkle-security-headers-settings.php';
require_once __DIR__ . '/includes/class-playful-sparkle-security-headers-server-delivery.php';
require_once __DIR__ . '/includes/class-playful-sparkle-security-headers-reports.php';

/**
 * Clean up the current site's plugin data and scheduled notifications.
 *
 * The server-delivery state and backup are retained when block removal fails
 * so an administrator can recover the file manually.
 *
 * @return void
 */
$playful_sparkle_security_headers_cleanup = static function (): void {
	\PlayfulSparkle\SecurityHeaders\Settings::migrate_legacy_options();
	\PlayfulSparkle\SecurityHeaders\Reports::deactivate();

	$remove_result = \PlayfulSparkle\SecurityHeaders\Server_Delivery::remove();

	// Retain the backup when cleanup needs manual recovery.
	if (!is_wp_error($remove_result)) {
		delete_option('playful_sparkle_security_headers_server_delivery_state');
		delete_option('playful_sparkle_security_headers_server_delivery_backup');
	}

	delete_option('playful_sparkle_security_headers_settings');
	delete_option('playful_sparkle_security_headers_csp_reports');
	delete_option(\PlayfulSparkle\SecurityHeaders\Settings::MIGRATION_OPTION);
	delete_transient('playful_sparkle_security_headers_notification_attempt');
	delete_transient('playful_sparkle_security_headers_csp_global_rate');
	delete_transient('playful_sparkle_security_headers_delivery_notice');
};

if (is_multisite()) {
	$playful_sparkle_security_headers_offset = 0;
	do {
		$playful_sparkle_security_headers_site_ids = get_sites(array('fields' => 'ids', 'number' => 100, 'offset' => $playful_sparkle_security_headers_offset));
		foreach ($playful_sparkle_security_headers_site_ids as $playful_sparkle_security_headers_site_id) {
			switch_to_blog((int) $playful_sparkle_security_headers_site_id);
			try {
				$playful_sparkle_security_headers_cleanup();
			} finally {
				restore_current_blog();
			}
		}
		$playful_sparkle_security_headers_offset += count($playful_sparkle_security_headers_site_ids);
	} while (100 === count($playful_sparkle_security_headers_site_ids));
} else {
	$playful_sparkle_security_headers_cleanup();
}
