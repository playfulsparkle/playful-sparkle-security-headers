<?php
/**
 * Destructive lifecycle checks for an isolated local WordPress multisite.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) || '1' !== getenv( 'PSSH_INTEGRATION_DESTRUCTIVE' ) || 'local' !== wp_get_environment_type() || ! is_multisite() ) {
	fwrite( STDERR, "These checks require an isolated local multisite and PSSH_INTEGRATION_DESTRUCTIVE=1.\n" );
	exit( 1 );
}

require_once ABSPATH . 'wp-admin/includes/plugin.php';

$plugin = 'playful-sparkle-security-headers/playful-sparkle-security-headers.php';
$sites = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
$failures = array();

if ( count( $sites ) < 2 || ! is_plugin_active_for_network( $plugin ) ) {
	fwrite( STDERR, "The network must have at least two sites and the plugin must be network-active.\n" );
	exit( 1 );
}

foreach ( $sites as $site_id ) {
	switch_to_blog( (int) $site_id );
	update_option( \PlayfulSparkle\SecurityHeaders\Settings::OPTION_NAME, array( 'csp_mode' => 'off' ) );
	update_option( \PlayfulSparkle\SecurityHeaders\Reports::OPTION_NAME, array( array( 'directive' => 'script-src' ) ) );
	wp_schedule_single_event( time() + 60, \PlayfulSparkle\SecurityHeaders\Reports::NOTIFICATION_HOOK );
	restore_current_blog();
}

deactivate_plugins( $plugin, false, true );
foreach ( $sites as $site_id ) {
	switch_to_blog( (int) $site_id );
	if ( wp_next_scheduled( \PlayfulSparkle\SecurityHeaders\Reports::NOTIFICATION_HOOK ) ) {
		$failures[] = 'A pending notification remains on site ' . $site_id . '.';
	}
	restore_current_blog();
}
if ( is_plugin_active_for_network( $plugin ) || true !== uninstall_plugin( $plugin ) ) {
	$failures[] = 'Network deactivation or uninstall failed.';
}

foreach ( $sites as $site_id ) {
	switch_to_blog( (int) $site_id );
	if ( false !== get_option( \PlayfulSparkle\SecurityHeaders\Settings::OPTION_NAME, false )
		|| false !== get_option( \PlayfulSparkle\SecurityHeaders\Reports::OPTION_NAME, false )
		|| false !== get_option( \PlayfulSparkle\SecurityHeaders\Settings::MIGRATION_OPTION, false )
	) {
		$failures[] = 'Plugin data remains on site ' . $site_id . '.';
	}
	restore_current_blog();
}

if ( $failures ) {
	fwrite( STDERR, implode( PHP_EOL, $failures ) . PHP_EOL );
	exit( 1 );
}
echo "WordPress multisite lifecycle checks passed.\n";
