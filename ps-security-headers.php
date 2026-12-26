<?php
/**
 * Plugin Name: Playful Sparkle Security Headers
 * Description: Manage modern HTTP security headers, HSTS and Content Security Policy with cautious defaults.
 * Version: 1.0.0
 * Requires at least: 6.6
 * Requires PHP: 7.4
 * Author: Playful Sparkle
 * Author URI: https://playfulsparkle.com/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: ps-security-headers
 * Domain Path: /languages
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

/*
 * Playful Sparkle Security Headers is free software: you can redistribute it
 * and/or modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, either version 2 of the License,
 * or (at your option) any later version.
 *
 * This plugin is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the LICENSE file for details.
 */

namespace PlayfulSparkle\SecurityHeaders;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'PSSH_VERSION', '1.0.0' );
define( 'PSSH_FILE', __FILE__ );
define( 'PSSH_DIR', plugin_dir_path( __FILE__ ) );

require_once PSSH_DIR . 'includes/class-pssh-settings.php';
require_once PSSH_DIR . 'includes/class-pssh-headers.php';
require_once PSSH_DIR . 'includes/class-pssh-server-delivery.php';
require_once PSSH_DIR . 'includes/class-pssh-reports.php';
require_once PSSH_DIR . 'includes/class-pssh-admin.php';

/**
 * Register the bundled translation directory for plugin translations.
 *
 * WordPress.org language packs remain available through WordPress. This custom
 * path also supports PO/MO files shipped in manually installed plugin ZIPs.
 *
 * @return void
 */
function load_textdomain(): void {
	load_plugin_textdomain(
		'ps-security-headers',
		false,
		dirname( plugin_basename( PSSH_FILE ) ) . '/languages'
	);
}

add_action( 'init', __NAMESPACE__ . '\\load_textdomain', 0 );

/**
 * Initialize the plugin services.
 *
 * @return void
 */
function init(): void {
	Headers::init();
	Server_Delivery::init();
	Reports::init();

	if ( is_admin() ) {
		Admin::init();
	}
}

add_action( 'plugins_loaded', __NAMESPACE__ . '\\init' );

register_activation_hook( __FILE__, array( Settings::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( Server_Delivery::class, 'deactivate' ) );
