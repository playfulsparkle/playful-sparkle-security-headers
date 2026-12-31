<?php
/**
 * Plugin Name: Playful Sparkle Security Headers
 * Description: Manage modern HTTP security headers, HSTS and Content Security Policy with cautious defaults.
 * Version: 1.0.6
 * Requires at least: 6.6
 * Requires PHP: 7.4
 * Author: Playful Sparkle
 * Author URI: https://playfulsparkle.com/
 * Plugin URI: https://github.com/playfulsparkle/playful-sparkle-security-headers
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: playful-sparkle-security-headers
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

if (!defined('ABSPATH')) {
	exit;
}

define('PLAYFUL_SPARKLE_SECURITY_HEADERS_VERSION', '1.0.6');
define('PLAYFUL_SPARKLE_SECURITY_HEADERS_FILE', __FILE__);
define('PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR', plugin_dir_path(__FILE__));

require_once PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . 'includes/class-playful-sparkle-security-headers-settings.php';
require_once PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . 'includes/class-playful-sparkle-security-headers-headers.php';
require_once PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . 'includes/class-playful-sparkle-security-headers-server-delivery.php';
require_once PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . 'includes/class-playful-sparkle-security-headers-reports.php';

// The complete administration interface is not needed for frontend responses,
// public REST reporting, or server-header delivery.
if (is_admin()) {
	require_once PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . 'includes/class-playful-sparkle-security-headers-admin.php';
}

/**
 * Load bundled translations on older WordPress versions when no language pack exists.
 *
 * WordPress 6.8 and later automatically discover bundled plugin translations
 * through the Text Domain and Domain Path headers. WordPress.org language packs
 * are left to core's just-in-time loader. This fallback supports independent
 * ZIP distributions on WordPress 6.6 and 6.7 without invoking the discouraged plugin-specific loader API.
 *
 * @return void
 */
function maybe_load_bundled_translations(): void
{
	if (version_compare(get_bloginfo('version'), '6.8', '>=') || is_textdomain_loaded('playful-sparkle-security-headers')) {
		return;
	}

	$locale = determine_locale();
	
	$wp_language_file = trailingslashit(WP_LANG_DIR) . 'plugins/playful-sparkle-security-headers-' . $locale . '.mo';

	if (is_readable($wp_language_file)) {
		return;
	}

	$bundled_language_file = PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . 'languages/playful-sparkle-security-headers-' . $locale . '.mo';

	if (is_readable($bundled_language_file)) {
		load_textdomain('playful-sparkle-security-headers', $bundled_language_file);
	}
}

add_action('init', __NAMESPACE__ . '\\maybe_load_bundled_translations', 0);

/**
 * Initialize services on plugins_loaded.
 *
 * Runs pending legacy migration, registers response, delivery, and report
 * hooks, and loads administrative hooks only in an admin request.
 *
 * @return void
 */
function init(): void
{
	Settings::migrate_legacy_options();
	Headers::init();
	Server_Delivery::init();
	Reports::init();

	if (is_admin()) {
		Admin::init();
	}
}

add_action('plugins_loaded', __NAMESPACE__ . '\\init');

register_activation_hook(__FILE__, array(Settings::class, 'activate'));
register_deactivation_hook(__FILE__, array(Server_Delivery::class, 'deactivate'));
register_deactivation_hook(__FILE__, array(Reports::class, 'deactivate'));
