<?php
/**
 * Standalone smoke checks for the plugin's pure validation helpers.
 * Run: php tests/smoke-validation.php
 */

define( 'ABSPATH', __DIR__ );


if ( ! class_exists( 'WP_REST_Server' ) ) {
	class WP_REST_Server {
		const READABLE = 'GET';
		const CREATABLE = 'POST';
	}
}

if ( ! class_exists( 'WP_REST_Response' ) ) {
	class WP_REST_Response {
		public $data;
		public $status;
		public $headers;

		public function __construct( $data = null, $status = 200, $headers = array() ) {
			$this->data    = $data;
			$this->status  = $status;
			$this->headers = $headers;
		}
	}
}

if ( ! class_exists( 'WP_REST_Request' ) ) {
	class WP_REST_Request {
		public function get_header( $name ) {
			return '';
		}

		public function get_body() {
			return '';
		}
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		private $code;
		private $message;
		private $data;

		public function __construct( $code = '', $message = '', $data = array() ) {
			$this->code    = $code;
			$this->message = $message;
			$this->data    = $data;
		}

		public function get_error_code() {
			return $this->code;
		}

		public function get_error_message() {
			return $this->message;
		}

		public function get_error_data() {
			return $this->data;
		}
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

if ( ! class_exists( 'PLAYFUL_SPARKLE_SECURITY_HEADERS_Test_Filesystem' ) ) {
	class PLAYFUL_SPARKLE_SECURITY_HEADERS_Test_Filesystem {
		public function exists( $path ) {
			return file_exists( $path );
		}

		public function get_contents( $path ) {
			return file_exists( $path ) ? file_get_contents( $path ) : false;
		}

		public function put_contents( $path, $contents, $mode = false ) {
			return false !== file_put_contents( $path, $contents );
		}

		public function getchmod( $path ) {
			return false;
		}
	}
}

function get_filesystem_method( $args = array(), $context = false ) {
	return 'direct';
}

function WP_Filesystem() {
	global $wp_filesystem;
	$wp_filesystem = new PLAYFUL_SPARKLE_SECURITY_HEADERS_Test_Filesystem();
	return true;
}

function includes_url( $path = '' ) {
	$base = isset( $GLOBALS['playful_sparkle_security_headers_test_includes_url'] )
		? $GLOBALS['playful_sparkle_security_headers_test_includes_url']
		: 'https://example.test/wp-includes/';

	return rtrim( $base, '/' ) . '/' . ltrim( (string) $path, '/' );
}

function add_query_arg( $key, $value, $url ) {
	return $url . '?' . rawurlencode( (string) $key ) . '=' . rawurlencode( (string) $value );
}

function wp_rand( $min, $max ) {
	return mt_rand( $min, $max );
}

$GLOBALS['playful_sparkle_security_headers_probe_fail'] = false;
$GLOBALS['playful_sparkle_security_headers_probe_requests'] = 0;
function wp_remote_get( $url, $args = array() ) {
	++$GLOBALS['playful_sparkle_security_headers_probe_requests'];
	$headers = $GLOBALS['playful_sparkle_security_headers_probe_fail'] ? array() : \PlayfulSparkle\SecurityHeaders\Server_Delivery::get_server_managed_headers();
	return array(
		'response' => array( 'code' => 200 ),
		'headers'  => $headers,
	);
}

function wp_remote_retrieve_response_code( $response ) {
	return isset( $response['response']['code'] ) ? $response['response']['code'] : 0;
}

function wp_remote_retrieve_header( $response, $header ) {
	foreach ( $response['headers'] as $name => $value ) {
		if ( 0 === strcasecmp( $name, $header ) ) {
			return $value;
		}
	}
	return '';
}

if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

$GLOBALS['playful_sparkle_security_headers_registered_routes'] = array();

$GLOBALS['playful_sparkle_security_headers_registered_options_page'] = array();

function add_options_page( $page_title, $menu_title, $capability, $menu_slug, $callback = '' ) {
	$GLOBALS['playful_sparkle_security_headers_registered_options_page'] = array(
		'page_title' => $page_title,
		'menu_title' => $menu_title,
		'capability' => $capability,
		'menu_slug'  => $menu_slug,
		'callback'   => $callback,
	);

	return 'settings_page_' . $menu_slug;
}

function register_rest_route( $namespace, $route, $args, $override = false ) {
	$GLOBALS['playful_sparkle_security_headers_registered_routes'][] = array(
		'namespace' => $namespace,
		'route'     => $route,
		'endpoints' => $args,
	);

	return true;
}

$GLOBALS['playful_sparkle_security_headers_test_options'] = array( 'siteurl' => 'https://example.test/' );

function get_option( $name, $default = false ) {
	if ( 'admin_email' === $name ) {
		return 'admin@example.test';
	}

	return array_key_exists( $name, $GLOBALS['playful_sparkle_security_headers_test_options'] )
		? $GLOBALS['playful_sparkle_security_headers_test_options'][ $name ]
		: $default;
}

function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['playful_sparkle_security_headers_test_options'][ $name ] = $value;

	return true;
}

function delete_option( $name ) {
	unset( $GLOBALS['playful_sparkle_security_headers_test_options'][ $name ] );

	return true;
}

function sanitize_email( $email ) {
	return filter_var( $email, FILTER_SANITIZE_EMAIL );
}

function is_email( $email ) {
	return false !== filter_var( $email, FILTER_VALIDATE_EMAIL );
}


function sanitize_text_field( $value ) {
	$value = strip_tags( (string) $value );

	return preg_replace( '/[\r\n\t ]+/', ' ', trim( $value ) );
}


if ( ! function_exists( 'is_multisite' ) ) {
    function is_multisite() {
        return false;
    }
}

$GLOBALS['playful_sparkle_security_headers_test_home_path'] = sys_get_temp_dir();
function get_home_path() {
    return $GLOBALS['playful_sparkle_security_headers_test_home_path'];
}
function trailingslashit( $value ) {
    return rtrim( (string) $value, '/\\' ) . DIRECTORY_SEPARATOR;
}
function wp_normalize_path( $path ) {
    return str_replace( '\\', '/', $path );
}
$GLOBALS['playful_sparkle_security_headers_test_options']['home'] = 'https://example.test/';
function home_url( $path = '/' ) {
    return rtrim( $GLOBALS['playful_sparkle_security_headers_test_home_url'], '/' ) . '/' . ltrim( (string) $path, '/' );
}

if ( ! function_exists( 'wp_json_encode' ) ) {
    function wp_json_encode( $value ) {
        return json_encode( $value );
    }
}

if ( ! function_exists( 'esc_attr' ) ) {
    function esc_attr( $value ) {
        return htmlspecialchars( (string) $value, ENT_QUOTES, 'UTF-8' );
    }
}

function sanitize_key( $value ) {
	return strtolower( preg_replace( '/[^a-z0-9_\-]/', '', (string) $value ) );
}

function wp_parse_url( $url ) {
	return parse_url( $url );
}

function absint( $value ) {
	return abs( (int) $value );
}


if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}

$GLOBALS['playful_sparkle_security_headers_test_transients'] = array();

function wp_unslash( $value ) {
	return $value;
}

function wp_salt( $scheme = 'auth' ) {
	return 'playful-sparkle-security-headers-test-secret-' . $scheme;
}

function get_transient( $name ) {
	return isset( $GLOBALS['playful_sparkle_security_headers_test_transients'][ $name ] ) ? $GLOBALS['playful_sparkle_security_headers_test_transients'][ $name ] : false;
}

function set_transient( $name, $value, $expiration = 0 ) {
	$GLOBALS['playful_sparkle_security_headers_test_transients'][ $name ] = $value;
	return true;
}

require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-settings.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-server-delivery.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-reports.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-admin.php';

use PlayfulSparkle\SecurityHeaders\Settings;
use PlayfulSparkle\SecurityHeaders\Server_Delivery;
use PlayfulSparkle\SecurityHeaders\Reports;
use PlayfulSparkle\SecurityHeaders\Admin;

$assertions = 0;
$failed     = 0;

$assert = static function ( $condition, $description ) use ( &$assertions, &$failed ) {
	++$assertions;

	if ( ! $condition ) {
		++$failed;
		fwrite( STDERR, 'FAIL: ' . $description . "\n" );
	}
};


// Validate the hybrid server-delivery helpers without modifying a real site file.
$assert( 'apache' === Server_Delivery::detect_server( 'Apache/2.4.62' ), 'Apache server detection selects the automatic .htaccess adapter' );
$assert( 'litespeed' === Server_Delivery::detect_server( 'LiteSpeed' ), 'LiteSpeed server detection selects the automatic .htaccess adapter' );
$assert( 'nginx' === Server_Delivery::detect_server( 'nginx/1.26.0 (Apache backend)' ), 'Nginx takes precedence when it is the front-facing server' );
$assert( 'iis' === Server_Delivery::detect_server( 'Microsoft-IIS/10.0' ), 'Microsoft IIS is detected for manual configuration guidance' );
$assert( 'unknown' === Server_Delivery::detect_server( '' ), 'unknown server software does not trigger automatic file modification' );

$server_test_settings = Settings::defaults();
$server_test_settings['enable_hsts'] = true;
$server_test_settings['hsts_max_age'] = 31536000;
$server_test_settings['hsts_include_subdomains'] = true;
$server_test_settings['hsts_preload'] = true;
$server_test_settings['csp_policy'] = "default-src 'self'";
$server_test_settings['enable_x_frame_options'] = true;
$server_test_settings['x_frame_options'] = 'SAMEORIGIN';
$server_test_settings['enable_permissions_policy'] = true;
$server_test_settings['permissions_policy'] = 'camera=(), microphone=()';
$server_test_settings['enable_coop'] = true;
$server_test_settings['coop'] = 'same-origin-allow-popups';
$server_test_settings['enable_corp'] = true;
$server_test_settings['corp'] = 'same-site';
$server_test_settings['enable_coep'] = true;
$server_test_settings['coep'] = 'require-corp';

$server_headers = Server_Delivery::get_server_managed_headers( $server_test_settings );

$assert( 'nosniff' === $server_headers['X-Content-Type-Options'], 'server delivery includes X-Content-Type-Options when enabled' );
$assert( 'strict-origin-when-cross-origin' === $server_headers['Referrer-Policy'], 'server delivery includes the configured Referrer-Policy' );
$assert( 'SAMEORIGIN' === $server_headers['X-Frame-Options'], 'automatic server delivery includes the safe SAMEORIGIN frame policy' );
$assert( 'camera=(), microphone=()' === $server_headers['Permissions-Policy'], 'server delivery includes enabled Permissions-Policy values' );
$assert( 'same-origin-allow-popups' === $server_headers['Cross-Origin-Opener-Policy'], 'server delivery includes enabled COOP values' );
$assert( 'same-site' === $server_headers['Cross-Origin-Resource-Policy'], 'server delivery includes enabled CORP values' );
$assert( 'require-corp' === $server_headers['Cross-Origin-Embedder-Policy'], 'server delivery includes enabled COEP values' );
$assert( 'max-age=31536000; includeSubDomains; preload' === $server_headers['Strict-Transport-Security'], 'server delivery formats the configured HSTS value' );
$assert( ! isset( $server_headers['Content-Security-Policy'] ), 'CSP is deliberately excluded from static server delivery' );

$server_block = Server_Delivery::build_htaccess_block( $server_headers );

$assert( false !== strpos( $server_block, '# BEGIN PLAYFUL_SPARKLE_SECURITY_HEADERS' ), 'server block has a stable BEGIN marker' );
$assert( false !== strpos( $server_block, 'Header onsuccess unset X-Content-Type-Options' ), 'Apache block clears success-table values before server delivery' );
$assert( false !== strpos( $server_block, 'Header always set X-Content-Type-Options "nosniff"' ), 'Apache block uses Header always set rather than add' );
$assert( false !== strpos( $server_block, 'Header always set X-Frame-Options "SAMEORIGIN"' ), 'Apache block includes X-Frame-Options for static and cached responses' );
$assert( false !== strpos( $server_block, 'Header always set Permissions-Policy "camera=(), microphone=()"' ), 'Apache block includes the enabled Permissions-Policy value' );
$assert( false !== strpos( $server_block, 'Header always set Cross-Origin-Opener-Policy "same-origin-allow-popups"' ), 'Apache block includes the enabled COOP value' );
$assert( false !== strpos( $server_block, 'Header always set Cross-Origin-Resource-Policy "same-site"' ), 'Apache block includes the enabled CORP value' );
$assert( false !== strpos( $server_block, 'Header always set Cross-Origin-Embedder-Policy "require-corp"' ), 'Apache block includes the enabled COEP value' );
$assert( false !== strpos( $server_block, 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" env=HTTPS' ), 'HSTS is emitted only when Apache reports an HTTPS request' );
$assert( false === strpos( $server_block, 'Content-Security-Policy' ), 'CSP never appears in the static server block' );

$deny_settings = $server_test_settings;
$deny_settings['x_frame_options'] = 'DENY';
$automatic_deny_headers = Server_Delivery::get_server_managed_headers( $deny_settings );
$manual_deny_headers = Server_Delivery::get_server_managed_headers( $deny_settings, true );

$assert( ! isset( $automatic_deny_headers['X-Frame-Options'] ), 'automatic site-wide delivery keeps DENY in PHP to avoid blocking server-wide admin previews' );
$assert( 'DENY' === $manual_deny_headers['X-Frame-Options'], 'manual snippets include an explicitly selected DENY value' );

$original_htaccess = "Options -Indexes\n# Existing host rules\n";
$updated_htaccess = Server_Delivery::replace_managed_block( $original_htaccess, $server_block );

$assert( is_string( $updated_htaccess ) && false !== strpos( $updated_htaccess, 'Options -Indexes' ), 'applying server rules preserves unrelated existing .htaccess lines' );
$assert( is_string( $updated_htaccess ) && 1 === substr_count( $updated_htaccess, '# BEGIN PLAYFUL_SPARKLE_SECURITY_HEADERS' ), 'applying server rules creates exactly one managed block' );

$replaced_htaccess = Server_Delivery::replace_managed_block( $updated_htaccess, Server_Delivery::build_htaccess_block( array( 'X-Content-Type-Options' => 'nosniff' ) ) );

$assert( is_string( $replaced_htaccess ) && 1 === substr_count( $replaced_htaccess, '# BEGIN PLAYFUL_SPARKLE_SECURITY_HEADERS' ), 'updating server rules replaces rather than stacks the managed block' );
$assert( is_string( $replaced_htaccess ) && 1 === substr_count( $replaced_htaccess, 'Header always set X-Content-Type-Options' ), 'updated server rules contain only one directive for the managed header' );

$stripped_block = Server_Delivery::strip_managed_block( $updated_htaccess );

$assert( true === $stripped_block['ok'] && true === $stripped_block['found'], 'remove helper recognizes one complete managed block' );

$backup_snapshot = array(
    'contents'  => $original_htaccess,
    'path_hash' => hash( 'sha256', '/tmp/playful-sparkle-security-headers-test/.htaccess' ),
);
$restored_snapshot = Server_Delivery::get_safe_removal_contents( $updated_htaccess, $stripped_block, $backup_snapshot, '/tmp/playful-sparkle-security-headers-test/.htaccess' );

$assert( $original_htaccess === $restored_snapshot, 'removal restores the exact original .htaccess snapshot when outside content is unchanged' );

$edited_htaccess = $updated_htaccess . "# Added later by the hosting administrator\n";
$edited_stripped = Server_Delivery::strip_managed_block( $edited_htaccess );
$preserved_edits = Server_Delivery::get_safe_removal_contents( $edited_htaccess, $edited_stripped, $backup_snapshot, '/tmp/playful-sparkle-security-headers-test/.htaccess' );

$assert( false !== strpos( $preserved_edits, '# Added later by the hosting administrator' ), 'removal preserves external edits made after the backup was created' );

$wrong_path_contents = Server_Delivery::get_safe_removal_contents( $updated_htaccess, $stripped_block, $backup_snapshot, '/tmp/another-site/.htaccess' );

$assert( $stripped_block['contents'] === $wrong_path_contents, 'backup from a different site path is never restored over the current file' );

// Verify that PHP delivery is suppressed only while the exact managed block remains.
$temp_directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'playful-sparkle-security-headers-delivery-' . uniqid();

mkdir( $temp_directory );

$temp_htaccess = $temp_directory . DIRECTORY_SEPARATOR . '.htaccess';
$test_managed_block = Server_Delivery::build_htaccess_block( array( 'X-Content-Type-Options' => 'nosniff' ) );

file_put_contents( $temp_htaccess, "# Host rules\n" . $test_managed_block );

$GLOBALS['playful_sparkle_security_headers_test_home_path'] = $temp_directory;
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4.62';
$delivery_test_settings = Settings::defaults();
$delivery_test_settings['enable_referrer_policy'] = false;
$delivery_test_settings['enable_hsts'] = false;
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $delivery_test_settings;
$GLOBALS['playful_sparkle_security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = array(
    'active'                  => true,
    'server'                  => 'apache',
    'managed_headers'         => array( 'X-Content-Type-Options' ),
    'settings_hash'            => hash( 'sha256', wp_json_encode( Server_Delivery::get_server_managed_headers() ) ),
    'file_path'               => wp_normalize_path( $temp_htaccess ),
    'path_hash'               => hash( 'sha256', wp_normalize_path( $temp_htaccess ) ),
    'installation_path_hash'  => hash( 'sha256', wp_normalize_path( ABSPATH ) ),
    'home_option_hash'        => hash( 'sha256', get_option( 'home', '' ) ),
    'managed_block_hash'      => hash( 'sha256', $test_managed_block ),
);

$assert( true === Server_Delivery::is_header_managed( 'X-Content-Type-Options' ), 'PHP suppresses a header when the exact verified server block and settings remain current' );

$managed_block_cache = new ReflectionProperty( Server_Delivery::class, 'managed_block_current' );
$managed_block_cache->setAccessible( true );
$changed_delivery_settings = $delivery_test_settings;
$changed_delivery_settings['enable_referrer_policy'] = true;
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $changed_delivery_settings;
$managed_block_cache->setValue( null, null );

$assert( true === Server_Delivery::is_header_managed( 'X-Content-Type-Options' ), 'an intact server block continues to own its existing header while settings are stale, avoiding duplicate PHP values' );
$assert( true === Server_Delivery::get_status()['stale'], 'delivery diagnostics separately report that saved settings differ from the intact server block' );

$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $delivery_test_settings;
$managed_block_cache->setValue( null, null );

$assert( true === Server_Delivery::is_header_managed( 'X-Content-Type-Options' ), 'PHP suppression resumes only after settings match the verified server block again' );

$managed_block_cache->setValue( null, null );
$GLOBALS['playful_sparkle_security_headers_test_options']['home'] = 'https://moved.example.test/';
$managed_block_cache->setValue( null, null );

$assert( false === Server_Delivery::is_header_managed( 'X-Content-Type-Options' ), 'PHP fallback resumes if the site URL changes after server delivery was installed' );

$GLOBALS['playful_sparkle_security_headers_test_options']['home'] = 'https://example.test/';
$managed_block_cache->setValue( null, null );
$managed_block_cache->setValue( null, null );
file_put_contents( $temp_htaccess, "# Host rules\n# Administrator removed the managed block\n" );

$assert( false === Server_Delivery::is_header_managed( 'X-Content-Type-Options' ), 'PHP fallback resumes when the managed server block is missing or changed' );

unlink( $temp_htaccess );
rmdir( $temp_directory );
$GLOBALS['playful_sparkle_security_headers_test_home_path'] = sys_get_temp_dir();
$GLOBALS['playful_sparkle_security_headers_test_options']['home'] = 'https://example.test/';
unset( $_SERVER['SERVER_SOFTWARE'] );
$GLOBALS['playful_sparkle_security_headers_test_options'][ Server_Delivery::STATE_OPTION ] = array();

$assert( "Options -Indexes\n# Existing host rules\n" === $stripped_block['contents'], 'remove helper preserves unrelated .htaccess contents' );

$malformed_block = Server_Delivery::strip_managed_block( $updated_htaccess . '# BEGIN PLAYFUL_SPARKLE_SECURITY_HEADERS\n' );

$assert( false === $malformed_block['ok'], 'incomplete or duplicated managed markers are rejected without rewriting the file' );

$nginx_snippet = Server_Delivery::build_nginx_snippet( $server_test_settings );
$iis_snippet = Server_Delivery::build_iis_snippet( $server_test_settings );

$assert( false !== strpos( $nginx_snippet, 'add_header X-Content-Type-Options "nosniff" always;' ), 'Nginx snippet uses add_header with always' );
$assert( false !== strpos( $nginx_snippet, 'add_header Strict-Transport-Security' ) && false !== strpos( $nginx_snippet, 'HTTPS/TLS server block' ), 'Nginx snippet includes enabled HSTS and HTTPS placement guidance' );
$assert( false !== strpos( $iis_snippet, '<customHeaders>' ) && false !== strpos( $iis_snippet, '<add name="X-Content-Type-Options"' ), 'IIS snippet uses the customHeaders collection' );
$assert( false !== strpos( $iis_snippet, '<remove name="X-Content-Type-Options"' ), 'IIS snippet removes an existing same-name entry before adding it' );
$assert( false !== strpos( $nginx_snippet, 'add_header Permissions-Policy "camera=(), microphone=()" always;' ), 'Nginx manual sample reflects the currently enabled Permissions-Policy' );
$assert( false !== strpos( $nginx_snippet, 'add_header Cross-Origin-Embedder-Policy "require-corp" always;' ), 'Nginx manual sample reflects the currently enabled COEP value' );
$assert( false !== strpos( $iis_snippet, '<add name="Permissions-Policy" value="camera=(), microphone=()" />' ), 'IIS manual sample reflects the currently enabled Permissions-Policy' );
$assert( false !== strpos( $iis_snippet, '<add name="Cross-Origin-Opener-Policy" value="same-origin-allow-popups" />' ), 'IIS manual sample reflects the currently enabled COOP value' );

// Exercise the complete apply/verify/remove lifecycle against a temporary file
// and a deterministic WordPress Filesystem/HTTP response test double.
$integration_directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'playful-sparkle-security-headers-apply-' . uniqid();
mkdir( $integration_directory );
$integration_file = $integration_directory . DIRECTORY_SEPARATOR . '.htaccess';
$integration_original = "Options -Indexes\n# Host-owned rule\n";
file_put_contents( $integration_file, $integration_original );
$GLOBALS['playful_sparkle_security_headers_test_home_path'] = $integration_directory;
$GLOBALS['playful_sparkle_security_headers_test_options']['home'] = 'https://example.test/';
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4.62';
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = Settings::defaults();
$GLOBALS['playful_sparkle_security_headers_probe_fail'] = false;
$integration_initial_settings = Settings::defaults();
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $integration_initial_settings;
$apply_result = Server_Delivery::apply();

$assert( true === $apply_result, 'hybrid apply writes and verifies the managed Apache block' );

$applied_contents = file_get_contents( $integration_file );

$assert( false !== strpos( $applied_contents, '# BEGIN PLAYFUL_SPARKLE_SECURITY_HEADERS' ), 'successful apply writes the stable marker block to .htaccess' );
$assert( true === Server_Delivery::is_header_managed( 'X-Content-Type-Options' ), 'successful apply switches the configured header to server ownership' );

// A real update_option_playful_sparkle_security_headers_settings callback should refresh the active block
// when a server-managed setting changes, while leaving it untouched for CSP-only changes.
$integration_updated_settings = $integration_initial_settings;
$integration_updated_settings['enable_permissions_policy'] = true;
$integration_updated_settings['permissions_policy'] = 'camera=(), microphone=()';
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $integration_updated_settings;
Server_Delivery::settings_updated( $integration_initial_settings, $integration_updated_settings );
$updated_server_contents = file_get_contents( $integration_file );

$assert( false !== strpos( $updated_server_contents, 'Header always set Permissions-Policy "camera=(), microphone=()"' ), 'saving an enabled Permissions-Policy automatically refreshes the active .htaccess block' );
$assert( true === Server_Delivery::is_header_managed( 'Permissions-Policy' ), 'updated Permissions-Policy is marked as server-managed only after verification' );

$updated_nginx_sample = Server_Delivery::build_nginx_snippet();
$updated_iis_sample = Server_Delivery::build_iis_snippet();

$assert( false !== strpos( $updated_nginx_sample, 'add_header Permissions-Policy "camera=(), microphone=()" always;' ), 'Nginx sample reflects saved Permissions-Policy settings after a page reload' );
$assert( false !== strpos( $updated_iis_sample, '<add name="Permissions-Policy" value="camera=(), microphone=()" />' ), 'IIS sample reflects saved Permissions-Policy settings after a page reload' );

$integration_php_only_settings = $integration_updated_settings;
$integration_php_only_settings['csp_mode'] = 'report-only';
$integration_php_only_settings['csp_policy'] = "default-src 'self'";
$before_php_only_change = file_get_contents( $integration_file );
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $integration_php_only_settings;
Server_Delivery::settings_updated( $integration_updated_settings, $integration_php_only_settings );

$assert( $before_php_only_change === file_get_contents( $integration_file ), 'CSP-only settings changes do not rewrite the server block' );

$integration_disabled_settings = $integration_php_only_settings;
$integration_disabled_settings['enable_permissions_policy'] = false;
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $integration_disabled_settings;
Server_Delivery::settings_updated( $integration_php_only_settings, $integration_disabled_settings );
$disabled_server_contents = file_get_contents( $integration_file );

$assert( false === strpos( $disabled_server_contents, 'Header always set Permissions-Policy' ), 'disabling a server-managed setting automatically removes its directive from .htaccess' );

// If a server update fails but rollback restores the old, verified block,
// keep that block as owner for its existing headers to avoid duplicates and
// expose the stale settings state instead of claiming the new value is active.
$failed_refresh_settings = $integration_disabled_settings;
$failed_refresh_settings['referrer_policy'] = 'no-referrer';
$GLOBALS['playful_sparkle_security_headers_probe_fail'] = true;
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $failed_refresh_settings;
Server_Delivery::settings_updated( $integration_disabled_settings, $failed_refresh_settings );
$GLOBALS['playful_sparkle_security_headers_probe_fail'] = false;

$assert( true === Server_Delivery::is_header_managed( 'Referrer-Policy' ), 'failed settings refresh keeps an intact previous block as owner to avoid conflicting PHP duplicates' );
$assert( true === Server_Delivery::get_status()['stale'], 'failed settings refresh is exposed as stale in delivery diagnostics' );
$assert( false !== strpos( file_get_contents( $integration_file ), 'Header always set Referrer-Policy "strict-origin-when-cross-origin"' ), 'failed settings refresh rolls back to the previously verified server policy' );

$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = $integration_initial_settings;
$remove_result = Server_Delivery::remove();

$assert( true === $remove_result, 'hybrid removal succeeds after a verified apply' );
$assert( $integration_original === file_get_contents( $integration_file ), 'removal restores the exact original .htaccess contents' );
$assert( false === get_option( Server_Delivery::STATE_OPTION, false ), 'successful removal clears delivery state' );
$assert( false === get_option( Server_Delivery::BACKUP_OPTION, false ), 'successful removal clears the stored backup' );

// A later administrator edit outside the managed marker must survive removal.
$external_edit_original = "Options -Indexes\n";
file_put_contents( $integration_file, $external_edit_original );
$apply_again = Server_Delivery::apply();

$assert( true === $apply_again, 'server delivery can be applied again after clean removal' );

file_put_contents( $integration_file, file_get_contents( $integration_file ) . "# Added by hosting administrator\n" );
$remove_after_edit = Server_Delivery::remove();

$assert( true === $remove_after_edit, 'removal succeeds when unrelated administrator edits were added' );

$after_external_edit = file_get_contents( $integration_file );

$assert( false !== strpos( $after_external_edit, '# Added by hosting administrator' ), 'removal preserves unrelated edits made after first apply' );
$assert( false === strpos( $after_external_edit, 'PLAYFUL_SPARKLE_SECURITY_HEADERS' ), 'removal deletes only the plugin-owned marker block' );

// A failed HTTP probe must restore the file and retain no false active state.
file_put_contents( $integration_file, $integration_original );
$GLOBALS['playful_sparkle_security_headers_probe_fail'] = true;
$failed_apply = Server_Delivery::apply();

$assert( $failed_apply instanceof WP_Error, 'server delivery returns an error when the HTTP header probe fails' );
$assert( $integration_original === file_get_contents( $integration_file ), 'failed server verification rolls back the just-written file' );
$assert( false === get_option( Server_Delivery::STATE_OPTION, false ), 'failed verification never records server delivery as active' );
$assert( false === get_option( Server_Delivery::BACKUP_OPTION, false ), 'successful rollback clears a newly-created backup' );

$GLOBALS['playful_sparkle_security_headers_probe_fail'] = false;

unlink( $integration_file );
rmdir( $integration_directory );

$GLOBALS['playful_sparkle_security_headers_test_home_path'] = sys_get_temp_dir();
$GLOBALS['playful_sparkle_security_headers_test_options']['home'] = 'https://example.test/';

unset( $_SERVER['SERVER_SOFTWARE'] );

Admin::register_menu();

$assert( 'Playful Sparkle Security Headers' === $GLOBALS['playful_sparkle_security_headers_registered_options_page']['page_title'], 'WordPress settings page title consistently uses the full Playful Sparkle product name' );
$assert( 'Playful Sparkle Security Headers' === $GLOBALS['playful_sparkle_security_headers_registered_options_page']['menu_title'], 'WordPress Settings submenu consistently uses the full Playful Sparkle product name' );
$assert( 'manage_options' === $GLOBALS['playful_sparkle_security_headers_registered_options_page']['capability'], 'administration menu remains restricted to users who can manage options' );
$assert( 'playful-sparkle-security-headers' === $GLOBALS['playful_sparkle_security_headers_registered_options_page']['menu_slug'], 'administration menu slug remains stable' );

$admin_source = file_get_contents( dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-admin.php' );

$assert( false !== strpos( $admin_source, "'delivery'      => __( 'Delivery'" ), 'admin navigation includes a Delivery section' );
$assert( false !== strpos( $admin_source, "aria-label=\"<?php esc_attr_e( 'Playful Sparkle Security Headers sections'" ), 'admin navigation landmark has a branded accessible name' );
$assert( false !== strpos( $admin_source, 'aria-labelledby="playful-sparkle-security-headers-nginx-heading"' ), 'read-only Nginx snippet textarea has an accessible name' );
$assert( false !== strpos( $admin_source, 'aria-labelledby="playful-sparkle-security-headers-iis-heading"' ), 'read-only IIS snippet textarea has an accessible name' );
$assert( false !== strpos( $admin_source, 'Enable verified server-level delivery' ), 'Delivery UI requires an explicit administrator action before writing .htaccess' );
$assert( false !== strpos( $admin_source, 'nginx.org/en/docs/http/ngx_http_headers_module.html' ), 'Nginx manual configuration links to official documentation' );

// Verify the public CSP reporting route supports GET diagnostics and POST reports.
Reports::register_route();
$registered_route = end( $GLOBALS['playful_sparkle_security_headers_registered_routes'] );

$assert( 'playful-sparkle-security-headers/v1' === $registered_route['namespace'], 'CSP report route uses the expected REST namespace' );
$assert( '/csp-report' === $registered_route['route'], 'CSP report route uses the expected path' );
$assert( 2 === count( $registered_route['endpoints'] ), 'CSP report route registers separate GET and POST endpoints' );
$assert( WP_REST_Server::READABLE === $registered_route['endpoints'][0]['methods'], 'CSP report status endpoint is read-only GET' );
$assert( WP_REST_Server::CREATABLE === $registered_route['endpoints'][1]['methods'], 'CSP report receiver accepts POST' );

$disabled_status = Reports::endpoint_status();

$assert( 200 === $disabled_status->status, 'GET endpoint status responds successfully while CSP is disabled' );
$assert( false === $disabled_status->data['enabled'], 'GET endpoint status reports CSP disabled accurately' );
$assert( 'POST' === $disabled_status->data['report_method'], 'GET endpoint status explains that actual reports use POST' );
$assert( 'no-store, no-cache, must-revalidate, max-age=0' === $disabled_status->headers['Cache-Control'], 'GET endpoint status is not cached' );

$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = array(
	'csp_mode'   => 'report-only',
	'csp_policy' => "default-src 'self'",
);
$enabled_status = Reports::endpoint_status();

$assert( true === $enabled_status->data['enabled'], 'GET endpoint status reports configured CSP reporting as enabled' );
$assert( 'ready' === $enabled_status->data['status'], 'GET endpoint status uses a ready status when configured' );

$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = array();
$disabled_post = Reports::receive_report( new WP_REST_Request() );

$assert( $disabled_post instanceof WP_Error, 'POST report receiver rejects submissions while CSP is disabled' );
$assert( 'playful_sparkle_security_headers_reporting_disabled' === $disabled_post->get_error_code(), 'disabled POST response uses a specific error code' );
$assert( 410 === $disabled_post->get_error_data()['status'], 'disabled POST response uses HTTP 410' );

$csp_cases = array(
	array( "default-src 'self'; object-src 'none'; base-uri 'self'", true, 'basic CSP directives' ),
	array( 'script-src https://cdn.example.com; img-src data: https:', true, 'scheme and origin sources' ),
	array( "default-src 'self'; report-to playful-sparkle-security-headers-csp", false, 'plugin-managed report-to directive' ),
	array( "default-src 'self'\r\nX-Test: bad", false, 'CSP header injection' ),
	array( "default-src 'self'; <script>", false, 'invalid CSP token' ),
	array( "default-src 'self'; default-src https:", false, 'duplicate CSP directive' ),
	array( '', false, 'empty CSP policy' ),
	array( str_repeat( 'a', 8193 ), false, 'oversized CSP policy' ),
);

foreach ( $csp_cases as $case ) {
	$result = Settings::sanitize_csp_policy( $case[0] );
	$assert( ( '' !== $result ) === $case[1], $case[2] );
}

$safe_csp_preset = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'";
$balanced_csp_preset = "default-src 'self' https:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'; upgrade-insecure-requests";

$assert( $safe_csp_preset === Settings::sanitize_csp_policy( $safe_csp_preset ), 'safe CSP preset passes server-side policy validation' );
$assert( $balanced_csp_preset === Settings::sanitize_csp_policy( $balanced_csp_preset ), 'balanced CSP preset passes server-side policy validation' );

$header_cases = array(
	array( 'nosniff', true, 100, 'valid response header value' ),
	array( "value\r\nInjected: yes", false, 8192, 'response header injection' ),
	array( "value\x7f", false, 8192, 'DEL character in header' ),
	array( str_repeat( 'a', 100 ), false, 50, 'oversized response header value' ),
	array( "café", false, 8192, 'non-ASCII response header value' ),
);

foreach ( $header_cases as $case ) {
	$result = Settings::sanitize_header_value( $case[0], $case[2] );

	$assert( ( '' !== $result ) === $case[1], $case[3] );
}

$permissions_cases = array(
	array( 'camera=(), microphone=(), geolocation=()', true, 'empty Permissions-Policy allowlists' ),
	array( 'fullscreen=(self), geolocation=(self "https://maps.example.com")', true, 'self and quoted origin allowlists' ),
	array( 'fullscreen=("https://127.0.0.1:8443")', true, 'IPv4 origin with valid port' ),
	array( 'fullscreen=("https://[2001:db8::1]")', true, 'IPv6 origin' ),
	array( 'fullscreen=("https://example..com")', false, 'malformed origin host is rejected' ),
	array( 'fullscreen=("https://example.com:99999")', false, 'out-of-range origin port is rejected' ),
	array( 'fullscreen=("https://example.com/path")', false, 'origin with a path is rejected' ),
	array( 'camera=(*)', true, 'wildcard Permissions-Policy allowlist' ),
	array( "camera=()\r\nX-Test: injected", false, 'Permissions-Policy header injection' ),
	array( 'camera=(*), camera=()', false, 'duplicate Permissions-Policy feature' ),
	array( 'camera=(javascript:alert(1))', false, 'invalid Permissions-Policy source token' ),
	array( 'camera=()', true, 'Permissions-Policy simple directive' ),
	array( 'fullscreen=(self)', true, 'unquoted self allowlist token' ),
	array( 'fullscreen=(src)', false, 'iframe-only src token is rejected in response header' ),
	array( '', false, 'empty Permissions-Policy' ),
);

foreach ( $permissions_cases as $case ) {
	$result = Settings::sanitize_permissions_policy( $case[0] );

	$assert( ( '' !== $result ) === $case[1], $case[2] );
}

// Validate that database values are normalized on read, not only on save.
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = array(
	'enable_hsts'             => '1',
	'hsts_max_age'            => '-1',
	'hsts_include_subdomains' => '1',
	'hsts_preload'            => '1',
	'x_frame_options'         => 'ALLOW-FROM https://attacker.example',
	'permissions_policy'      => "camera=()\r\nX-Test: injected",
	'csp_policy'              => "default-src 'self'\r\nX-Test: injected",
	'csp_mode'                => 'enforce',
	'notification_email'      => "admin@example.test\r\nBcc: attacker@example.test",
	'unknown_option'          => 'must-not-survive',
);

$stored = Settings::get();

$assert( true === $stored['enable_hsts'], 'stored boolean values are normalized' );
$assert( 300 === $stored['hsts_max_age'], 'invalid stored HSTS max-age falls back to safe default' );
$assert( false === $stored['hsts_preload'], 'HSTS preload is disabled without valid prerequisites' );
$assert( 'SAMEORIGIN' === $stored['x_frame_options'], 'invalid stored X-Frame-Options falls back safely' );
$assert( '' === $stored['permissions_policy'], 'invalid stored Permissions-Policy is not emitted' );
$assert( '' === $stored['csp_policy'], 'invalid stored CSP is not emitted' );
$assert( 'off' === $stored['csp_mode'], 'CSP is disabled when its stored policy is invalid' );
$assert( 'admin@example.test' === $stored['notification_email'], 'invalid stored notification email falls back safely' );
$assert( 'unsafe-none' === $stored['coep'], 'invalid or missing COEP mode uses a safe default' );
$assert( ! array_key_exists( 'unknown_option', $stored ), 'unknown stored options are ignored' );

$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = array(
	'hsts_max_age' => 0,
	'enable_hsts'  => true,
);
$zero_age = Settings::get();

$assert( 0 === $zero_age['hsts_max_age'], 'zero HSTS max-age is preserved for policy removal' );

$assert( false === $zero_age['hsts_include_subdomains'], 'HSTS removal response does not carry includeSubDomains' );
$assert( false === $zero_age['hsts_preload'], 'HSTS removal response does not carry preload' );

$sanitized = Settings::sanitize(
	array(
		'enable_hsts'             => '1',
		'hsts_max_age'            => '31536000',
		'hsts_include_subdomains' => '1',
		'hsts_preload'            => '1',
		'hsts_preload_confirm'    => '1',
		'enable_coep'             => '1',
		'coep'                    => 'require-corp',
	)
);

$assert( true === $sanitized['hsts_preload'], 'HSTS preload requires and accepts all explicit prerequisites' );
$assert( 'require-corp' === $sanitized['coep'], 'COEP accepts a supported policy value' );

$sanitized = Settings::sanitize(
	array(
		'enable_hsts'             => '1',
		'hsts_max_age'            => '31536000',
		'hsts_include_subdomains' => '1',
		'hsts_preload'            => '1',
	)
);

$assert( false === $sanitized['hsts_preload'], 'HSTS preload requires explicit confirmation' );

$sanitized = Settings::sanitize(
	array(
		'permissions_policy' => "camera=()\r\nX-Test: injected",
	)
);

$assert( '' === $sanitized['permissions_policy'], 'invalid submitted Permissions-Policy is not retained' );

$sanitized = Settings::sanitize(
	array(
		'csp_policy' => "default-src 'self'",
		'csp_mode'   => 'enforce',
	)
);

$assert( 'report-only' === $sanitized['csp_mode'], 'CSP enforcement without explicit confirmation falls back to Report-Only' );

$sanitized = Settings::sanitize(
	array(
		'csp_policy'          => "default-src 'self'",
		'csp_mode'            => 'enforce',
		'csp_enforce_confirm' => '1',
	)
);

$assert( 'enforce' === $sanitized['csp_mode'], 'CSP enforcement accepts explicit confirmation' );


// Verify legacy and modern CSP report extraction without invoking WordPress REST.
$extract_method = new ReflectionMethod( Reports::class, 'extract_reports' );
$extract_method->setAccessible( true );

$legacy_reports = $extract_method->invoke( null, array( 'csp-report' => array( 'effective-directive' => 'script-src' ) ) );

$assert( 1 === count( $legacy_reports ), 'legacy csp-report payload is extracted' );
$assert( 'script-src' === $legacy_reports[0]['effective-directive'], 'legacy report body is preserved for normalization' );

$single_reports = $extract_method->invoke( null, array( 'type' => 'csp-violation', 'body' => array( 'effectiveDirective' => 'img-src' ) ) );

$assert( 1 === count( $single_reports ), 'single Reporting API object is extracted' );

$batch_payload = array(
	array( 'type' => 'csp-violation', 'body' => array( 'effectiveDirective' => 'script-src' ) ),
	array( 'type' => 'deprecation', 'body' => array( 'message' => 'ignored' ) ),
	array( 'type' => 'csp-violation', 'body' => array( 'effectiveDirective' => 'img-src' ) ),
);
$batch_reports = $extract_method->invoke( null, $batch_payload );

$assert( 2 === count( $batch_reports ), 'batch Reporting API payload extracts every supported CSP report' );
$assert( 'img-src' === $batch_reports[1]['effectiveDirective'], 'batch extraction skips unrelated report types' );

$oversized_batch = array();
for ( $index = 0; $index < 15; ++$index ) {
	$oversized_batch[] = array( 'type' => 'csp-violation', 'body' => array( 'effectiveDirective' => 'script-src' ) );
}
$bounded_reports = $extract_method->invoke( null, $oversized_batch );

$assert( Reports::MAX_REPORTS_PER_REQUEST === count( $bounded_reports ), 'batch extraction enforces a per-request report limit' );

$rate_method = new ReflectionMethod( Reports::class, 'allow_request' );
$rate_method->setAccessible( true );
$GLOBALS['playful_sparkle_security_headers_test_transients'] = array();
$_SERVER['REMOTE_ADDR'] = '192.0.2.25';
$accepted_requests = 0;
for ( $index = 0; $index < 30; ++$index ) {
	if ( $rate_method->invoke( null ) ) {
		++$accepted_requests;
	}
}
$global_before_reject = get_transient( 'playful_sparkle_security_headers_csp_global_rate' );

$assert( 30 === $accepted_requests, 'per-client rate limit accepts the configured request allowance' );
$assert( false === $rate_method->invoke( null ), 'per-client rate limit rejects the next request' );
$assert( 30 === get_transient( 'playful_sparkle_security_headers_csp_global_rate' ), 'a rate-limited client does not consume the shared site quota' );
$assert( $global_before_reject === get_transient( 'playful_sparkle_security_headers_csp_global_rate' ), 'rejected requests do not increment the global request counter' );

unset( $_SERVER['REMOTE_ADDR'] );

$normalize_method = new ReflectionMethod( Reports::class, 'normalize_report' );
$normalize_method->setAccessible( true );
$normalized = $normalize_method->invoke(
	null,
	array(
		'document-uri'       => 'https://www.example.test/private/page?token=secret#section',
		'blocked-uri'        => 'https://cdn.example.test/assets/app.js?cache=1',
		'effective-directive' => 'script-src',
		'disposition'        => 'enforce',
		'status-code'        => 200,
	)
);

$assert( 'https://www.example.test' === $normalized['document_origin'], 'normalized document report retains origin only' );
$assert( 'https://cdn.example.test' === $normalized['blocked_origin'], 'normalized blocked report retains origin only' );
$assert( false === strpos( implode( ' ', $normalized ), 'secret' ), 'normalized CSP reports do not retain query secrets' );
$assert( 'script-src' === $normalized['directive'], 'normalized report keeps directive identifier' );
$assert( 'enforce' === $normalized['disposition'], 'normalized report keeps valid disposition' );

$admin_source = file_get_contents( dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-admin.php' );
$admin_script = file_get_contents( dirname( __DIR__ ) . '/assets/js/admin-settings.js' );
$plugin_entry = file_get_contents( dirname( __DIR__ ) . '/playful-sparkle-security-headers.php' );

$assert( false !== strpos( $plugin_entry, '* Domain Path: /languages' ), 'plugin declares the bundled languages directory' );
$assert( false !== strpos( $plugin_entry, 'load_textdomain(' ), 'plugin registers the bundled translation directory' );
$assert( false !== strpos( $admin_source, 'Do security headers cover static files and cached responses?' ), 'administration FAQ documents hybrid static and cached response coverage' );
$assert( false === strpos( $admin_source, 'Why do cached pages or static files not show these headers?' ), 'outdated PHP-only FAQ wording is removed' );
$assert( false !== strpos( $admin_source, 'Do I need to update server rules after changing settings?' ), 'administration FAQ explains automatic server-rule synchronization' );
$assert( false !== strpos( $admin_source, 'If cleanup fails, the server directive may remain' ), 'HSTS deactivation FAQ explains failed server cleanup' );
$assert( false !== strpos( $admin_source, 'Prevent browsers from guessing file types' ), 'X-Content-Type-Options uses a user-friendly setting label' );
$assert( false !== strpos( $admin_source, 'playful-sparkle-security-headers-csp-preset' ) && false !== strpos( $admin_source, 'value="optimal"' ) && false !== strpos( $admin_source, 'value="reset"' ), 'CSP settings expose safe, optimal and reset presets' );
$assert( false !== strpos( $admin_source, 'data-playful-sparkle-security-headers-permission-feature' ) && false !== strpos( $admin_source, 'playful-sparkle-security-headers-permissions-policy' ), 'Permissions-Policy feature controls are connected to the policy field' );
$assert( false !== strpos( $admin_source, 'Enable Permissions-Policy' ) && false !== strpos( $admin_source, 'The checkboxes add or remove feature=() directives' ), 'Permissions-Policy UI explains that the header must be enabled and how the feature controls work' );
$assert( false !== strpos( $admin_script, 'feature + \'=()\'' ), 'Permissions-Policy checkboxes add explicit feature block directives' );
$assert( false !== strpos( $admin_script, 'presets[ selectedPreset ]' ), 'CSP preset helper applies the selected policy' );
$assert( false !== strpos( $admin_script, "modeSelect.value = 'report-only'" ), 'CSP presets use Report-Only rather than immediate enforcement' );
$assert( false === strpos( $admin_script, 'textContent' ) && false === strpos( $admin_script, 'innerHTML' ), 'admin JavaScript contains no dynamic untranslatable interface messages' );
$assert( false === strpos( $admin_source, 'playful-sparkle-security-headers-permissions-status' ), 'redundant empty Permissions-Policy live status element is removed' );

$admin_label_cases = array(
	array( "'strict-origin-when-cross-origin'", 'Recommended balance', 'Recommended Referrer-Policy option has a human-readable label' ),
	array( "'same-origin'                     => __( 'Same origin only", 'Same origin only', 'Same-origin Referrer-Policy option has a human-readable label' ),
	array( "'no-referrer'                     => __( 'Never send referrer", 'Never send referrer information', 'No-referrer option has a human-readable label' ),
	array( "'strict-origin'                   => __( 'Share the origin only", 'omit it on HTTPS-to-HTTP requests', 'Strict-origin option explains downgrade behavior' ),
	array( "'origin'                          => __( 'Share the origin only", 'every destination (origin)', 'Origin option has a human-readable label' ),
	array( "'origin-when-cross-origin'         => __( 'Full URL on your site", 'origin-when-cross-origin', 'Origin-when-cross-origin option has a human-readable label' ),
	array( "'no-referrer-when-downgrade'       => __( 'Share the referrer", '(legacy)', 'Legacy Referrer-Policy option is identified' ),
	array( 'value="SAMEORIGIN"', 'Allow framing only from this exact origin (SAMEORIGIN)', 'X-Frame-Options keeps its protocol value and uses a friendly label' ),
	array( 'value="DENY"', 'Block all framing (DENY)', 'DENY option has a human-readable label' ),
	array( 'value="same-origin-allow-popups"', 'Preserve compatible pop-up relationships', 'COOP pop-up option has a human-readable label' ),
	array( 'value="unsafe-none"', 'No COOP isolation', 'COOP default option has a human-readable label' ),
	array( 'value="same-site"', 'Allow same-site loading', 'CORP same-site option has a human-readable label' ),
	array( 'value="same-origin"', 'Allow loading only from this exact origin', 'CORP same-origin option has a human-readable label' ),
	array( 'value="cross-origin"', 'Allow cross-origin loading', 'CORP cross-origin option has a human-readable label' ),
	array( 'value="require-corp"', 'Require resources to explicitly allow cross-origin use', 'COEP require-corp option has a human-readable label' ),
	array( 'value="credentialless"', 'without credentials', 'COEP credentialless option has a human-readable label' ),
	array( 'value="report-only"', 'Monitor only — report violations without blocking', 'CSP report-only mode has a human-readable label' ),
);

foreach ( $admin_label_cases as $case ) {
	$assert(
		false !== strpos( $admin_source, $case[0] ) && false !== strpos( $admin_source, $case[1] ),
		$case[2]
	);
}

$blocked_method = new ReflectionMethod( Admin::class, 'permission_feature_is_blocked' );
$blocked_method->setAccessible( true );

$assert( true === $blocked_method->invoke( null, 'camera=(), microphone=()', 'camera' ), 'feature helper detects an empty blocked allowlist' );
$assert( false === $blocked_method->invoke( null, 'camera=(self)', 'camera' ), 'feature helper does not mislabel a custom allowlist as fully blocked' );
$assert( false === $blocked_method->invoke( null, 'microphone=()', 'camera' ), 'feature helper does not match another feature' );

$origin_method = new ReflectionMethod( Server_Delivery::class, 'is_same_origin' );
$origin_method->setAccessible( true );
$assert( true === $origin_method->invoke( null, 'https://example.test/wp-includes/jquery.js?probe=1', 'https://example.test/' ), 'server verification permits a same-origin HTTPS WordPress asset' );
$assert( true === $origin_method->invoke( null, 'http://example.test:8080/wp-includes/jquery.js', 'http://example.test:8080/' ), 'server verification compares explicit same-origin ports correctly' );
$assert( false === $origin_method->invoke( null, 'https://cdn.example.test/jquery.js', 'https://example.test/' ), 'server verification rejects a CDN or other cross-origin asset URL' );
$assert( false === $origin_method->invoke( null, 'http://example.test/jquery.js', 'https://example.test/' ), 'server verification rejects a scheme change' );
$assert( false === $origin_method->invoke( null, 'https://user@example.test/jquery.js', 'https://example.test/' ), 'server verification rejects credential-bearing URLs' );
$verify_method = new ReflectionMethod( Server_Delivery::class, 'verify_headers' );
$verify_method->setAccessible( true );
$GLOBALS['playful_sparkle_security_headers_test_includes_url'] = 'https://cdn.example.test/wp-includes/';
$probe_count_before = $GLOBALS['playful_sparkle_security_headers_probe_requests'];
$cross_origin_result = $verify_method->invoke( null, array( 'X-Content-Type-Options' => 'nosniff' ) );
$assert( is_wp_error( $cross_origin_result ) && 'playful_sparkle_security_headers_probe_cross_origin' === $cross_origin_result->get_error_code(), 'server verification returns a clear error for a CDN asset URL' );
$assert( $probe_count_before === $GLOBALS['playful_sparkle_security_headers_probe_requests'], 'server verification does not send an HTTP request to a cross-origin asset URL' );
unset( $GLOBALS['playful_sparkle_security_headers_test_includes_url'] );

$legacy_settings = array(
	'csp_mode'   => 'report-only',
	'csp_policy' => "default-src 'self'",
);
unset( $GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] );
$GLOBALS['playful_sparkle_security_headers_test_options']['pssh_settings'] = $legacy_settings;
$GLOBALS['playful_sparkle_security_headers_test_options']['pssh_csp_reports'] = array( array( 'directive' => 'script-src' ) );
$GLOBALS['playful_sparkle_security_headers_test_options']['pssh_server_delivery_state'] = array( 'active' => true );
$GLOBALS['playful_sparkle_security_headers_test_options']['pssh_server_delivery_backup'] = array( 'contents' => 'original htaccess contents' );
Settings::migrate_legacy_options();
$assert( $legacy_settings === get_option( Settings::OPTION_NAME ), 'plugin rename migration preserves existing settings' );
$assert( array( array( 'directive' => 'script-src' ) ) === get_option( 'playful_sparkle_security_headers_csp_reports' ), 'plugin rename migration preserves stored CSP reports' );
$assert( array( 'active' => true ) === get_option( 'playful_sparkle_security_headers_server_delivery_state' ), 'plugin rename migration preserves server-delivery state' );
$assert( array( 'contents' => 'original htaccess contents' ) === get_option( 'playful_sparkle_security_headers_server_delivery_backup' ), 'plugin rename migration preserves the server-delivery rollback backup' );
$assert( null === get_option( 'pssh_settings', null ) && null === get_option( 'pssh_csp_reports', null ), 'plugin rename migration removes legacy options after successful migration' );
$GLOBALS['playful_sparkle_security_headers_test_options']['pssh_settings'] = $legacy_settings;
$GLOBALS['playful_sparkle_security_headers_test_options'][ Settings::OPTION_NAME ] = array( 'csp_mode' => 'enforce' );
Settings::migrate_legacy_options();
$assert( 'enforce' === get_option( Settings::OPTION_NAME )['csp_mode'], 'plugin rename migration does not overwrite settings already stored under the new option name' );

$assert( false !== strpos( $plugin_entry, 'Text Domain: playful-sparkle-security-headers' ), 'plugin text domain matches the renamed slug' );
$assert( false !== strpos( $plugin_entry, 'Plugin Name: Playful Sparkle Security Headers' ), 'plugin display name matches the full product identity' );

if ( 0 !== $failed ) {
	fwrite( STDERR, sprintf( "%d of %d validation assertions failed.\n", $failed, $assertions ) );
	exit( 1 );
}

fwrite( STDOUT, sprintf( 'All %d validation assertions passed.\n', $assertions ) );
