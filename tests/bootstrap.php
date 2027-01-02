<?php
/**
 * Minimal WordPress API substitutes used by isolated PHPUnit tests.
 *
 * State is held in globals and behavior is limited to the tested cases; these
 * stubs do not implement full WordPress semantics or persistent storage.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

define( 'ABSPATH', dirname( __DIR__ ) . DIRECTORY_SEPARATOR );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR', ABSPATH );
define( 'PLAYFUL_SPARKLE_SECURITY_HEADERS_FILE', ABSPATH . 'playful-sparkle-security-headers.php' );

if ( ! function_exists( 'plugins_url' ) ) {
	function plugins_url( $path = '', $plugin = '' ) {
		return 'https://example.test/plugins/' . $path;
	}
}

if ( ! function_exists( 'wp_enqueue_style' ) ) {
	function wp_enqueue_style( $handle, $src = '', $deps = array(), $version = false ) {
		$GLOBALS['security_headers_test_enqueued_styles'][ $handle ] = $src;
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * Test error retaining only the supplied message.
	 *
	 * @package PlayfulSparkle\SecurityHeaders
	 */
	class WP_Error {
		private $message;
		/**
		 * Create a test error; the code is ignored.
		 *
		 * @param string $code Unused error code.
		 * @param string $message Error message.
		 */
		public function __construct( $code = '', $message = '' ) {
			$this->message = $message;
		}
		/**
		 * Return the message supplied to the constructor.
		 *
		 * @return string Error message.
		 */
		public function get_error_message() {
			return $this->message;
		}
	}
}

if ( ! function_exists( 'get_home_path' ) ) {
	/**
	 * Return the configured test root or the bootstrap ABSPATH.
	 *
	 * @return string Test home path.
	 */
	function get_home_path() {
		return $GLOBALS['security_headers_test_home_path'] ?? ABSPATH;
	}
}

if ( ! function_exists( 'trailingslashit' ) ) {
	/**
	 * Replace trailing slash characters with a forward slash.
	 *
	 * @param string $value Input path.
	 * @return string Path with one trailing slash.
	 */
	function trailingslashit( $value ) {
		return rtrim( $value, '/\\' ) . '/';
	}
}

if ( ! function_exists( 'get_filesystem_method' ) ) {
	/**
	 * Pretend the test filesystem supports direct access.
	 *
	 * @param array $args Unused connection arguments.
	 * @param string $context Unused directory.
	 * @param bool $allow_relaxed_file_ownership Unused ownership flag.
	 * @return string Always direct.
	 */
	function get_filesystem_method( $args = array(), $context = '', $allow_relaxed_file_ownership = false ) {
		return 'direct';
	}
}

if ( ! function_exists( 'WP_Filesystem' ) ) {
	/**
	 * Check whether a fake filesystem was installed by a test.
	 *
	 * @param mixed $args Unused connection arguments.
	 * @param mixed $context Unused directory.
	 * @param bool $allow_relaxed_file_ownership Unused ownership flag.
	 * @return bool Whether the filesystem global is set.
	 */
	function WP_Filesystem( $args = false, $context = false, $allow_relaxed_file_ownership = false ) {
		return isset( $GLOBALS['wp_filesystem'] );
	}
}

if ( ! function_exists( 'get_option' ) ) {
	/**
	 * Return an option from the PHPUnit in-memory option store.
	 *
	 * @param string $name Option name.
	 * @param mixed  $default Default value.
	 * @return mixed
	 */
	function get_option( $name, $default = false ) {
		$GLOBALS['security_headers_test_option_reads'][ $name ] = ( $GLOBALS['security_headers_test_option_reads'][ $name ] ?? 0 ) + 1;
		return $GLOBALS['security_headers_test_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	/**
	 * Store an option and increment the test write counter.
	 *
	 * @param string $name Option name.
	 * @param mixed  $value Option value.
	 * @param bool|null $autoload Unused autoload flag.
	 * @return bool Always true.
	 */
	function update_option( $name, $value, $autoload = null ) {
		$GLOBALS['security_headers_test_options'][ $name ] = $value;
		$GLOBALS['security_headers_test_option_writes'] = ( $GLOBALS['security_headers_test_option_writes'] ?? 0 ) + 1;
		return true;
	}
}

if ( ! function_exists( 'delete_option' ) ) {
	/**
	 * Remove an option from the PHPUnit option store.
	 *
	 * @param string $name Option name.
	 * @return bool
	 */
	function delete_option( $name ) {
		unset( $GLOBALS['security_headers_test_options'][ $name ] );
		return true;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	/**
	 * Stub WordPress action registration for isolated tests.
	 *
	 * @param string   $hook Action hook name.
	 * @param callable $callback Registered callback.
	 * @param int      $priority Execution priority.
	 * @param int      $accepted_args Number of accepted arguments.
	 * @return bool
	 */
	function add_action( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
		return true;
	}
}

if ( ! function_exists( 'add_settings_error' ) ) {
	/**
	 * Record a settings error in test global state.
	 *
	 * @param string $setting Setting name.
	 * @param string $code Error code.
	 * @param string $message Error message.
	 * @param string $type Message type.
	 * @return void
	 */
	function add_settings_error( $setting, $code, $message, $type = 'error' ) {
		$GLOBALS['security_headers_test_settings_errors'][] = compact( 'setting', 'code', 'message', 'type' );
	}
}

if ( ! class_exists( 'WP_REST_Server' ) ) {
	/**
	 * Minimal REST server constants used by route registration tests.
	 *
	 * @package PlayfulSparkle\SecurityHeaders
	 */
	class WP_REST_Server {
		const CREATABLE = 'POST';
	}
}

if ( ! class_exists( 'WP_REST_Request' ) ) {
	/**
	 * Test REST request with a fixed JSON content type and supplied body.
	 *
	 * @package PlayfulSparkle\SecurityHeaders
	 */
	class WP_REST_Request {
		private $body;
		/**
		 * Retain a request body for the report handler.
		 *
		 * @param string $body Raw request body.
		 */
		public function __construct( $body ) { $this->body = $body; }
		/**
		 * Return the fixed JSON content type regardless of the header name.
		 *
		 * @param string $name Unused header name.
		 * @return string Always application/json.
		 */
		public function get_header( $name ) { return 'application/json'; }
		/**
		 * Return the supplied request body.
		 *
		 * @return string Raw body.
		 */
		public function get_body() { return $this->body; }
	}
}

if ( ! class_exists( 'WP_REST_Response' ) ) {
	/**
	 * Test REST response retaining data but not the HTTP status.
	 *
	 * @package PlayfulSparkle\SecurityHeaders
	 */
	class WP_REST_Response {
		public $data;
		/**
		 * Retain response data; the status is ignored by this fake.
		 *
		 * @param mixed $data Response data.
		 * @param int $status Unused HTTP status.
		 */
		public function __construct( $data, $status ) { $this->data = $data; }
	}
}

if ( ! function_exists( 'home_url' ) ) {
	/**
	 * Return a fixed HTTPS test origin followed by the requested path.
	 *
	 * @param string $path Path to append.
	 * @param string|null $scheme Unused scheme.
	 * @return string Test URL.
	 */
	function home_url( $path = '', $scheme = null ) { return ( $GLOBALS['security_headers_test_home_url'] ?? 'https://example.test' ) . $path; }
}

if ( ! function_exists( 'apply_filters' ) ) {
	/**
	 * Return the configured test replacement for a filter, if present.
	 *
	 * @param string $name Filter name.
	 * @param mixed $value Default value.
	 * @return mixed Configured replacement or original value.
	 */
	function apply_filters( $name, $value ) {
		return $GLOBALS['security_headers_test_filters'][ $name ] ?? $value;
	}
}

if ( ! function_exists( 'wp_next_scheduled' ) ) {
	/**
	 * Look up a fake scheduled timestamp by hook name.
	 *
	 * @param string $hook Event hook.
	 * @param array $args Unused arguments.
	 * @return int|false Scheduled timestamp or false.
	 */
	function wp_next_scheduled( $hook, $args = array() ) {
		return $GLOBALS['security_headers_test_scheduled'][ $hook ] ?? false;
	}
}

if ( ! function_exists( 'wp_schedule_single_event' ) ) {
	/**
	 * Store one scheduled timestamp by hook name in test state.
	 *
	 * @param int $timestamp Event timestamp.
	 * @param string $hook Event hook.
	 * @param array $args Unused arguments.
	 * @param bool $wp_error Unused error flag.
	 * @return bool Always true.
	 */
	function wp_schedule_single_event( $timestamp, $hook, $args = array(), $wp_error = false ) {
		$GLOBALS['security_headers_test_scheduled'][ $hook ] = $timestamp;
		return true;
	}
}

if ( ! function_exists( 'wp_clear_scheduled_hook' ) ) {
	/**
	 * Remove a fake event and record the current site when available.
	 *
	 * @param string $hook Event hook.
	 * @param array $args Unused arguments.
	 * @param bool $wp_error Unused error flag.
	 * @return int Always one, even if no event was present.
	 */
	function wp_clear_scheduled_hook( $hook, $args = array(), $wp_error = false ) {
		if ( isset( $GLOBALS['security_headers_test_current_site'] ) ) {
			$GLOBALS['security_headers_test_cleared_sites'][] = $GLOBALS['security_headers_test_current_site'];
		}
		unset( $GLOBALS['security_headers_test_scheduled'][ $hook ] );
		return 1;
	}
}

if ( ! function_exists( 'get_bloginfo' ) ) {
	/**
	 * Return the fixed test site name.
	 *
	 * @param string $show Unused requested field.
	 * @param string $filter Unused filter mode.
	 * @return string Always Test site.
	 */
	function get_bloginfo( $show = '', $filter = 'raw' ) { return 'Test site'; }
}

if ( ! function_exists( 'wp_mail' ) ) {
	/**
	 * Record recipient, subject, and body without sending mail.
	 *
	 * @param mixed $to Recipient.
	 * @param string $subject Subject.
	 * @param string $message Body.
	 * @param mixed $headers Unused headers.
	 * @param array $attachments Unused attachments.
	 * @return bool Always true.
	 */
	function wp_mail( $to, $subject, $message, $headers = '', $attachments = array() ) {
		$GLOBALS['security_headers_test_mail'][] = array( $to, $subject, $message );
		return true;
	}
}

if ( ! function_exists( 'register_rest_route' ) ) {
	/**
	 * Store a REST route registration in the PHPUnit bootstrap state.
	 *
	 * @param string $namespace Route namespace.
	 * @param string $route Route pattern.
	 * @param array  $args Route handlers.
	 * @return bool
	 */
	function register_rest_route( $namespace, $route, $args ) {
		$GLOBALS['security_headers_test_rest_route'] = array( $namespace, $route, $args );
		return true;
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	/**
	 * Strip tags and trim scalar test input; reject arrays and objects.
	 *
	 * @param mixed $value Input value.
	 * @return string Simplified sanitized value.
	 */
	function sanitize_text_field( $value ) {
		if ( is_object( $value ) || is_array( $value ) ) {
			return '';
		}
		return trim( strip_tags( (string) $value ) );
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	/**
	 * Lowercase a value and remove characters outside the test key alphabet.
	 *
	 * @param mixed $value Input value.
	 * @return string Sanitized key.
	 */
	function sanitize_key( $value ) {
		return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) );
	}
}

if ( ! function_exists( 'absint' ) ) {
	/**
	 * Cast a value to an integer and return its absolute value.
	 *
	 * @param mixed $value Input value.
	 * @return int Absolute integer.
	 */
	function absint( $value ) {
		return abs( (int) $value );
	}
}

if ( ! function_exists( 'esc_html' ) ) {
	/**
	 * Escape a string for test HTML output using htmlspecialchars().
	 *
	 * @param mixed $value Input value.
	 * @return string Escaped text.
	 */
	function esc_html( $value ) {
		return htmlspecialchars( (string) $value, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'esc_attr' ) ) {
	/**
	 * Escape a test attribute using the HTML escaping stub.
	 *
	 * @param mixed $value Input value.
	 * @return string Escaped attribute.
	 */
	function esc_attr( $value ) {
		return esc_html( $value );
	}
}

if ( ! function_exists( 'esc_url' ) ) {
	/**
	 * Escape a test URL using the HTML escaping stub, without URL validation.
	 *
	 * @param mixed $value Input value.
	 * @return string Escaped text.
	 */
	function esc_url( $value ) {
		return esc_html( $value );
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	/**
	 * Escape untranslated test text.
	 *
	 * @param string $text Text to escape.
	 * @param string $domain Unused text domain.
	 * @return string Escaped text.
	 */
	function esc_html__( $text, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( 'esc_html_x' ) ) {
	/**
	 * Escape untranslated contextual test text.
	 *
	 * @param string $text Text to escape.
	 * @param string $context Unused translation context.
	 * @param string $domain Unused text domain.
	 * @return string Escaped text.
	 */
	function esc_html_x( $text, $context, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( '_n' ) ) {
	/**
	 * Select the untranslated singular only for integer one.
	 *
	 * @param string $single Singular text.
	 * @param string $plural Plural text.
	 * @param int $number Count.
	 * @param string $domain Unused text domain.
	 * @return string Selected text.
	 */
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === $number ? $single : $plural;
	}
}

if ( ! function_exists( 'esc_html_e' ) ) {
	/**
	 * Echo escaped untranslated test text.
	 *
	 * @param string $text Text to escape.
	 * @param string $domain Unused text domain.
	 * @return void
	 */
	function esc_html_e( $text, $domain = 'default' ) {
		echo esc_html( $text );
	}
}

if ( ! function_exists( 'esc_attr_e' ) ) {
	/**
	 * Echo escaped untranslated test attribute text.
	 *
	 * @param string $text Text to escape.
	 * @param string $domain Unused text domain.
	 * @return void
	 */
	function esc_attr_e( $text, $domain = 'default' ) {
		echo esc_attr( $text );
	}
}

if ( ! function_exists( 'settings_fields' ) ) {
	/**
	 * Stub settings fields output for isolated PHPUnit rendering tests.
	 *
	 * @param string $group Settings group.
	 * @return void
	 */
	function settings_fields( $group ) {}
}

if ( ! function_exists( 'checked' ) ) {
	/**
	 * Echo a checked attribute for truthy test input.
	 *
	 * @param mixed $value Checked state.
	 * @return void
	 */
	function checked( $value ) {
		if ( $value ) {
			echo 'checked="checked"';
		}
	}
}

if ( ! function_exists( 'selected' ) ) {
	/**
	 * Echo a selected attribute when the compared values loosely match.
	 *
	 * @param mixed $selected Selected value.
	 * @param mixed $current Current value.
	 * @param bool $display Whether to echo the attribute.
	 * @return void
	 */
	function selected( $selected, $current = true, $display = true ) {
		if ( $selected == $current && $display ) {
			echo 'selected="selected"';
		}
	}
}

if ( ! function_exists( 'esc_textarea' ) ) {
	/**
	 * Escape test textarea content using the HTML escaping stub.
	 *
	 * @param mixed $text Text to escape.
	 * @return string Escaped text.
	 */
	function esc_textarea( $text ) { return esc_html( $text ); }
}

if ( ! function_exists( 'submit_button' ) ) {
	/**
	 * Stub submit button rendering for isolated admin tests.
	 *
	 * @param string $text Button text.
	 * @param string $type Button type.
	 * @param string $name Input name.
	 * @param bool   $wrap Whether to wrap.
	 * @return void
	 */
	function submit_button( $text = '', $type = 'primary', $name = 'submit', $wrap = true ) {}
}

if ( ! function_exists( 'wp_nonce_field' ) ) {
	/**
	 * Suppress nonce-field output in isolated tests.
	 *
	 * @param string $action Unused nonce action.
	 * @return void
	 */
	function wp_nonce_field( $action ) {}
}

if ( ! function_exists( 'number_format_i18n' ) ) {
	/**
	 * Format a number using PHP's default number_format() behavior.
	 *
	 * @param int|float $number Number to format.
	 * @return string Formatted number.
	 */
	function number_format_i18n( $number ) {
		return number_format( $number );
	}
}

if ( ! function_exists( 'admin_url' ) ) {
	/**
	 * Append a path to the fixed test admin URL.
	 *
	 * @param string $path Relative admin path.
	 * @return string Test admin URL.
	 */
	function admin_url( $path = '' ) {
		return 'https://example.test/wp-admin/' . $path;
	}
}

if ( ! function_exists( 'add_query_arg' ) ) {
	/**
	 * Append query arguments to a URL for test rendering.
	 *
	 * @param array<string,string>|string $key Query arguments or key.
	 * @param mixed                       $value Value or existing URL.
	 * @param string|null                 $url Existing URL.
	 * @return string
	 */
	function add_query_arg( $key, $value = null, $url = null ) {
		if ( is_array( $key ) ) {
			$args = $key;
			$url  = $value;
		} else {
			$args = array( $key => $value );
		}
		return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $args );
	}
}

if ( ! function_exists( 'sanitize_email' ) ) {
	/**
	 * Sanitize a test email with PHP's email filter.
	 *
	 * @param mixed $value Email value.
	 * @return string Sanitized email.
	 */
	function sanitize_email( $value ) {
		return filter_var( (string) $value, FILTER_SANITIZE_EMAIL );
	}
}

if ( ! function_exists( 'is_email' ) ) {
	/**
	 * Validate a test email with PHP's email filter.
	 *
	 * @param mixed $value Email value.
	 * @return bool Whether the filter accepts the address.
	 */
	function is_email( $value ) {
		return false !== filter_var( (string) $value, FILTER_VALIDATE_EMAIL );
	}
}

if ( ! function_exists( '__' ) ) {
	/**
	 * Return untranslated test text.
	 *
	 * @param string $text Text.
	 * @param string $domain Unused text domain.
	 * @return string Original text.
	 */
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	/**
	 * Read the test multisite flag.
	 *
	 * @return bool Whether the flag is truthy.
	 */
	function is_multisite() {
		return ! empty( $GLOBALS['security_headers_test_multisite'] );
	}
}

if ( ! function_exists( 'get_sites' ) ) {
	/**
	 * Return a page of fake site IDs in insertion order.
	 *
	 * @param array<string,mixed> $args Requires offset and number entries.
	 * @return array<int,int|string> Site IDs from test state.
	 */
	function get_sites( $args = array() ) {
		return array_slice( array_keys( $GLOBALS['security_headers_test_sites'] ), $args['offset'], $args['number'] );
	}
}

if ( ! function_exists( 'switch_to_blog' ) ) {
	/**
	 * Push the current option store and load a fake site's options.
	 *
	 * @param int $site_id Site ID present in test state.
	 * @param mixed $deprecated Unused argument.
	 * @return bool Always true.
	 */
	function switch_to_blog( $site_id, $deprecated = null ) {
		$GLOBALS['security_headers_test_site_stack'][] = $GLOBALS['security_headers_test_options'];
		$GLOBALS['security_headers_test_current_site'] = $site_id;
		$GLOBALS['security_headers_test_options'] = $GLOBALS['security_headers_test_sites'][ $site_id ];
		return true;
	}
}

if ( ! function_exists( 'restore_current_blog' ) ) {
	/**
	 * Save the fake site's options and restore the previous option store.
	 *
	 * @return bool Always true.
	 */
	function restore_current_blog() {
		$GLOBALS['security_headers_test_sites'][ $GLOBALS['security_headers_test_current_site'] ] = $GLOBALS['security_headers_test_options'];
		$GLOBALS['security_headers_test_options'] = array_pop( $GLOBALS['security_headers_test_site_stack'] );
		return true;
	}
}

if ( ! function_exists( 'is_customize_preview' ) ) {
	/**
	 * Read the test Customizer-preview flag.
	 *
	 * @return bool Whether the flag is truthy.
	 */
	function is_customize_preview() {
		return ! empty( $GLOBALS['security_headers_test_customize_preview'] );
	}
}

if ( ! function_exists( 'is_admin' ) ) {
	/**
	 * Treat isolated requests as frontend requests.
	 *
	 * @return bool Always false.
	 */
	function is_admin() { return false; }
}

if ( ! function_exists( 'is_feed' ) ) {
	/**
	 * Treat isolated requests as non-feed requests.
	 *
	 * @param mixed $feeds Unused feed selector.
	 * @return bool Always false.
	 */
	function is_feed( $feeds = '' ) { return false; }
}

if ( ! function_exists( 'is_ssl' ) ) {
	/**
	 * Treat isolated requests as non-SSL requests.
	 *
	 * @return bool Always false.
	 */
	function is_ssl() { return false; }
}

if ( ! function_exists( 'esc_url_raw' ) ) {
	/**
	 * Return the supplied test URL without validation.
	 *
	 * @param string $url URL.
	 * @param array|null $protocols Unused protocols.
	 * @return string Original URL.
	 */
	function esc_url_raw( $url, $protocols = null ) { return $url; }
}

if ( ! function_exists( 'rest_url' ) ) {
	/**
	 * Append a path to the fixed test REST root.
	 *
	 * @param string $path REST path.
	 * @param string $scheme Unused scheme.
	 * @return string Test REST URL.
	 */
	function rest_url( $path = '', $scheme = 'rest' ) { return 'https://example.test/wp-json/' . $path; }
}

if ( ! function_exists( 'wp_unslash' ) ) {
	/**
	 * Return test input unchanged rather than removing slashes.
	 *
	 * @param mixed $value Input value.
	 * @return mixed Original value.
	 */
	function wp_unslash( $value ) {
		return $value;
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	/**
	 * Parse a URL with PHP's parse_url().
	 *
	 * @param string $url URL.
	 * @return array<string,mixed>|false Parsed components or false.
	 */
	function wp_parse_url( $url ) {
		return parse_url( (string) $url );
	}
}

if ( ! function_exists( 'wp_normalize_path' ) ) {
	/**
	 * Replace backslashes in a test path with forward slashes.
	 *
	 * @param string $path Filesystem path.
	 * @return string Normalized path.
	 */
	function wp_normalize_path( $path ) {
		return str_replace( '\\', '/', (string) $path );
	}
}

if ( ! function_exists( 'wp_json_encode' ) ) {
	/**
	 * Encode a test value using PHP's default JSON options.
	 *
	 * @param mixed $value Value to encode.
	 * @return string|false JSON or false on failure.
	 */
	function wp_json_encode( $value ) {
		return json_encode( $value );
	}
}

if ( ! function_exists( 'get_transient' ) ) {
	/**
	 * Read a fake transient without enforcing expiration.
	 *
	 * @param string $key Transient key.
	 * @return mixed Stored value or false.
	 */
	function get_transient( $key ) {
		return $GLOBALS['security_headers_test_transients'][ $key ] ?? false;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	/**
	 * Store a transient and optionally simulate a write failure.
	 *
	 * @param string $key Transient key.
	 * @param mixed  $value Stored value.
	 * @param int    $expiration Unused lifetime in seconds.
	 * @return bool False when test state simulates a write failure.
	 */
	function set_transient( $key, $value, $expiration = 0 ) {
		if ( ! empty( $GLOBALS['security_headers_test_transient_write_failure'] ) ) {
			return false;
		}
		$GLOBALS['security_headers_test_transients'][ $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_transient' ) ) {
	/**
	 * Remove a fake transient.
	 *
	 * @param string $key Transient key.
	 * @return bool Always true.
	 */
	function delete_transient( $key ) {
		unset( $GLOBALS['security_headers_test_transients'][ $key ] );
		return true;
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	/**
	 * Return a fixed non-secret salt for isolated tests.
	 *
	 * @param string $scheme Unused salt scheme.
	 * @return string Fixed test salt.
	 */
	function wp_salt( $scheme = 'auth' ) {
		return 'test-secret';
	}
}

if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	/**
	 * Read the fake external-object-cache flag.
	 *
	 * @return bool Whether the flag is truthy.
	 */
	function wp_using_ext_object_cache() {
		return ! empty( $GLOBALS['security_headers_test_external_cache'] );
	}
}

if ( ! function_exists( 'wp_cache_add' ) ) {
	/**
	 * Add an external-cache value for PHPUnit cache simulations.
	 *
	 * @param string $key Cache key.
	 * @param mixed  $value Cache value.
	 * @param string $group Unused cache group.
	 * @param int    $expiration Lifetime.
	 * @return bool
	 */
	function wp_cache_add( $key, $value, $group = '', $expiration = 0 ) {
		if ( isset( $GLOBALS['security_headers_test_cache'][ $key ] ) ) {
			return false;
		}
		$GLOBALS['security_headers_test_cache'][ $key ] = $value;
		$GLOBALS['security_headers_test_cache_expirations'][ $key ] = time() + (int) $expiration;
		return true;
	}
}

if ( ! function_exists( 'wp_cache_get' ) ) {
	/**
	 * Read a fake cache entry and discard it if its recorded expiry has passed.
	 *
	 * @param string $key Cache key.
	 * @param string $group Unused cache group.
	 * @return mixed Cached value or false.
	 */
	function wp_cache_get( $key, $group = '' ) {
		if ( isset( $GLOBALS['security_headers_test_cache_expirations'][ $key ] )
			&& $GLOBALS['security_headers_test_cache_expirations'][ $key ] <= time()
		) {
			unset( $GLOBALS['security_headers_test_cache'][ $key ], $GLOBALS['security_headers_test_cache_expirations'][ $key ] );
			return false;
		}
		return $GLOBALS['security_headers_test_cache'][ $key ] ?? false;
	}
}

if ( ! function_exists( 'wp_cache_incr' ) ) {
	/**
	 * Increment a fake cache entry or return a configured test override.
	 *
	 * @param string $key Cache key.
	 * @param int $offset Increment.
	 * @param string $group Unused cache group.
	 * @return int|false Updated value, override, or false for a missing key.
	 */
	function wp_cache_incr( $key, $offset = 1, $group = '' ) {
		if ( array_key_exists( 'security_headers_test_cache_incr_result', $GLOBALS ) ) {
			return $GLOBALS['security_headers_test_cache_incr_result'];
		}
		if ( ! isset( $GLOBALS['security_headers_test_cache'][ $key ] ) ) {
			return false;
		}
		$GLOBALS['security_headers_test_cache'][ $key ] += $offset;
		return $GLOBALS['security_headers_test_cache'][ $key ];
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	/**
	 * Identify an instance of the test WP_Error class.
	 *
	 * @param mixed $thing Value to inspect.
	 * @return bool Whether the value is a WP_Error.
	 */
	function is_wp_error( $thing ) {
		return $thing instanceof \WP_Error;
	}
}

if ( ! function_exists( 'wp_safe_remote_get' ) ) {
	/**
	 * Return a configured mock HTTP response for delivery audit tests.
	 *
	 * @param string $url Unused target URL.
	 * @param array  $args Unused request arguments.
	 * @return array<string,mixed>|WP_Error Configured response or default empty success.
	 */
	function wp_safe_remote_get( $url, $args = array() ) {
		return $GLOBALS['security_headers_test_http_response'] ?? array(
			'response' => array( 'code' => 200 ),
			'headers' => array(),
		);
	}
}

if ( ! function_exists( 'includes_url' ) ) {
	/**
	 * Append a path to the configured test includes URL.
	 *
	 * @param string $path Asset path.
	 * @param string|null $scheme Unused scheme.
	 * @return string Test asset URL.
	 */
	function includes_url( $path = '', $scheme = null ) {
		return $GLOBALS['security_headers_test_includes_url'] . $path;
	}
}

if ( ! function_exists( 'wp_rand' ) ) {
	/**
	 * Return the requested lower bound for deterministic test URLs.
	 *
	 * @param int|null $min Lower bound.
	 * @param int|null $max Unused upper bound.
	 * @return int|null Supplied lower bound.
	 */
	function wp_rand( $min = null, $max = null ) {
		return $min;
	}
}

if ( ! function_exists( 'wp_remote_get' ) ) {
	/**
	 * Return the HTTP response configured in test state.
	 *
	 * @param string $url Unused target URL.
	 * @param array $args Unused request arguments.
	 * @return array<string,mixed>|WP_Error Configured response.
	 */
	function wp_remote_get( $url, $args = array() ) {
		return $GLOBALS['security_headers_test_http_response'];
	}
}

if ( ! function_exists( 'wp_remote_retrieve_header' ) ) {
	/**
	 * Read an exact-case header from the mock response.
	 *
	 * @param array<string,mixed> $response Mock HTTP response.
	 * @param string $header Header name.
	 * @return mixed Header value or an empty string.
	 */
	function wp_remote_retrieve_header( $response, $header ) {
		return $response['headers'][ $header ] ?? '';
	}
}

if ( ! function_exists( 'wp_remote_retrieve_response_code' ) ) {
	/**
	 * Read the status code from a fake HTTP response.
	 *
	 * @param array<string,mixed> $response Mock HTTP response.
	 * @return int Status code, or zero when absent.
	 */
	function wp_remote_retrieve_response_code( $response ) {
		return (int) ( $response['response']['code'] ?? 0 );
	}
}

if ( ! function_exists( 'wp_remote_retrieve_headers' ) ) {
	/**
	 * Read headers from a fake HTTP response.
	 *
	 * @param array<string,mixed> $response Mock HTTP response.
	 * @return array<string,mixed> Header map, or an empty array.
	 */
	function wp_remote_retrieve_headers( $response ) {
		return $response['headers'] ?? array();
	}
}

$GLOBALS['security_headers_test_options'] = array(
	'admin_email' => 'admin@example.test',
);
$GLOBALS['security_headers_test_transients'] = array();
$GLOBALS['security_headers_test_cache'] = array();
$GLOBALS['security_headers_test_cache_expirations'] = array();
$GLOBALS['security_headers_test_option_writes'] = 0;

require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-settings.php';
require_once __DIR__ . '/header-stubs.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-headers.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-server-delivery.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-admin.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-reports.php';
