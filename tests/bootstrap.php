<?php
/**
 * Minimal WordPress API stubs used by PHPUnit integration tests.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

define( 'ABSPATH', dirname( __DIR__ ) . DIRECTORY_SEPARATOR );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );

if ( ! function_exists( 'get_option' ) ) {
	/**
	 * Return an option from the PHPUnit in-memory option store.
	 *
	 * @param string $name Option name.
	 * @param mixed  $default Default value.
	 * @return mixed
	 */
	function get_option( $name, $default = false ) {
		return $GLOBALS['security_headers_test_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	/**
	 * Store an option and increment the test write counter.
	 *
	 * @param string $name Option name.
	 * @param mixed  $value Option value.
	 * @param bool|null $autoload Whether WordPress should autoload the option.
	 * @return bool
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
	/** @param mixed $value Input value. @return string */
	function sanitize_text_field( $value ) {
		if ( is_object( $value ) || is_array( $value ) ) {
			return '';
		}
		return trim( strip_tags( (string) $value ) );
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	/** @param mixed $value Input value. @return string */
	function sanitize_key( $value ) {
		return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) );
	}
}

if ( ! function_exists( 'absint' ) ) {
	/** @param mixed $value Input value. @return int */
	function absint( $value ) {
		return abs( (int) $value );
	}
}

if ( ! function_exists( 'esc_html' ) ) {
	/** @param mixed $value Input value. @return string */
	function esc_html( $value ) {
		return htmlspecialchars( (string) $value, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'esc_attr' ) ) {
	/** @param mixed $value Input value. @return string */
	function esc_attr( $value ) {
		return esc_html( $value );
	}
}

if ( ! function_exists( 'esc_url' ) ) {
	/** @param mixed $value Input value. @return string */
	function esc_url( $value ) {
		return esc_html( $value );
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	/** @param string $text Text to return. @param string $domain Text domain. @return string */
	function esc_html__( $text, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( 'esc_html_x' ) ) {
	/** @param string $text Text. @param string $context Context. @param string $domain Domain. @return string */
	function esc_html_x( $text, $context, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( '_n' ) ) {
	/** @param string $single Singular. @param string $plural Plural. @param int $number Number. @param string $domain Domain. @return int */
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === $number ? $single : $plural;
	}
}

if ( ! function_exists( 'esc_html_e' ) ) {
	/** @param string $text Text. @param string $domain Domain. @return void */
	function esc_html_e( $text, $domain = 'default' ) {
		echo esc_html( $text );
	}
}

if ( ! function_exists( 'esc_attr_e' ) ) {
	/** @param string $text Text. @param string $domain Domain. @return void */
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
	/** @param mixed $value Checked state. @return void */
	function checked( $value ) {
		if ( $value ) {
			echo 'checked="checked"';
		}
	}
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
	/** @param string $action Nonce action. @return void */
	function wp_nonce_field( $action ) {}
}

if ( ! function_exists( 'number_format_i18n' ) ) {
	/** @param int|float $number Number to format. @return string */
	function number_format_i18n( $number ) {
		return number_format( $number );
	}
}

if ( ! function_exists( 'admin_url' ) ) {
	/** @param string $path Relative admin path. @return string */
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
	/** @param mixed $value Email value. @return string */
	function sanitize_email( $value ) {
		return filter_var( (string) $value, FILTER_SANITIZE_EMAIL );
	}
}

if ( ! function_exists( 'is_email' ) ) {
	/** @param mixed $value Email value. @return bool */
	function is_email( $value ) {
		return false !== filter_var( (string) $value, FILTER_VALIDATE_EMAIL );
	}
}

if ( ! function_exists( '__' ) ) {
	/** @param string $text Text. @param string $domain Domain. @return string */
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	/** @return bool */
	function is_multisite() {
		return false;
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	/** @param mixed $value Input value. @return mixed */
	function wp_unslash( $value ) {
		return $value;
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	/** @param string $url URL. @return array<string,mixed>|false */
	function wp_parse_url( $url ) {
		return parse_url( (string) $url );
	}
}

if ( ! function_exists( 'wp_normalize_path' ) ) {
	/** @param string $path Filesystem path. @return string */
	function wp_normalize_path( $path ) {
		return str_replace( '\\', '/', (string) $path );
	}
}

if ( ! function_exists( 'wp_json_encode' ) ) {
	/** @param mixed $value Value to encode. @return string|false */
	function wp_json_encode( $value ) {
		return json_encode( $value );
	}
}

if ( ! function_exists( 'get_transient' ) ) {
	/** @param string $key Transient key. @return mixed */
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
	 * @param int    $expiration Lifetime in seconds.
	 * @return bool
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
	/** @param string $key Transient key. @return bool */
	function delete_transient( $key ) {
		unset( $GLOBALS['security_headers_test_transients'][ $key ] );
		return true;
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	/** @param string $scheme Salt scheme. @return string */
	function wp_salt( $scheme = 'auth' ) {
		return 'test-secret';
	}
}

if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	/** @return bool */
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
	 * @param string $group Cache group.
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
	/** @param string $key Key. @param string $group Group. @return mixed|false */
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
	/** @param string $key Key. @param int $offset Increment. @param string $group Group. @return int|false */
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
	/** @param mixed $thing Value to inspect. @return bool */
	function is_wp_error( $thing ) {
		return $thing instanceof \WP_Error;
	}
}

if ( ! function_exists( 'wp_safe_remote_get' ) ) {
	/**
	 * Return a configured mock HTTP response for delivery audit tests.
	 *
	 * @param string $url Target URL.
	 * @param array  $args Request arguments.
	 * @return array<string,mixed>
	 */
	function wp_safe_remote_get( $url, $args = array() ) {
		return $GLOBALS['security_headers_test_http_response'] ?? array(
			'response' => array( 'code' => 200 ),
			'headers' => array(),
		);
	}
}

if ( ! function_exists( 'wp_remote_retrieve_response_code' ) ) {
	/** @param array<string,mixed> $response Mock HTTP response. @return int */
	function wp_remote_retrieve_response_code( $response ) {
		return (int) ( $response['response']['code'] ?? 0 );
	}
}

if ( ! function_exists( 'wp_remote_retrieve_headers' ) ) {
	/** @param array<string,mixed> $response Mock HTTP response. @return array<string,mixed> */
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
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-server-delivery.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-admin.php';
require_once dirname( __DIR__ ) . '/includes/class-playful-sparkle-security-headers-reports.php';
