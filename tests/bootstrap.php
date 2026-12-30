<?php

define( 'ABSPATH', dirname( __DIR__ ) . DIRECTORY_SEPARATOR );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );

if ( ! function_exists( 'get_option' ) ) {
	function get_option( $name, $default = false ) {
		return $GLOBALS['security_headers_test_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	function update_option( $name, $value, $autoload = null ) {
		$GLOBALS['security_headers_test_options'][ $name ] = $value;
		$GLOBALS['security_headers_test_option_writes'] = ( $GLOBALS['security_headers_test_option_writes'] ?? 0 ) + 1;
		return true;
	}
}

if ( ! function_exists( 'delete_option' ) ) {
	function delete_option( $name ) {
		unset( $GLOBALS['security_headers_test_options'][ $name ] );
		return true;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	function add_action( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
		return true;
	}
}

if ( ! class_exists( 'WP_REST_Server' ) ) {
	class WP_REST_Server {
		const CREATABLE = 'POST';
	}
}

if ( ! function_exists( 'register_rest_route' ) ) {
	function register_rest_route( $namespace, $route, $args ) {
		$GLOBALS['security_headers_test_rest_route'] = array( $namespace, $route, $args );
		return true;
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	function sanitize_text_field( $value ) {
		if ( is_object( $value ) || is_array( $value ) ) {
			return '';
		}
		return trim( strip_tags( (string) $value ) );
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	function sanitize_key( $value ) {
		return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) );
	}
}

if ( ! function_exists( 'absint' ) ) {
	function absint( $value ) {
		return abs( (int) $value );
	}
}

if ( ! function_exists( 'esc_html' ) ) {
	function esc_html( $value ) {
		return htmlspecialchars( (string) $value, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'esc_attr' ) ) {
	function esc_attr( $value ) {
		return esc_html( $value );
	}
}

if ( ! function_exists( 'esc_url' ) ) {
	function esc_url( $value ) {
		return esc_html( $value );
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	function esc_html__( $text, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( 'esc_html_x' ) ) {
	function esc_html_x( $text, $context, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( '_n' ) ) {
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === $number ? $single : $plural;
	}
}

if ( ! function_exists( 'esc_html_e' ) ) {
	function esc_html_e( $text, $domain = 'default' ) {
		echo esc_html( $text );
	}
}

if ( ! function_exists( 'esc_attr_e' ) ) {
	function esc_attr_e( $text, $domain = 'default' ) {
		echo esc_attr( $text );
	}
}

if ( ! function_exists( 'settings_fields' ) ) {
	function settings_fields( $group ) {}
}

if ( ! function_exists( 'checked' ) ) {
	function checked( $value ) {
		if ( $value ) {
			echo 'checked="checked"';
		}
	}
}

if ( ! function_exists( 'submit_button' ) ) {
	function submit_button( $text = '', $type = 'primary', $name = 'submit', $wrap = true ) {}
}

if ( ! function_exists( 'wp_nonce_field' ) ) {
	function wp_nonce_field( $action ) {}
}

if ( ! function_exists( 'number_format_i18n' ) ) {
	function number_format_i18n( $number ) {
		return number_format( $number );
	}
}

if ( ! function_exists( 'admin_url' ) ) {
	function admin_url( $path = '' ) {
		return 'https://example.test/wp-admin/' . $path;
	}
}

if ( ! function_exists( 'add_query_arg' ) ) {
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
	function sanitize_email( $value ) {
		return filter_var( (string) $value, FILTER_SANITIZE_EMAIL );
	}
}

if ( ! function_exists( 'is_email' ) ) {
	function is_email( $value ) {
		return false !== filter_var( (string) $value, FILTER_VALIDATE_EMAIL );
	}
}

if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	function is_multisite() {
		return false;
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $value ) {
		return $value;
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	function wp_parse_url( $url ) {
		return parse_url( (string) $url );
	}
}

if ( ! function_exists( 'wp_normalize_path' ) ) {
	function wp_normalize_path( $path ) {
		return str_replace( '\\', '/', (string) $path );
	}
}

if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( $value ) {
		return json_encode( $value );
	}
}

if ( ! function_exists( 'get_transient' ) ) {
	function get_transient( $key ) {
		return $GLOBALS['security_headers_test_transients'][ $key ] ?? false;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	function set_transient( $key, $value, $expiration = 0 ) {
		if ( ! empty( $GLOBALS['security_headers_test_transient_write_failure'] ) ) {
			return false;
		}
		$GLOBALS['security_headers_test_transients'][ $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_transient' ) ) {
	function delete_transient( $key ) {
		unset( $GLOBALS['security_headers_test_transients'][ $key ] );
		return true;
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	function wp_salt( $scheme = 'auth' ) {
		return 'test-secret';
	}
}

if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	function wp_using_ext_object_cache() {
		return ! empty( $GLOBALS['security_headers_test_external_cache'] );
	}
}

if ( ! function_exists( 'wp_cache_add' ) ) {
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
	function is_wp_error( $thing ) {
		return $thing instanceof \WP_Error;
	}
}

if ( ! function_exists( 'wp_safe_remote_get' ) ) {
	function wp_safe_remote_get( $url, $args = array() ) {
		return $GLOBALS['security_headers_test_http_response'] ?? array(
			'response' => array( 'code' => 200 ),
			'headers' => array(),
		);
	}
}

if ( ! function_exists( 'wp_remote_retrieve_response_code' ) ) {
	function wp_remote_retrieve_response_code( $response ) {
		return (int) ( $response['response']['code'] ?? 0 );
	}
}

if ( ! function_exists( 'wp_remote_retrieve_headers' ) ) {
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
