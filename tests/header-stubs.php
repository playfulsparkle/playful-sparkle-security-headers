<?php
/**
 * Namespaced PHP header substitutes for isolated response-header tests.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */
namespace PlayfulSparkle\SecurityHeaders;

/**
 * Allow the plugin to send headers regardless of the PHPUnit process output.
 *
 * @return bool Always false.
 */
function headers_sent() {
	return false;
}

/**
 * Provide the HTML content type expected by frontend header tests.
 *
 * @return string[] Fixed content-type header.
 */
function headers_list() {
	return array( 'Content-Type: text/html; charset=UTF-8' );
}

/**
 * Record a header operation instead of modifying the PHP response.
 *
 * @param string $header Header line.
 * @param bool $replace Whether the caller requested replacement.
 * @return void
 */
function header( $header, $replace = true ) {
	$GLOBALS['security_headers_test_sent_headers'][] = array( $header, $replace );
}
