<?php
/**
 * HTTP response header delivery.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

namespace PlayfulSparkle\SecurityHeaders;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Sends configured headers on WordPress-generated responses.
 *
 * Headers verified as active in the managed Apache/LiteSpeed layer are omitted
 * here to avoid duplicates. PHP remains the fallback when the managed block
 * is missing or has changed.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */
final class Headers {

	/**
	 * Prevent duplicate sends when more than one WordPress context hook fires.
	 *
	 * @var bool
	 */
	private static $sent = false;

	/**
	 * Register send() for frontend, admin, and login response hooks.
	 *
	 * @return void
	 */
	public static function init(): void {
		add_action( 'send_headers', array( __CLASS__, 'send' ), 99 );
		add_action( 'admin_init', array( __CLASS__, 'send' ), 99 );
		add_action( 'login_init', array( __CLASS__, 'send' ), 99 );
	}

	/**
	 * Emit configured headers once if PHP can still modify the response.
	 *
	 * Verified server-managed headers are skipped. Advanced policies are
	 * limited to frontend HTML; Customizer previews omit PHP framing and
	 * enforced CSP. Existing PHP header values are replaced except for CSP,
	 * which is appended by send_csp().
	 *
	 * @param \WP|null $wp WordPress request object passed by send_headers; unused.
	 * @return void
	 */
	public static function send( $wp = null ): void {
		if ( self::$sent || headers_sent() ) {
			return;
		}
		self::$sent = true;

		$settings          = Settings::get();
		$server_snapshot   = Server_Delivery::get_response_managed_snapshot( $settings );
		$is_admin_context  = is_admin() || self::is_login_request();
		$is_frontend_html  = ! $is_admin_context && self::is_frontend_html_request();
		$is_preview        = is_customize_preview();
		$headers = self::build_delivery_headers(
			$settings,
			$server_snapshot,
			$is_frontend_html,
			$is_preview
		);

		foreach ( $headers as $name => $value ) {
			$value = Settings::sanitize_header_value( $value, 8192 );

			if ( '' !== $value ) {
				// Replace PHP-managed duplicates of the same header. Server/CDN
				// headers remain outside PHP's control and must be checked separately.
				header( $name . ': ' . $value, true );
			}
		}

		if ( $is_frontend_html && ( ! $is_preview || 'enforce' !== $settings['csp_mode'] ) ) {
			self::send_csp( $settings );
		}
	}

	/**
	 * Build the PHP response-header map for the current request context.
	 *
	 * @param array<string,mixed> $settings Validated settings snapshot.
	 * @param array<string,mixed> $server_snapshot Server-managed header snapshot.
	 * @param bool                $is_frontend_html Whether advanced policies may be sent.
	 * @param bool                $is_preview Whether this is a Customizer preview.
	 * @return array<string,string> PHP headers keyed by header name.
	 */
	private static function build_delivery_headers( array $settings, array $server_snapshot, bool $is_frontend_html, bool $is_preview ): array {
		$headers = array();

		if ( ! empty( $settings['enable_x_content_type_options'] ) && ! Server_Delivery::is_header_managed( 'X-Content-Type-Options', $server_snapshot ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}

		if ( ! empty( $settings['enable_referrer_policy'] ) && ! Server_Delivery::is_header_managed( 'Referrer-Policy', $server_snapshot ) ) {
			$headers['Referrer-Policy'] = $settings['referrer_policy'];
		}

		// Advanced browser policies are restricted to front-end HTML. WordPress
		// core owns its own administration and login framing policies.
		if ( $is_frontend_html && ! $is_preview && ! empty( $settings['enable_x_frame_options'] ) && ! Server_Delivery::is_header_managed( 'X-Frame-Options', $server_snapshot ) ) {
			$headers['X-Frame-Options'] = $settings['x_frame_options'];
		}

		if ( $is_frontend_html && ! empty( $settings['enable_permissions_policy'] ) && '' !== $settings['permissions_policy'] && ! Server_Delivery::is_header_managed( 'Permissions-Policy', $server_snapshot ) ) {
			$headers['Permissions-Policy'] = $settings['permissions_policy'];
		}

		if ( $is_frontend_html && ! empty( $settings['enable_coop'] ) && ! Server_Delivery::is_header_managed( 'Cross-Origin-Opener-Policy', $server_snapshot ) ) {
			$headers['Cross-Origin-Opener-Policy'] = $settings['coop'];
		}

		if ( $is_frontend_html && ! empty( $settings['enable_corp'] ) && ! Server_Delivery::is_header_managed( 'Cross-Origin-Resource-Policy', $server_snapshot ) ) {
			$headers['Cross-Origin-Resource-Policy'] = $settings['corp'];
		}

		if ( $is_frontend_html && ! empty( $settings['enable_coep'] ) && ! Server_Delivery::is_header_managed( 'Cross-Origin-Embedder-Policy', $server_snapshot ) ) {
			$headers['Cross-Origin-Embedder-Policy'] = $settings['coep'];
		}

		// HSTS must only be sent over a request WordPress recognizes as HTTPS.
		// Do not trust an arbitrary X-Forwarded-Proto request header here.
		if ( ! empty( $settings['enable_hsts'] ) && is_ssl() && ! Server_Delivery::is_header_managed( 'Strict-Transport-Security', $server_snapshot ) ) {
			$headers['Strict-Transport-Security'] = self::build_hsts_value( $settings );
		}

		return $headers;
	}

	/**
	 * Build the HSTS directive value from normalized settings.
	 *
	 * @param array<string,mixed> $settings Validated settings snapshot.
	 * @return string HSTS header value.
	 */
	private static function build_hsts_value( array $settings ): string {
		$hsts = 'max-age=' . (int) $settings['hsts_max_age'];

		if ( (int) $settings['hsts_max_age'] > 0 && ! empty( $settings['hsts_include_subdomains'] ) ) {
			$hsts .= '; includeSubDomains';
		}

		if ( (int) $settings['hsts_max_age'] > 0 && ! empty( $settings['hsts_preload'] ) ) {
			$hsts .= '; preload';
		}

		return $hsts;
	}

	/**
	 * Send a configured CSP in Report-Only or enforcing mode on frontend HTML.
	 *
	 * An empty or unsafe REST endpoint prevents both headers from being sent.
	 * Otherwise, the endpoint is appended to the policy. The CSP header is
	 * appended rather than replacing another policy; Reporting-Endpoints is
	 * replaced.
	 *
	 * @param array<string,mixed> $settings Plugin settings.
	 * @return void
	 */
	private static function send_csp( array $settings ): void {
		$mode   = isset( $settings['csp_mode'] ) ? $settings['csp_mode'] : 'off';
		$policy = isset( $settings['csp_policy'] ) ? Settings::sanitize_csp_policy( $settings['csp_policy'] ) : '';

		if ( ! in_array( $mode, array( 'report-only', 'enforce' ), true ) || '' === $policy ) {
			return;
		}

		$endpoint = esc_url_raw( rest_url( 'playful-sparkle-security-headers/v1/csp-report' ) );
		
		if ( '' === $endpoint || preg_match( '/[\x00-\x20\x22\x5c\x7f]/', $endpoint ) ) {
			return;
		}

		// Reporting-Endpoints/report-to is the modern Reporting API path.
		// report-uri remains as a compatibility fallback for browsers that have
		// not implemented the newer Reporting API.
		$policy      .= '; report-to playful-sparkle-security-headers-csp; report-uri ' . $endpoint;
		$header_name  = 'report-only' === $mode ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';

		header( 'Reporting-Endpoints: playful-sparkle-security-headers-csp="' . $endpoint . '"', true );
		header( $header_name . ': ' . $policy, false );
	}

	/**
	 * Identify login requests from WordPress's global page name.
	 *
	 * @return bool Whether the current page is wp-login.php.
	 */
	private static function is_login_request(): bool {
		return isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'];
	}

	/**
	 * CSP is limited to front-end HTML documents, not admin, AJAX, REST, feeds,
	 * or login responses. Requires a PHP response header explicitly declaring
	 * text/html; a missing Content-Type does not qualify.
	 *
	 * @return bool Whether advanced frontend HTML policies may be sent.
	 */
	private static function is_frontend_html_request(): bool {
		if ( is_admin() || is_feed() || self::is_login_request() ) {
			return false;
		}

		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return false;
		}

		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return false;
		}

		if ( function_exists( 'wp_is_json_request' ) && wp_is_json_request() ) {
			return false;
		}

		// WP::send_headers() emits the response Content-Type before this hook.
		// Require an explicit HTML content type so CSP and cross-origin policies
		// are not accidentally attached to XML, text, download or other responses.
		foreach ( headers_list() as $header ) {
			if ( 0 === stripos( $header, 'Content-Type:' ) ) {
				return (bool) preg_match( '/^Content-Type:\s*text\/html(?:\s*;|$)/i', $header );
			}
		}

		return false;
	}
}
