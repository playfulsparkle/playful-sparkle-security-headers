<?php
/**
 * Native WordPress administration interface.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

namespace PlayfulSparkle\SecurityHeaders;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers and renders settings pages, notices, and diagnostic AJAX actions.
 *
 * Diagnostic endpoints require an administrator capability and nonce and
 * perform bounded same-origin HTTP requests before returning JSON.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */
final class Admin {

	/**
	 * Register admin hooks.
	 *
	 * @return void
	 */
	public static function init(): void {
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_init', array( Settings::class, 'register' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( PLAYFUL_SPARKLE_SECURITY_HEADERS_FILE ), array( __CLASS__, 'plugin_action_links' ) );
		add_action( 'admin_init', array( __CLASS__, 'register_privacy_policy_content' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_admin_assets' ) );
		add_action( 'wp_ajax_playful_sparkle_security_headers_delivery_audit', array( __CLASS__, 'ajax_delivery_audit' ) );
		add_action( 'wp_ajax_playful_sparkle_security_headers_csp_analysis', array( __CLASS__, 'ajax_csp_analysis' ) );
	}

	/**
	 * Load the small, dependency-free settings helper only on this plugin page.
	 *
	 * @param string $hook_suffix Current admin page hook.
	 * @return void
	 */
	public static function enqueue_admin_assets( string $hook_suffix ): void {
		if ( 'settings_page_playful-sparkle-security-headers' !== $hook_suffix ) {
			return;
		}

		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! in_array( $tab, array( 'dashboard', 'settings', 'delivery', 'csp', 'notifications' ), true ) ) {
			return;
		}

		$style_relative_path = 'assets/css/admin.css';
		$style_asset_path    = PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . $style_relative_path;

		if ( is_readable( $style_asset_path ) ) {
			wp_enqueue_style(
				'playful-sparkle-security-headers-admin',
				plugins_url( $style_relative_path, PLAYFUL_SPARKLE_SECURITY_HEADERS_FILE ),
				array(),
				(string) filemtime( $style_asset_path )
			);
		}

		// Dashboard uses diagnostics, Settings uses permissions controls, and CSP uses presets.
		if ( in_array( $tab, array( 'delivery', 'notifications' ), true ) ) {
			return;
		}

		$relative_path = 'assets/js/admin-settings.js';
		$asset_path    = PLAYFUL_SPARKLE_SECURITY_HEADERS_DIR . $relative_path;

		if ( ! is_readable( $asset_path ) ) {
			return;
		}

		wp_enqueue_script(
			'playful-sparkle-security-headers-admin-settings',
			plugins_url( $relative_path, PLAYFUL_SPARKLE_SECURITY_HEADERS_FILE ),
			array(),
			(string) filemtime( $asset_path ),
			true
		);

		wp_localize_script(
			'playful-sparkle-security-headers-admin-settings',
			'playfulSparkleSecurityHeadersAdmin',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => in_array( $tab, array( 'dashboard', 'csp' ), true )
					? wp_create_nonce( 'playful_sparkle_security_headers_dashboard_diagnostics' )
					: '',
				'i18n'    => array(
					'auditFailed'              => __( 'The delivery audit could not be completed.', 'playful-sparkle-security-headers' ),
					'auditHeader'              => __( 'Header or policy', 'playful-sparkle-security-headers' ),
					'pluginConfiguration'      => __( 'Plugin configuration', 'playful-sparkle-security-headers' ),
					'configuredValue'          => __( 'Configured value', 'playful-sparkle-security-headers' ),
					'enabled'                  => __( 'Enabled', 'playful-sparkle-security-headers' ),
					'disabled'                 => __( 'Disabled', 'playful-sparkle-security-headers' ),
					'notDetected'              => __( 'Not detected', 'playful-sparkle-security-headers' ),
					'frontendTarget'           => __( 'Frontend', 'playful-sparkle-security-headers' ),
					'staticTarget'             => __( 'Static asset', 'playful-sparkle-security-headers' ),
					'targetMatch'              => __( 'Matching value', 'playful-sparkle-security-headers' ),
					'targetMissing'            => __( 'Header missing', 'playful-sparkle-security-headers' ),
					'targetMismatch'           => __( 'Mismatched value', 'playful-sparkle-security-headers' ),
					'targetConflict'           => __( 'Conflicting values', 'playful-sparkle-security-headers' ),
					'targetInconclusive'       => __( 'Verification inconclusive', 'playful-sparkle-security-headers' ),
					'targetAdditional'         => __( 'Configured policy present with additional policies', 'playful-sparkle-security-headers' ),
					'auditComplete'            => __( 'Scan completed for the frontend and representative static asset.', 'playful-sparkle-security-headers' ),
					'auditInconclusive'        => __( 'Scan completed with one or more inconclusive targets.', 'playful-sparkle-security-headers' ),
					'cspAnalysisFailed'        => __( 'CSP analysis could not be completed.', 'playful-sparkle-security-headers' ),
					'cspDetected'              => __( 'CSP response headers were detected successfully.', 'playful-sparkle-security-headers' ),
					'cspInconclusive'          => __( 'CSP detection was inconclusive because the frontend request failed.', 'playful-sparkle-security-headers' ),
					'cspPolicyComparison'      => __( 'CSP policy comparison', 'playful-sparkle-security-headers' ),
					'disposition'              => __( 'Disposition', 'playful-sparkle-security-headers' ),
					'configuredOrDetected'     => __( 'Configured or detected', 'playful-sparkle-security-headers' ),
					'policy'                   => __( 'Policy', 'playful-sparkle-security-headers' ),
					'configured'               => __( 'Configured', 'playful-sparkle-security-headers' ),
					'detected'                 => __( 'Detected', 'playful-sparkle-security-headers' ),
					'enforce'                  => __( 'Enforce', 'playful-sparkle-security-headers' ),
					'reportOnly'               => __( 'Report-Only', 'playful-sparkle-security-headers' ),
					'notConfigured'            => __( 'Not configured', 'playful-sparkle-security-headers' ),
					'directiveWithoutSources'  => __( '(directive without sources)', 'playful-sparkle-security-headers' ),
					'parsedDirectives'         => __( 'Parsed directives', 'playful-sparkle-security-headers' ),
					'directive'                => __( 'Directive', 'playful-sparkle-security-headers' ),
					'sources'                  => __( 'Sources', 'playful-sparkle-security-headers' ),
					'recommendations'          => __( 'Recommendations', 'playful-sparkle-security-headers' ),
					'recommendation'           => __( 'Recommendation', 'playful-sparkle-security-headers' ),
					'collectedViolations'      => __( 'Collected CSP violations', 'playful-sparkle-security-headers' ),
					'blockedOrigin'            => __( 'Blocked origin', 'playful-sparkle-security-headers' ),
					'occurrences'              => __( 'Occurrences', 'playful-sparkle-security-headers' ),
				),
			)
		);
	}

	/**
	 * Add the plugin under Settings rather than creating another top-level menu.
	 *
	 * @return void
	 */
	public static function register_menu(): void {
		add_options_page(
			__( 'Playful Sparkle Security Headers', 'playful-sparkle-security-headers' ),
			__( 'Playful Sparkle Security Headers', 'playful-sparkle-security-headers' ),
			'manage_options',
			'playful-sparkle-security-headers',
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Add Dashboard and Settings shortcuts to the plugin row.
	 *
	 * @param array $links Existing links.
	 * @return array
	 */
	public static function plugin_action_links( array $links ): array {
		$plugin_links = array(
			sprintf(
				'<a href="%1$s">%2$s</a>',
				esc_url( self::tab_url( 'dashboard' ) ),
				esc_html__( 'Dashboard', 'playful-sparkle-security-headers' )
			),
			sprintf(
				'<a href="%1$s">%2$s</a>',
				esc_url( self::tab_url( 'settings' ) ),
				esc_html__( 'Settings', 'playful-sparkle-security-headers' )
			),
		);

		array_unshift( $links, ...$plugin_links );

		return $links;
	}

	/**
	 * Add a concise privacy-policy statement for locally stored CSP reports.
	 *
	 * @return void
	 */
	public static function register_privacy_policy_content(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		$content = '<p>' . esc_html__( 'Playful Sparkle Security Headers can receive Content Security Policy violation reports from visitors’ browsers when CSP reporting is enabled. The plugin stores a limited summary containing the document origin, blocked origin, directive, disposition and timestamp. It does not store the raw report payload or the visitor IP address in report records. A short-lived keyed hash derived from the remote address may be used for rate limiting. Reports remain on this WordPress site until an administrator clears them or newer reports displace them; the plugin stores no more than 100 records. If email notifications are enabled, a summary may be sent to the email address configured by the administrator using the site’s WordPress mail system. When an administrator explicitly enables Apache/LiteSpeed server-level delivery, the plugin stores the original .htaccess file contents in a non-autoloaded WordPress option so it can safely restore the file later. This backup remains until server-level delivery is removed or the plugin is uninstalled; if automatic cleanup fails, the backup is retained for manual recovery.', 'playful-sparkle-security-headers' ) . '</p>';

		wp_add_privacy_policy_content(
			__( 'Playful Sparkle Security Headers', 'playful-sparkle-security-headers' ),
			$content
		);
	}

	/**
	 * Render the plugin page and its native navigation tabs.
	 *
	 * @return void
	 */
	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'playful-sparkle-security-headers' ) );
		}

		$tabs = array(
			'dashboard'     => __( 'Dashboard', 'playful-sparkle-security-headers' ),
			'settings'      => __( 'Settings', 'playful-sparkle-security-headers' ),
			'delivery'      => __( 'Delivery', 'playful-sparkle-security-headers' ),
			'csp'           => __( 'Content Security Policy', 'playful-sparkle-security-headers' ),
			'notifications' => __( 'Notifications', 'playful-sparkle-security-headers' ),
			'faq'            => __( 'FAQ', 'playful-sparkle-security-headers' ),
		);

		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		if ( ! isset( $tabs[ $tab ] ) ) {
			$tab = 'dashboard';
		}
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Playful Sparkle Security Headers', 'playful-sparkle-security-headers' ); ?></h1>
			<p><?php esc_html_e( 'Manage HTTP security headers with clear controls, cautious defaults and local Content Security Policy reporting.', 'playful-sparkle-security-headers' ); ?></p>

			<?php if ( 'dashboard' === $tab ) : ?>
				<?php
				$dashboard_settings = Settings::get();
				$dashboard_rows     = self::header_status_rows( $dashboard_settings );
				$dashboard_active   = 0;

				foreach ( $dashboard_rows as $dashboard_row ) {
					if ( $dashboard_row['enabled'] ) {
						++$dashboard_active;
					}
				}
				?>
				<div class="notice notice-info inline">
					<p><strong><?php echo esc_html( number_format_i18n( $dashboard_active ) ); ?></strong> <?php esc_html_e( 'of the listed header policies are enabled in this plugin.', 'playful-sparkle-security-headers' ); ?></p>
				</div>

				<?php if ( ! is_ssl() ) : ?>
					<div class="notice notice-warning inline">
						<p><strong><?php esc_html_e( 'HTTPS was not detected for this request.', 'playful-sparkle-security-headers' ); ?></strong> <?php esc_html_e( 'HSTS will not be sent unless WordPress recognizes the current request as HTTPS. If TLS terminates at a reverse proxy, configure WordPress and the trusted proxy correctly. Do not solve this by trusting arbitrary forwarded headers.', 'playful-sparkle-security-headers' ); ?></p>
					</div>
				<?php endif; ?>
			<?php endif; ?>

			<nav class="nav-tab-wrapper" aria-label="<?php esc_attr_e( 'Playful Sparkle Security Headers sections', 'playful-sparkle-security-headers' ); ?>">
				<?php foreach ( $tabs as $tab_key => $label ) : ?>
					<a class="nav-tab <?php echo esc_attr( $tab === $tab_key ? 'nav-tab-active' : '' ); ?>"
						href="<?php echo esc_url( self::tab_url( $tab_key ) ); ?>"
						<?php if ( $tab === $tab_key ) : ?>aria-current="page"<?php endif; ?>>
						<?php echo esc_html( $label ); ?>
					</a>
				<?php endforeach; ?>
			</nav>

			<?php settings_errors( Settings::OPTION_NAME ); ?>
			<?php self::render_action_notice(); ?>

			<?php
			switch ( $tab ) {
				case 'settings':
					self::render_settings();
					break;
				case 'delivery':
					self::render_delivery();
					break;
				case 'csp':
					self::render_csp();
					break;
				case 'notifications':
					self::render_notifications();
					break;
				case 'faq':
					self::render_faq();
					break;
				default:
					self::render_dashboard();
					break;
			}
			?>
		</div>
		<?php
	}

	/**
	 * Build a URL for one of the in-page navigation destinations.
	 *
	 * @param string $tab Tab slug.
	 * @return string
	 */
	private static function tab_url( string $tab ): string {
		return add_query_arg(
			array(
				'page' => 'playful-sparkle-security-headers',
				'tab'  => $tab,
			),
			admin_url( 'options-general.php' )
		);
	}

	/**
	 * Run the capability- and nonce-protected delivery audit AJAX action.
	 *
	 * Probes the frontend and a static asset, compares their response headers
	 * with configured values, and sends a JSON result or error.
	 *
	 * @return void
	 */
	public static function ajax_delivery_audit(): void {
		check_ajax_referer( 'playful_sparkle_security_headers_dashboard_diagnostics', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to perform this scan.', 'playful-sparkle-security-headers' ) ), 403 );
		}

		$settings = Settings::get();
		$targets  = array(
			'frontend' => home_url( '/' ),
			'static'   => plugins_url( 'assets/css/admin.css', PLAYFUL_SPARKLE_SECURITY_HEADERS_FILE ),
		);
		$responses = array();

		foreach ( $targets as $kind => $url ) {
			if ( ! self::is_same_origin_url( $url, home_url( '/' ) ) ) {
				$responses[ $kind ] = array( 'ok' => false, 'headers' => array(), 'error' => __( 'The target origin could not be validated.', 'playful-sparkle-security-headers' ) );
				continue;
			}

			$responses[ $kind ] = self::bounded_same_origin_request( $url );
		}

		$names = array(
			'X-Content-Type-Options',
			'Referrer-Policy',
			'X-Frame-Options',
			'Strict-Transport-Security',
			'Permissions-Policy',
			'Cross-Origin-Opener-Policy',
			'Cross-Origin-Resource-Policy',
			'Cross-Origin-Embedder-Policy',
			'Content-Security-Policy',
			'Content-Security-Policy-Report-Only',
		);
		$expected = self::header_status_rows( $settings );
		$expected_by_name = array();

		foreach ( $expected as $row ) {
			$expected_by_name[ $row['name'] ] = array(
				'enabled' => (bool) $row['enabled'],
				'value'   => (string) $row['value'],
			);
		}

		$rows = array();

		foreach ( $names as $name ) {
			$config = $expected_by_name[ $name ] ?? array( 'enabled' => false, 'value' => '' );
			$rows[] = self::build_delivery_audit_row( $name, $config, $responses );
		}

		wp_send_json_success(
			array(
				'rows'      => $rows,
				'targets'   => array(
					'frontend' => $targets['frontend'],
					'static'   => $targets['static'],
				),
				/**
				 * Count targets whose HTTP response was obtained successfully.
				 *
				 * @param array<string,mixed> $response Target response.
				 * @return bool
				 */
				'completed' => count( array_filter( $responses, static function ( $response ) {
					return ! empty( $response['ok'] );
				} ) ),
			)
		);
	}

	/**
	 * Build one delivery-audit result row from the two target responses.
	 *
	 * @param string                     $name Header name.
	 * @param array<string,mixed>        $config Configured enabled/value state.
	 * @param array<string,array<mixed>> $responses Frontend and static responses.
	 * @return array<string,mixed> Delivery-audit row.
	 */
	private static function build_delivery_audit_row( string $name, array $config, array $responses ): array {
		$target_results = array();
		$detected = array();

		foreach ( $responses as $kind => $response ) {
			$values = empty( $response['ok'] )
				? array()
				: self::response_header_values( $response['headers'], $name );
			$detected[ $kind ] = $values;
			$target_results[ $kind ] = self::evaluate_audit_target( $response, $values, $config, $name );
		}

		$origin_parts = wp_parse_url( home_url( '/' ) );
		$is_hsts_http_probe = 'Strict-Transport-Security' === $name
			&& ! empty( $config['enabled'] )
			&& ( ! is_array( $origin_parts ) || 'http' === strtolower( (string) ( $origin_parts['scheme'] ?? '' ) ) );

		if ( $is_hsts_http_probe && is_array( $origin_parts ) && 'http' === strtolower( (string) ( $origin_parts['scheme'] ?? '' ) ) ) {
			$status = __( 'HSTS cannot be verified over HTTP. Verify using an HTTPS site URL.', 'playful-sparkle-security-headers' );
			$status_type = 'warning';
		} elseif ( $is_hsts_http_probe ) {
			$status = __( 'Inconclusive because verification could not be completed', 'playful-sparkle-security-headers' );
			$status_type = 'warning';
		} else {
			$audit_status = self::delivery_audit_status( $config, $target_results );
			$status = $audit_status['status'];
			$status_type = $audit_status['status_type'];
		}

		return array(
			'name'           => $name,
			'enabled'        => (bool) $config['enabled'],
			'configured'     => (string) $config['value'],
			'detected'       => $detected,
			'targets_status' => $target_results,
			'status'         => $status,
			'status_type'    => $status_type,
		);
	}

	/**
	 * Validate that a diagnostic target remains on the configured WordPress origin.
	 *
	 * @param string $target Target URL.
	 * @param string $origin Origin URL.
	 * @return bool
	 */
	private static function is_same_origin_url( string $target, string $origin ): bool {
		$target_parts = wp_parse_url( $target );
		$origin_parts = wp_parse_url( $origin );

		if ( ! is_array( $target_parts ) || ! is_array( $origin_parts ) ) {
			return false;
		}

		foreach ( array( 'scheme', 'host', 'port' ) as $key ) {
			$target_value = $target_parts[ $key ] ?? '';
			$origin_value = $origin_parts[ $key ] ?? '';

			if ( (string) $target_value !== (string) $origin_value ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Perform one bounded response-header request to a validated same-origin URL.
	 *
	 * Uses a five-second timeout, disables redirects, and limits response size.
	 * Transport errors and non-success HTTP responses are returned as results.
	 *
	 * @param string $url Target URL.
	 * @return array<string,mixed> Result with ok, headers, and error fields.
	 */
	private static function bounded_same_origin_request( string $url ): array {
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 1024,
				'sslverify'           => true,
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'ok'      => false,
				'headers' => array(),
				'error'   => $response->get_error_message(),
			);
		}

		$status = (int) wp_remote_retrieve_response_code( $response );

		if ( $status >= 300 && $status < 400 ) {
			return array(
				'ok'      => false,
				'headers' => array(),
				'error'   => sprintf(
					/* translators: %d: HTTP redirect status code. */
					__( 'The target returned HTTP redirect status %d. Redirects are not followed during verification.', 'playful-sparkle-security-headers' ),
					$status
				),
			);
		}

		if ( $status < 200 || $status >= 300 ) {
			return array(
				'ok'      => false,
				'headers' => array(),
				'error'   => sprintf(
					/* translators: %d: HTTP status code. */
					__( 'The target returned HTTP status %d.', 'playful-sparkle-security-headers' ),
					$status
				),
			);
		}

		$headers = wp_remote_retrieve_headers( $response );

		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			$headers = $headers->getAll();
		} elseif ( is_object( $headers ) && method_exists( $headers, 'getAllWithCase' ) ) {
			$headers = $headers->getAllWithCase();
		}

		return array(
			'ok'      => true,
			'headers' => is_array( $headers ) ? $headers : array(),
			'error'   => '',
		);
	}

	/**
	 * Evaluate one audit target independently.
	 *
	 * @param array<string,mixed> $response Target response.
	 * @param array<int,string>   $detected Detected values.
	 * @param array<string,mixed> $config Configured state.
	 * @param string              $name Header name.
	 * @return array<string,mixed>
	 */
	private static function evaluate_audit_target( array $response, array $detected, array $config, string $name ): array {
		if ( empty( $response['ok'] ) ) {
			return array(
				'state' => 'inconclusive',
				'detected' => array(),
				'error' => isset( $response['error'] ) ? (string) $response['error'] : __( 'Verification failed.', 'playful-sparkle-security-headers' ),
			);
		}

		if ( empty( $detected ) ) {
			return array( 'state' => 'missing', 'detected' => array(), 'error' => '' );
		}

		if ( 'Content-Security-Policy' === $name || 'Content-Security-Policy-Report-Only' === $name ) {
			$expected = self::normalize_csp_comparison_value( (string) $config['value'] );
			$normalized = array();
			foreach ( $detected as $policy ) {
				$normalized[] = self::normalize_csp_comparison_value( $policy );
			}

			$matching_count = count( array_filter(
				$normalized,
				/**
				 * Match a normalized detected policy against the configured policy.
				 *
				 * @param string $policy Detected policy.
				 * @return bool
				 */
				static function ( string $policy ) use ( $expected ): bool {
					return $policy === $expected;
				}
			) );

			if ( ! empty( $config['enabled'] ) && count( array_unique( $normalized ) ) === 1 && $matching_count === count( $normalized ) ) {
				return array( 'state' => 'match', 'detected' => $detected, 'error' => '' );
			}

			if ( count( array_unique( $normalized ) ) > 1 && $matching_count > 0 ) {
				return array( 'state' => 'additional', 'detected' => $detected, 'error' => '' );
			}

			return array(
				'state' => ! empty( $config['enabled'] ) ? 'mismatch' : 'mismatch',
				'detected' => $detected,
				'error' => '',
			);
		}

		if ( count( $detected ) !== 1 ) {
			return array( 'state' => 'conflict', 'detected' => $detected, 'error' => '' );
		}

		if ( ! empty( $config['enabled'] ) && strcasecmp( trim( $detected[0] ), trim( (string) $config['value'] ) ) === 0 ) {
			return array( 'state' => 'match', 'detected' => $detected, 'error' => '' );
		}

		return array( 'state' => 'mismatch', 'detected' => $detected, 'error' => '' );
	}

	/**
	 * Select the overall delivery-audit status from independently inspected targets.
	 *
	 * @param array<string,mixed> $config Enabled/configured state.
	 * @param array<string,array<string,mixed>> $targets Target results.
	 * @return array<string,string>
	 */
	private static function delivery_audit_status( array $config, array $targets ): array {
		$frontend = $targets['frontend']['state'] ?? 'inconclusive';
		$static = $targets['static']['state'] ?? 'inconclusive';

		if ( 'inconclusive' === $frontend || 'inconclusive' === $static ) {
			return array(
				'status' => __( 'Inconclusive because verification could not be completed', 'playful-sparkle-security-headers' ),
				'status_type' => 'warning',
			);
		}

		if ( ! empty( $config['enabled'] ) ) {
			$frontend_complete = in_array( $frontend, array( 'match', 'additional' ), true );
			$static_complete = in_array( $static, array( 'match', 'additional' ), true );

			if ( $frontend_complete && $static_complete ) {
				if ( 'additional' === $frontend || 'additional' === $static ) {
					return array(
						'status' => __( 'Enabled and matching, with additional policies detected', 'playful-sparkle-security-headers' ),
						'status_type' => 'warning',
					);
				}
				return array(
					'status' => __( 'Enabled and detected with matching value', 'playful-sparkle-security-headers' ),
					'status_type' => 'ok',
				);
			}

			if ( 'mismatch' === $frontend || 'conflict' === $frontend || 'mismatch' === $static || 'conflict' === $static ) {
				return array(
					'status' => __( 'Enabled with a mismatched or conflicting value', 'playful-sparkle-security-headers' ),
					'status_type' => 'error',
				);
			}

			if ( in_array( $frontend, array( 'match', 'additional' ), true ) && 'missing' === $static ) {
				return array(
					'status' => __( 'Enabled and matching on the frontend only', 'playful-sparkle-security-headers' ),
					'status_type' => 'warning',
				);
			}

			if ( in_array( $static, array( 'match', 'additional' ), true ) && 'missing' === $frontend ) {
				return array(
					'status' => __( 'Enabled and matching on the static asset only', 'playful-sparkle-security-headers' ),
					'status_type' => 'warning',
				);
			}

			if ( 'missing' === $frontend && 'missing' === $static ) {
				return array(
					'status' => __( 'Enabled but not detected', 'playful-sparkle-security-headers' ),
					'status_type' => 'error',
				);
			}

			return array(
				'status' => __( 'Enabled with a mismatched value', 'playful-sparkle-security-headers' ),
				'status_type' => 'error',
			);
		}

		$detected = ! empty( $targets['frontend']['detected'] ) || ! empty( $targets['static']['detected'] );

		return $detected
			? array(
				'status' => __( 'Disabled but detected externally', 'playful-sparkle-security-headers' ),
				'status_type' => 'warning',
			)
			: array(
				'status' => __( 'Disabled and not detected', 'playful-sparkle-security-headers' ),
				'status_type' => 'ok',
			);
	}

	/**
	 * Retrieve possibly repeated response-header values without merging policy meaning.
	 *
	 * @param array $headers Response headers.
	 * @param string $name Header name.
	 * @return array<int,string>
	 */
	private static function response_header_values( array $headers, string $name ): array {
		$name = strtolower( $name );
		$values = array();

		foreach ( $headers as $header_name => $header_value ) {
			if ( strtolower( (string) $header_name ) !== $name ) {
				continue;
			}

			if ( is_array( $header_value ) ) {
				foreach ( $header_value as $value ) {
					if ( is_scalar( $value ) ) {
						$values[] = trim( (string) $value );
					}
				}
			} elseif ( is_scalar( $header_value ) ) {
				$values[] = trim( (string) $header_value );
			}
		}

		return array_values( array_filter( $values, /**
		 * Keep only nonempty header values.
		 *
		 * @param string $value Trimmed response header value.
		 * @return bool Whether the value is nonempty.
		 */
		static function ( $value ) {
			return '' !== $value;
		} ) );
	}

	/**
	 * Compare an expected configured value with one or more detected values.
	 *
	 * @param array<int,string> $detected Detected values.
	 * @param string $expected Expected value.
	 * @param string $name Header name.
	 * @return bool
	 */
	private static function detected_values_match( array $detected, string $expected, string $name ): bool {
		if ( empty( $detected ) ) {
			return false;
		}

		if ( 'Content-Security-Policy' === $name || 'Content-Security-Policy-Report-Only' === $name ) {
			foreach ( $detected as $value ) {
				if ( self::normalize_csp_comparison_value( $value ) === self::normalize_csp_comparison_value( $expected ) ) {
					return true;
				}
			}
			return false;
		}

		foreach ( $detected as $value ) {
			if ( strcasecmp( trim( $value ), trim( $expected ) ) === 0 ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Normalize CSP values for comparison while preserving reporting as separate evidence.
	 *
	 * @param string $policy CSP policy value.
	 * @return string
	 */
	private static function normalize_csp_comparison_value( string $policy ): string {
		$directives = array();

		foreach ( explode( ';', $policy ) as $raw_directive ) {
			$raw_directive = trim( preg_replace( '/\s+/', ' ', $raw_directive ) );

			if ( '' === $raw_directive ) {
				continue;
			}

			$parts = preg_split( '/\s+/', $raw_directive );
			$name = strtolower( (string) array_shift( $parts ) );

			if ( in_array( $name, array( 'report-to', 'report-uri' ), true ) ) {
				continue;
			}

			$directives[] = strtolower( $name ) . ( ! empty( $parts ) ? ' ' . implode( ' ', $parts ) : '' );
		}

		sort( $directives, SORT_STRING );

		return implode( '; ', $directives );
	}

	/**
	 * Analyze configured and detected CSP policies via a protected AJAX action.
	 *
	 * Returns configured and separately detected policies, recommendations,
	 * and retained violation counts as JSON after a bounded frontend request.
	 *
	 * @return void
	 */
	public static function ajax_csp_analysis(): void {
		check_ajax_referer( 'playful_sparkle_security_headers_dashboard_diagnostics', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to perform this analysis.', 'playful-sparkle-security-headers' ) ), 403 );
		}

		$url = home_url( '/' );

		if ( ! self::is_same_origin_url( $url, home_url( '/' ) ) ) {
			wp_send_json_error( array( 'message' => __( 'The WordPress origin could not be validated.', 'playful-sparkle-security-headers' ) ), 400 );
		}

		$response = self::bounded_same_origin_request( $url );
		$settings = Settings::get();
		$configured_policy = isset( $settings['csp_policy'] ) ? (string) $settings['csp_policy'] : '';
		$configured_mode = isset( $settings['csp_mode'] ) ? (string) $settings['csp_mode'] : 'off';
		$enforced = array();
		$report_only = array();

		if ( ! empty( $response['ok'] ) ) {
			$enforced = self::response_header_values( $response['headers'], 'Content-Security-Policy' );
			$report_only = self::response_header_values( $response['headers'], 'Content-Security-Policy-Report-Only' );
		}

		$policies = array();

		foreach ( array( 'enforce' => $enforced, 'report-only' => $report_only ) as $disposition => $instances ) {
			foreach ( $instances as $policy ) {
				$policies[] = array(
					'disposition' => $disposition,
					'value'       => $policy,
					'analysis'    => self::analyze_csp_policy( $policy ),
				);
			}
		}

		$recommendations = array();

		if ( 'off' === $configured_mode || '' === trim( $configured_policy ) ) {
			$recommendations[] = __( 'CSP is not configured or enabled. Start in Report-Only mode and validate violations before enforcement.', 'playful-sparkle-security-headers' );
		} elseif ( 'report-only' === $configured_mode ) {
			$recommendations[] = __( 'The configured policy is Report-Only; it does not block resources and provides monitoring only.', 'playful-sparkle-security-headers' );
		} else {
			$recommendations[] = __( 'The configured policy is enforced. Confirm that Report-Only testing covered your critical workflows first.', 'playful-sparkle-security-headers' );
		}

		if ( ! empty( $enforced ) && ! empty( $report_only ) ) {
			$recommendations[] = __( 'Enforced and Report-Only CSP policies are both present. Test the difference carefully because enforced policies can block resources independently.', 'playful-sparkle-security-headers' );
		}

		if ( count( $enforced ) > 1 ) {
			$recommendations[] = __( 'Multiple enforced CSP policy instances were detected. Browser enforcement combines them and duplicate restrictions can block resources unexpectedly.', 'playful-sparkle-security-headers' );
		}

		if ( count( $report_only ) > 1 ) {
			$recommendations[] = __( 'Multiple Report-Only CSP policy instances were detected. They are preserved separately and should not be interpreted as enforced protection.', 'playful-sparkle-security-headers' );
		}

		foreach ( $policies as $policy ) {
			$recommendations = array_merge( $recommendations, $policy['analysis']['recommendations'] );
		}

		$recommendations = array_values( array_unique( $recommendations ) );

		$violations = array();

		foreach ( Reports::get_reports() as $report ) {
			$directive = $report['directive'] ? $report['directive'] : __( 'Not supplied', 'playful-sparkle-security-headers' );
			$blocked_origin = $report['blocked_origin'] ? $report['blocked_origin'] : __( 'Not supplied', 'playful-sparkle-security-headers' );
			$key = $directive . "\n" . $blocked_origin;

			if ( ! isset( $violations[ $key ] ) ) {
				$violations[ $key ] = array(
					'directive'      => $directive,
					'blocked_origin' => $blocked_origin,
					'occurrences'    => 0,
					'enforce_count'  => 0,
					'report_count'   => 0,
				);
			}

			$violations[ $key ]['enforce_count'] += $report['enforce_count'];
			$violations[ $key ]['report_count'] += $report['report_count'];
			$violations[ $key ]['occurrences'] += $report['enforce_count'] + $report['report_count'];
		}

		$violations = array_values( $violations );
		usort(
			$violations,
			/**
			 * Sort violation summaries from highest to lowest occurrence count.
			 *
			 * @param array<string,mixed> $left Left violation.
			 * @param array<string,mixed> $right Right violation.
			 * @return int
			 */
			static function ( array $left, array $right ): int {
				return $right['occurrences'] <=> $left['occurrences'];
			}
		);

		wp_send_json_success(
			array(
				'completed' => ! empty( $response['ok'] ),
				'configured' => array(
					'mode'   => $configured_mode,
					'policy' => $configured_policy,
				),
				'detected' => array(
					'enforce'     => $enforced,
					'report_only' => $report_only,
				),
				'policies'       => $policies,
				'recommendations' => $recommendations,
				'violations'     => $violations,
				'total_violations' => array_sum( array_column( $violations, 'occurrences' ) ),
			)
		);
	}

	/**
	 * Parse and analyze one CSP policy instance.
	 *
	 * @param string $policy CSP policy.
	 * @return array<string,mixed>
	 */
	private static function analyze_csp_policy( string $policy ): array {
		$directives = array();
		$duplicate_directives = array();
		$unsafe = array();
		$recommendations = array();

		foreach ( explode( ';', $policy ) as $raw_directive ) {
			$raw_directive = trim( $raw_directive );

			if ( '' === $raw_directive ) {
				continue;
			}

			$parts = preg_split( '/\s+/', $raw_directive );
			$name = strtolower( (string) array_shift( $parts ) );
			$sources = array_values( array_filter( $parts ) );

			if ( isset( $directives[ $name ] ) ) {
				$duplicate_directives[] = $name;
			}

			$directives[ $name ] = $sources;

			foreach ( $sources as $source ) {
				$source_lower = strtolower( $source );

				if ( in_array( $source_lower, array( "'unsafe-inline'", "'unsafe-eval'", '*', 'http:' ), true )
					|| 'https:' === $source_lower
					|| 'data:' === $source_lower
					|| 'blob:' === $source_lower
					|| preg_match( '/^\\*\\.[a-z0-9.-]+$/', $source_lower )
				) {
					$unsafe[] = $name . ': ' . $source;
				}
			}
		}

		$duplicate_directives = array_values( array_unique( $duplicate_directives ) );

		if ( ! isset( $directives['default-src'] ) ) {
			$recommendations[] = __( 'Consider adding default-src as a restrictive fallback for resource types not otherwise defined.', 'playful-sparkle-security-headers' );
		}

		if ( ! isset( $directives['object-src'] ) ) {
			$recommendations[] = __( 'Consider adding object-src \'none\' to block legacy plugins.', 'playful-sparkle-security-headers' );
		}

		if ( ! isset( $directives['base-uri'] ) ) {
			$recommendations[] = __( 'Consider adding base-uri \'self\' or \'none\' to restrict base tag injection.', 'playful-sparkle-security-headers' );
		}

		if ( ! isset( $directives['frame-ancestors'] ) ) {
			$recommendations[] = __( 'Consider adding frame-ancestors to explicitly control embedding.', 'playful-sparkle-security-headers' );
		}

		if ( ! isset( $directives['form-action'] ) ) {
			$recommendations[] = __( 'Consider adding form-action to restrict form submission destinations.', 'playful-sparkle-security-headers' );
		}

		if ( ! empty( $duplicate_directives ) ) {
			$recommendations[] = sprintf(
				/* translators: %s: comma-separated CSP directive names. */
				__( 'Duplicate directives were found: %s. Remove duplicates to avoid ambiguous policy results.', 'playful-sparkle-security-headers' ),
				implode( ', ', $duplicate_directives )
			);
		}

		if ( ! empty( $unsafe ) ) {
			$recommendations[] = sprintf(
				/* translators: %s: potentially unsafe CSP source expressions. */
				__( 'Potentially unsafe CSP expressions were found: %s.', 'playful-sparkle-security-headers' ),
				implode( ', ', array_values( array_unique( $unsafe ) ) )
			);
		}

		return array(
			'directives'           => $directives,
			'duplicate_directives' => $duplicate_directives,
			'unsafe_sources'       => array_values( array_unique( $unsafe ) ),
			'recommendations'      => $recommendations,
		);
	}

	/**
	 * Render status messages from admin-post actions.
	 *
	 * @return void
	 */
	private static function render_action_notice(): void {
		$has_action_notice = isset( $_GET['reports-cleared'] ) || isset( $_GET['test-sent'] ) || isset( $_GET['test-failed'] ) || isset( $_GET['playful-sparkle-security-headers-delivery'] );

		if ( $has_action_notice ) {
			check_admin_referer( 'playful_sparkle_security_headers_admin_notice', 'playful_sparkle_security_headers_notice_nonce' );

			$messages = array(
				'reports-cleared' => __( 'Stored CSP reports were cleared.', 'playful-sparkle-security-headers' ),
				'test-sent'       => __( 'The test email was sent successfully.', 'playful-sparkle-security-headers' ),
				'test-failed'     => __( 'The test email could not be sent. Check the recipient address and your WordPress mail configuration.', 'playful-sparkle-security-headers' ),
			);

			foreach ( $messages as $key => $message ) {
				if ( isset( $_GET[ $key ] ) ) {
					$class = 'test-failed' === $key ? 'notice-error' : 'notice-success';

					printf( '<div class="notice %1$s is-dismissible"><p>%2$s</p></div>', esc_attr( $class ), esc_html( $message ) );
				}
			}

			if ( isset( $_GET['playful-sparkle-security-headers-delivery'] ) ) {
				$status = sanitize_key( wp_unslash( $_GET['playful-sparkle-security-headers-delivery'] ) );

				$delivery_messages = array(
					'applied'  => __( 'Server-level delivery was installed and verified.', 'playful-sparkle-security-headers' ),
					'removed'  => __( 'The Playful Sparkle server-level block was removed. PHP delivery is now used where applicable.', 'playful-sparkle-security-headers' ),
					'verified' => __( 'The configured server-level headers were verified on a static WordPress asset.', 'playful-sparkle-security-headers' ),
				);

				if ( isset( $delivery_messages[ $status ] ) ) {
					printf( '<div class="notice notice-success is-dismissible"><p>%s</p></div>', esc_html( $delivery_messages[ $status ] ) );
				}

				if ( 'failed' === $status ) {
					$error = get_transient( 'playful_sparkle_security_headers_delivery_action_error' );

					delete_transient( 'playful_sparkle_security_headers_delivery_action_error' );

					printf( '<div class="notice notice-error is-dismissible"><p>%s</p></div>', esc_html( is_string( $error ) && '' !== $error ? $error : __( 'Server-level delivery could not be completed.', 'playful-sparkle-security-headers' ) ) );
				}
			}
		}

		$sync_notice = get_transient( 'playful_sparkle_security_headers_delivery_notice' );
		if ( is_array( $sync_notice ) && isset( $sync_notice['message'] ) ) {
			$notice_class = isset( $sync_notice['type'] ) && 'error' === $sync_notice['type'] ? 'notice-error' : 'notice-success';

			printf( '<div class="notice %1$s is-dismissible"><p>%2$s</p></div>', esc_attr( $notice_class ), esc_html( $sync_notice['message'] ) );

			delete_transient( 'playful_sparkle_security_headers_delivery_notice' );
		}
	}

	/**
	 * Render the factual configuration dashboard.
	 *
	 * @return void
	 */
	private static function render_dashboard(): void {
		?>
		<section class="playful-sparkle-security-headers-diagnostic-section" aria-labelledby="playful-sparkle-security-headers-audit-heading">
			<h2 id="playful-sparkle-security-headers-audit-heading"><?php esc_html_e( 'Security Header Audit', 'playful-sparkle-security-headers' ); ?></h2>
			<p><?php esc_html_e( 'Inspect actual headers returned by this WordPress frontend and a representative static asset.', 'playful-sparkle-security-headers' ); ?></p>

			<p class="playful-sparkle-security-headers-diagnostic-action">
				<button type="button" class="button button-primary" id="playful-sparkle-security-headers-run-audit">
					<?php esc_html_e( 'Scan security headers', 'playful-sparkle-security-headers' ); ?>
				</button>
				<span id="playful-sparkle-security-headers-audit-loading" class="spinner" aria-live="polite"></span>
			</p>
			<p id="playful-sparkle-security-headers-audit-message" aria-live="polite"></p>

			<table class="widefat striped playful-sparkle-security-headers-audit-table">
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Header or policy', 'playful-sparkle-security-headers' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Plugin configuration', 'playful-sparkle-security-headers' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Configured value', 'playful-sparkle-security-headers' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Detected response value', 'playful-sparkle-security-headers' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Delivery status', 'playful-sparkle-security-headers' ); ?></th>
					</tr>
				</thead>
				<tbody id="playful-sparkle-security-headers-audit-results">
					<tr>
						<td colspan="5"><?php esc_html_e( 'No audit has been run.', 'playful-sparkle-security-headers' ); ?></td>
					</tr>
				</tbody>
			</table>
		</section>

		<section class="playful-sparkle-security-headers-diagnostic-section" aria-labelledby="playful-sparkle-security-headers-csp-heading">
			<h2 id="playful-sparkle-security-headers-csp-heading"><?php esc_html_e( 'CSP Policy Analysis', 'playful-sparkle-security-headers' ); ?></h2>
			<p><?php esc_html_e( 'Analyze configured and detected enforcement and Report-Only policies, directive restrictions, and collected browser violation reports.', 'playful-sparkle-security-headers' ); ?></p>
			<p class="playful-sparkle-security-headers-diagnostic-action">
				<button type="button" class="button button-primary" id="playful-sparkle-security-headers-run-csp-analysis">
					<?php esc_html_e( 'Analyze CSP', 'playful-sparkle-security-headers' ); ?>
				</button>
				<span id="playful-sparkle-security-headers-csp-loading" class="spinner" aria-hidden="true"></span>
			</p>
			<p id="playful-sparkle-security-headers-csp-analysis-status" aria-live="polite"></p>
			<div id="playful-sparkle-security-headers-csp-analysis-results"></div>
		</section>

		<section class="playful-sparkle-security-headers-limitations" aria-labelledby="playful-sparkle-security-headers-limitations-heading">
			<h2 id="playful-sparkle-security-headers-limitations-heading"><?php esc_html_e( 'Important delivery limitations', 'playful-sparkle-security-headers' ); ?></h2>
			<ul class="ul-disc">
				<li><?php esc_html_e( 'By default, headers are sent by WordPress PHP. On supported Apache and LiteSpeed single-site installations, you can explicitly enable a verified .htaccess delivery layer for selected static-safe headers. The plugin never edits Nginx, IIS, hosting-panel, reverse-proxy or CDN configuration.', 'playful-sparkle-security-headers' ); ?></li>
				<li><?php esc_html_e( 'The optional server layer can cover compatible static and cached responses. A reverse proxy or CDN in front of Apache may still need its own configuration. CSP and Reporting-Endpoints remain PHP-managed. X-Frame-Options DENY also remains PHP-managed in automatic mode to avoid changing server-wide WordPress preview behavior.', 'playful-sparkle-security-headers' ); ?></li>
				<li><?php esc_html_e( 'Other plugins, the web server or a CDN may send the same header. Multiple CSP policies are enforced together and can unexpectedly restrict a site. Avoid managing the same policy in multiple places.', 'playful-sparkle-security-headers' ); ?></li>
				<li><?php esc_html_e( 'HSTS is deliberately disabled by default. Browsers remember an HSTS policy until its max-age expires, even after this plugin stops sending it.', 'playful-sparkle-security-headers' ); ?></li>
			</ul>
		</section>

		<?php
	}

	/**
	 * Return rows for the dashboard table.
	 *
	 * @param array $settings Current settings.
	 * @return array<int,array<string,mixed>>
	 */
	private static function header_status_rows( array $settings ): array {
		return array(
			array( 'name' => 'X-Content-Type-Options', 'enabled' => ! empty( $settings['enable_x_content_type_options'] ), 'value' => 'nosniff' ),
			array( 'name' => 'Referrer-Policy', 'enabled' => ! empty( $settings['enable_referrer_policy'] ), 'value' => $settings['referrer_policy'] ),
			array( 'name' => 'X-Frame-Options', 'enabled' => ! empty( $settings['enable_x_frame_options'] ), 'value' => $settings['x_frame_options'] ),
			array( 'name' => 'Strict-Transport-Security', 'enabled' => ! empty( $settings['enable_hsts'] ), 'value' => ! empty( $settings['enable_hsts'] ) ? self::hsts_value( $settings ) : __( 'Not configured', 'playful-sparkle-security-headers' ) ),
			array( 'name' => 'Permissions-Policy', 'enabled' => ! empty( $settings['enable_permissions_policy'] ), 'value' => $settings['permissions_policy'] ),
			array( 'name' => 'Cross-Origin-Opener-Policy', 'enabled' => ! empty( $settings['enable_coop'] ), 'value' => $settings['coop'] ),
			array( 'name' => 'Cross-Origin-Resource-Policy', 'enabled' => ! empty( $settings['enable_corp'] ), 'value' => $settings['corp'] ),
			array( 'name' => 'Cross-Origin-Embedder-Policy', 'enabled' => ! empty( $settings['enable_coep'] ), 'value' => $settings['coep'] ),
			array( 'name' => 'Content-Security-Policy', 'enabled' => 'enforce' === $settings['csp_mode'], 'value' => 'enforce' === $settings['csp_mode'] ? $settings['csp_policy'] : __( 'Not configured', 'playful-sparkle-security-headers' ) ),
			array( 'name' => 'Content-Security-Policy-Report-Only', 'enabled' => 'report-only' === $settings['csp_mode'], 'value' => 'report-only' === $settings['csp_mode'] ? $settings['csp_policy'] : __( 'Not configured', 'playful-sparkle-security-headers' ) ),
		);
	}

	/**
	 * Format the configured HSTS value for display.
	 *
	 * @param array $settings Current settings.
	 * @return string
	 */
	private static function hsts_value( array $settings ): string {
		$value = 'max-age=' . absint( $settings['hsts_max_age'] );

		if ( ! empty( $settings['hsts_include_subdomains'] ) ) {
			$value .= '; includeSubDomains';
		}

		if ( ! empty( $settings['hsts_preload'] ) ) {
			$value .= '; preload';
		}

		return $value;
	}

	/**
	 * Render server-level delivery and manual server configuration guidance.
	 *
	 * @return void
	 */
	private static function render_delivery(): void {
		$status      = Server_Delivery::get_status();
		
		$environment = $status['environment'];
		$state       = $status['state'];
		?>
		<h2><?php esc_html_e( 'Header delivery', 'playful-sparkle-security-headers' ); ?></h2>
		<p><?php esc_html_e( 'Choose where supported security headers are emitted. PHP delivery works for WordPress-generated responses. Server-level delivery can also cover compatible static files and responses served before WordPress loads.', 'playful-sparkle-security-headers' ); ?></p>

		<table class="widefat striped playful-sparkle-security-headers-delivery-status-table">
			<tbody>
				<tr>
					<th scope="row"><?php esc_html_e( 'Detected web server', 'playful-sparkle-security-headers' ); ?></th>
					<td><?php echo esc_html( $environment['label'] ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Server-level delivery', 'playful-sparkle-security-headers' ); ?></th>
					<td>
						<?php if ( ! empty( $status['active'] ) && ! empty( $status['delivery_usable'] ) ) : ?>
							<strong><?php esc_html_e( 'Installed and previously verified', 'playful-sparkle-security-headers' ); ?></strong>
						<?php elseif ( ! empty( $status['active'] ) ) : ?>
							<strong><?php esc_html_e( 'Managed block missing or changed; PHP fallback is active', 'playful-sparkle-security-headers' ); ?></strong>
							<div class="notice notice-warning inline playful-sparkle-security-headers-delivery-warning"><p><?php esc_html_e( 'The managed .htaccess block no longer matches the version that was verified. PHP delivery has resumed for these headers. Review the file, then update or remove the managed block below.', 'playful-sparkle-security-headers' ); ?></p></div>
						<?php else : ?>
							<?php esc_html_e( 'Not installed. WordPress PHP delivery remains active.', 'playful-sparkle-security-headers' ); ?>
						<?php endif; ?>
						<?php if ( ! empty( $status['active'] ) && ! empty( $status['stale'] ) ) : ?>
							<div class="notice notice-warning inline playful-sparkle-security-headers-delivery-warning"><p><?php esc_html_e( 'Your saved header settings differ from the installed server rules. Update the server rules below.', 'playful-sparkle-security-headers' ); ?></p></div>
						<?php endif; ?>
						<?php if ( ! empty( $state['last_error'] ) ) : ?>
							<p class="description"><?php echo esc_html( $state['last_error'] ); ?></p>
						<?php endif; ?>
						<?php if ( ! empty( $status['last_verified'] ) ) : ?>
							<p class="description"><?php
							printf(
								/* translators: %s: Date and time when the server-level headers were last verified. */
								esc_html__( 'Last verified: %s', 'playful-sparkle-security-headers' ),
								esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $status['last_verified'] ) )
							);
							?></p>
						<?php endif; ?>
					</td>
				</tr>
			</tbody>
		</table>

		<h3><?php esc_html_e( 'Automatic delivery for Apache and LiteSpeed', 'playful-sparkle-security-headers' ); ?></h3>
		<p><?php esc_html_e( 'Automatic management is offered only when the detected front-facing server is Apache or LiteSpeed and the site is not multisite. The plugin edits only its own marked block in the website root .htaccess file. It uses the WordPress Filesystem API, requires direct filesystem access, keeps a pre-change backup, and verifies the headers on a static WordPress asset before enabling server delivery.', 'playful-sparkle-security-headers' ); ?></p>
		<p><?php esc_html_e( 'The managed server layer follows your saved settings for X-Content-Type-Options, Referrer-Policy, SAMEORIGIN framing, enabled Permissions-Policy and enabled cross-origin policies. HSTS is written with an HTTPS-only server condition. CSP and Reporting-Endpoints remain PHP-managed because they are tied to front-end HTML and per-response reporting. X-Frame-Options DENY remains PHP-managed automatically to avoid breaking WordPress Customizer previews.', 'playful-sparkle-security-headers' ); ?></p>
		<div class="notice notice-warning inline playful-sparkle-security-headers-delivery-warning"><p><?php esc_html_e( 'Server-level advanced policies apply to the server response scope, which can include wp-admin documents and static responses. Review their effects before enabling Permissions-Policy, COOP, CORP or COEP. The manual Nginx/IIS samples below show the currently saved enabled values; reload this page after saving Settings to refresh them.', 'playful-sparkle-security-headers' ); ?></p></div>

		<?php if ( ! empty( $environment['automatic_supported'] ) ) : ?>
			<?php if ( ! empty( $status['active'] ) ) : ?>
				<div class="playful-sparkle-security-headers-actions playful-sparkle-security-headers-delivery-actions">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="playful-sparkle-security-headers-delivery-action">
						<input type="hidden" name="action" value="playful_sparkle_security_headers_apply_server_delivery">
						<?php wp_nonce_field( 'playful_sparkle_security_headers_apply_server_delivery' ); ?>
						<?php submit_button( __( 'Rebuild server rules now', 'playful-sparkle-security-headers' ), 'primary', 'submit', false ); ?>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="playful-sparkle-security-headers-delivery-action">
						<input type="hidden" name="action" value="playful_sparkle_security_headers_verify_server_delivery">
						<?php wp_nonce_field( 'playful_sparkle_security_headers_verify_server_delivery' ); ?>
						<?php submit_button( __( 'Verify current rules', 'playful-sparkle-security-headers' ), 'secondary', 'submit', false ); ?>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="playful-sparkle-security-headers-delivery-action">
						<input type="hidden" name="action" value="playful_sparkle_security_headers_remove_server_delivery">
						<?php wp_nonce_field( 'playful_sparkle_security_headers_remove_server_delivery' ); ?>
						<?php submit_button( __( 'Remove server-level rules and use PHP delivery', 'playful-sparkle-security-headers' ), 'delete', 'submit', false ); ?>
					</form>
				</div>
			<?php else : ?>
				<div class="notice notice-warning inline playful-sparkle-security-headers-delivery-warning"><p><?php esc_html_e( 'Applying this option changes the root .htaccess file. The plugin will preserve unrelated content and roll back if its verification request fails. Review your backup and hosting access before proceeding.', 'playful-sparkle-security-headers' ); ?></p></div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="playful_sparkle_security_headers_apply_server_delivery">
					<?php wp_nonce_field( 'playful_sparkle_security_headers_apply_server_delivery' ); ?>
					<?php submit_button( __( 'Enable verified server-level delivery', 'playful-sparkle-security-headers' ), 'primary', 'submit', false ); ?>
				</form>
			<?php endif; ?>
		<?php else : ?>
			<div class="notice notice-info inline"><p><?php esc_html_e( 'Automatic .htaccess editing is not available for the detected server or multisite configuration. Use the manual configuration guidance below. PHP delivery remains active.', 'playful-sparkle-security-headers' ); ?></p></div>
		<?php endif; ?>

		<hr>
		<h3><?php esc_html_e( 'Manual server configuration', 'playful-sparkle-security-headers' ); ?></h3>
		<p><?php esc_html_e( 'These snippets are generated from the currently saved settings, including enabled optional policies. Save the Settings tab and reload this page to refresh them. Use them only if you manage the web server configuration yourself. Merge them into the correct server or virtual-host context, review existing header directives, and test the resulting responses. Do not paste the whole snippet into an arbitrary location.', 'playful-sparkle-security-headers' ); ?></p>
		<h4 id="playful-sparkle-security-headers-nginx-heading"><?php esc_html_e( 'Nginx', 'playful-sparkle-security-headers' ); ?></h4>
		<textarea id="playful-sparkle-security-headers-nginx-snippet" class="large-text code playful-sparkle-security-headers-delivery-snippet" rows="6" readonly aria-labelledby="playful-sparkle-security-headers-nginx-heading" aria-describedby="playful-sparkle-security-headers-nginx-description"><?php echo esc_textarea( Server_Delivery::build_nginx_snippet() ); ?></textarea>
		<p id="playful-sparkle-security-headers-nginx-description" class="description"><?php esc_html_e( 'Nginx add_header inheritance depends on the configuration level. If a location already defines add_header directives, parent directives may not be inherited. Include the required directives at the effective configuration level and reload Nginx after validating the configuration.', 'playful-sparkle-security-headers' ); ?> <a href="https://nginx.org/en/docs/http/ngx_http_headers_module.html" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Nginx header module documentation', 'playful-sparkle-security-headers' ); ?></a>.</p>

		<h4 id="playful-sparkle-security-headers-iis-heading"><?php esc_html_e( 'Microsoft IIS', 'playful-sparkle-security-headers' ); ?></h4>
		<textarea id="playful-sparkle-security-headers-iis-snippet" class="large-text code playful-sparkle-security-headers-delivery-snippet" rows="10" readonly aria-labelledby="playful-sparkle-security-headers-iis-heading" aria-describedby="playful-sparkle-security-headers-iis-description"><?php echo esc_textarea( Server_Delivery::build_iis_snippet() ); ?></textarea>
		<p id="playful-sparkle-security-headers-iis-description" class="description"><?php esc_html_e( 'Merge these entries into the existing system.webServer/httpProtocol/customHeaders section. Do not add a second conflicting customHeaders element. If HSTS is included, use this snippet only on an HTTPS-only IIS site/binding; a shared HTTP/HTTPS site needs HSTS configured specifically for its HTTPS binding.', 'playful-sparkle-security-headers' ); ?> <a href="https://learn.microsoft.com/iis/configuration/system.webserver/httpprotocol/customheaders/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'IIS custom headers documentation', 'playful-sparkle-security-headers' ); ?></a>.</p>

		<h4><?php esc_html_e( 'Delivery scope and limitations', 'playful-sparkle-security-headers' ); ?></h4>
		<ul class="ul-disc">
			<li><?php esc_html_e( 'The managed Apache/LiteSpeed block applies to responses handled by that server, including compatible static files. It cannot configure an upstream CDN or a front-facing reverse proxy.', 'playful-sparkle-security-headers' ); ?></li>
			<li><?php esc_html_e( 'The verification request checks one cache-busted static WordPress asset. It is a useful server capability check, not a full external scan of every route, status code, cache, proxy or CDN.', 'playful-sparkle-security-headers' ); ?></li>
			<li><?php esc_html_e( 'If WordPress cannot access the filesystem directly, automatic editing stops. The plugin does not request or store FTP/SSH credentials; use the manual snippet instead.', 'playful-sparkle-security-headers' ); ?></li>
			<li><?php esc_html_e( 'HSTS is sent by the server layer when enabled. Browsers only honor HSTS received over a secure HTTPS connection. Do not enable long max-age, includeSubDomains or preload until every affected hostname is HTTPS-ready.', 'playful-sparkle-security-headers' ); ?></li>
			<li><?php esc_html_e( 'After you explicitly enable server-level delivery once, changes to server-compatible settings automatically refresh and re-verify the managed block. If no server block has been enabled yet, saving Settings does not modify .htaccess; use the enable action above first. If an update fails while the previous managed block remains intact, its last verified values remain active to avoid sending conflicting duplicates; the Delivery tab marks the saved settings as stale. PHP fallback resumes when the managed block is missing or changed, and newly enabled headers not present in the old block continue through PHP.', 'playful-sparkle-security-headers' ); ?></li>
		</ul>
		<?php
	}

	/**
	 * Render the general security-header settings form.
	 *
	 * @return void
	 */
	private static function render_settings(): void {
		$settings = Settings::get();
		$delivery = Server_Delivery::get_status();
		?>
		<h2><?php esc_html_e( 'Standard response headers', 'playful-sparkle-security-headers' ); ?></h2>
		<p><?php esc_html_e( 'Start with the conservative defaults. More restrictive policies can affect embeds, external resources, authentication flows and browser features.', 'playful-sparkle-security-headers' ); ?></p>

		<?php if ( ! empty( $delivery['environment']['automatic_supported'] ) && ! empty( $delivery['active'] ) ) : ?>
			<div class="notice notice-info inline"><p><?php esc_html_e( 'Verified server-level delivery is active. Saving changes to enabled server-managed headers automatically refreshes and verifies the managed .htaccess rules. CSP and Reporting-Endpoints remain PHP-managed and do not rewrite the file.', 'playful-sparkle-security-headers' ); ?></p></div>
		<?php elseif ( ! empty( $delivery['environment']['automatic_supported'] ) ) : ?>
			<div class="notice notice-info inline"><p><?php esc_html_e( 'Saving these settings updates WordPress PHP delivery and the manual configuration samples. It does not modify .htaccess until you explicitly enable server-level delivery once in the Delivery tab. After that, server-compatible changes are synchronized automatically.', 'playful-sparkle-security-headers' ); ?> <a href="<?php echo esc_url( self::tab_url( 'delivery' ) ); ?>"><?php esc_html_e( 'Configure server delivery', 'playful-sparkle-security-headers' ); ?></a>.</p></div>
		<?php endif; ?>

		<form method="post" action="options.php">
			<?php settings_fields( Settings::OPTION_GROUP ); ?>
			<table class="form-table" role="presentation">
				<tbody>
					<?php self::checkbox_row( 'enable_x_content_type_options', __( 'X-Content-Type-Options', 'playful-sparkle-security-headers' ), __( 'Sends X-Content-Type-Options: nosniff. This prevents browsers from interpreting a file as a different content type than the server declared.', 'playful-sparkle-security-headers' ), $settings, __( 'Prevent browsers from guessing file types', 'playful-sparkle-security-headers' ) ); ?>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-referrer-policy"><?php esc_html_e( 'Referrer-Policy', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<?php self::hidden_checkbox( 'enable_referrer_policy', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_referrer_policy]" value="1" <?php checked( $settings['enable_referrer_policy'] ); ?>> <?php esc_html_e( 'Enable Referrer-Policy', 'playful-sparkle-security-headers' ); ?></label>
							<p><select id="playful-sparkle-security-headers-referrer-policy" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[referrer_policy]">
								<?php
								$policies = array(
									'strict-origin-when-cross-origin' => __( 'Recommended balance — full URL on this origin, origin on other origins; no referrer on HTTPS-to-HTTP (strict-origin-when-cross-origin)', 'playful-sparkle-security-headers' ),
									'same-origin'                     => __( 'Same origin only — share referrer details only with this exact origin (same-origin)', 'playful-sparkle-security-headers' ),
									'no-referrer'                     => __( 'Never send referrer information (no-referrer)', 'playful-sparkle-security-headers' ),
									'strict-origin'                   => __( 'Share the origin only; omit it on HTTPS-to-HTTP requests (strict-origin)', 'playful-sparkle-security-headers' ),
									'origin'                          => __( 'Share the origin only with every destination (origin)', 'playful-sparkle-security-headers' ),
									'origin-when-cross-origin'         => __( 'Full URL on your site; origin only on other sites (origin-when-cross-origin)', 'playful-sparkle-security-headers' ),
									'no-referrer-when-downgrade'       => __( 'Share the referrer except when going from HTTPS to HTTP (legacy)', 'playful-sparkle-security-headers' ),
								);
								foreach ( $policies as $value => $label ) :
									?>
									<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $settings['referrer_policy'], $value ); ?>><?php echo esc_html( $label ); ?></option>
								<?php endforeach; ?>
							</select></p>
							<p class="description"><?php esc_html_e( 'The recommended setting sends the full URL to the same origin, only the origin to other origins, and no referrer when navigating from HTTPS to HTTP.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-x-frame-options"><?php esc_html_e( 'X-Frame-Options', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<?php self::hidden_checkbox( 'enable_x_frame_options', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_x_frame_options]" value="1" <?php checked( $settings['enable_x_frame_options'] ); ?>> <?php esc_html_e( 'Enable X-Frame-Options on the front end', 'playful-sparkle-security-headers' ); ?></label>
							<p><select id="playful-sparkle-security-headers-x-frame-options" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[x_frame_options]">
								<option value="SAMEORIGIN" <?php selected( $settings['x_frame_options'], 'SAMEORIGIN' ); ?>><?php esc_html_e( 'Allow framing only from this exact origin (SAMEORIGIN)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="DENY" <?php selected( $settings['x_frame_options'], 'DENY' ); ?>><?php esc_html_e( 'Block all framing (DENY)', 'playful-sparkle-security-headers' ); ?></option>
							</select></p>
							<p class="description"><?php esc_html_e( 'Choose “Block all framing” to prevent embedding, or “Same website only” to permit framing by pages from this exact origin. The automatic server layer uses SAMEORIGIN only; DENY stays PHP-managed so it does not break server-wide WordPress Customizer previews. Manual snippets include the selected value and must be scoped carefully.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
				</tbody>
			</table>

			<h2><?php esc_html_e( 'Advanced policies', 'playful-sparkle-security-headers' ); ?></h2>
			<div class="notice notice-warning inline">
				<p><?php esc_html_e( 'These policies can change browser behavior and break integrations. Keep them disabled until you understand the impact and have tested the affected site features.', 'playful-sparkle-security-headers' ); ?></p>
			</div>
			<table class="form-table" role="presentation">
				<tbody>
					<tr>
						<th scope="row"><?php esc_html_e( 'Permissions-Policy', 'playful-sparkle-security-headers' ); ?></th>
						<td>
							<?php self::hidden_checkbox( 'enable_permissions_policy', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_permissions_policy]" value="1" <?php checked( $settings['enable_permissions_policy'] ); ?>> <?php esc_html_e( 'Enable Permissions-Policy', 'playful-sparkle-security-headers' ); ?></label>
							<p class="description" id="playful-sparkle-security-headers-permissions-help"><?php esc_html_e( 'Toggle a feature to add or remove its feature=() directive in the value below. Features with custom allowlists are disabled to avoid replacing your custom rule.', 'playful-sparkle-security-headers' ); ?></p>
							<p><label for="playful-sparkle-security-headers-permissions-policy"><?php esc_html_e( 'Permissions-Policy value', 'playful-sparkle-security-headers' ); ?></label></p>
							<textarea class="large-text code" rows="4" id="playful-sparkle-security-headers-permissions-policy" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[permissions_policy]" aria-describedby="playful-sparkle-security-headers-permissions-help"><?php echo esc_textarea( $settings['permissions_policy'] ); ?></textarea>
							<fieldset class="playful-sparkle-security-headers-permissions-options">
								<legend><?php esc_html_e( 'Block browser features', 'playful-sparkle-security-headers' ); ?></legend>
								<ul role="list">
								<?php
								$permission_features = array(
									'accelerometer'             => __( 'Motion sensor (accelerometer)', 'playful-sparkle-security-headers' ),
									'autoplay'                  => __( 'Automatic media playback', 'playful-sparkle-security-headers' ),
									'camera'                    => __( 'Camera', 'playful-sparkle-security-headers' ),
									'display-capture'           => __( 'Screen capture', 'playful-sparkle-security-headers' ),
									'encrypted-media'           => __( 'Encrypted media', 'playful-sparkle-security-headers' ),
									'fullscreen'                => __( 'Fullscreen', 'playful-sparkle-security-headers' ),
									'geolocation'               => __( 'Location (geolocation)', 'playful-sparkle-security-headers' ),
									'gyroscope'                 => __( 'Gyroscope', 'playful-sparkle-security-headers' ),
									'magnetometer'              => __( 'Magnetometer', 'playful-sparkle-security-headers' ),
									'microphone'                => __( 'Microphone', 'playful-sparkle-security-headers' ),
									'midi'                      => __( 'MIDI devices', 'playful-sparkle-security-headers' ),
									'payment'                   => __( 'Payment API', 'playful-sparkle-security-headers' ),
									'picture-in-picture'        => __( 'Picture-in-picture', 'playful-sparkle-security-headers' ),
									'publickey-credentials-get' => __( 'Passkey and credential access', 'playful-sparkle-security-headers' ),
									'screen-wake-lock'          => __( 'Screen wake lock', 'playful-sparkle-security-headers' ),
									'usb'                       => __( 'USB devices', 'playful-sparkle-security-headers' ),
									'web-share'                 => __( 'Web Share', 'playful-sparkle-security-headers' ),
									'xr-spatial-tracking'       => __( 'Augmented and virtual reality tracking', 'playful-sparkle-security-headers' ),
								);
							foreach ( $permission_features as $feature => $label ) :
								$is_blocked = self::permission_feature_is_blocked( $settings['permissions_policy'], $feature );
								$is_custom = self::permission_feature_has_custom_allowlist( $settings['permissions_policy'], $feature );
								?>
								<li>
									<button
										type="button"
										class="button button-secondary<?php echo $is_blocked ? ' active' : ''; ?>"
										id="<?php echo esc_attr( 'playful-sparkle-security-headers-permission-' . $feature ); ?>"
										data-playful-sparkle-security-headers-permission-feature="<?php echo esc_attr( $feature ); ?>"
										aria-pressed="<?php echo $is_blocked ? 'true' : 'false'; ?>"
										aria-disabled="<?php echo $is_custom ? 'true' : 'false'; ?>"
										aria-describedby="playful-sparkle-security-headers-permissions-help"
									>
										<?php echo esc_html( $label ); ?>
									</button>
								</li>
							<?php endforeach; ?>
								</ul>
							</fieldset>
							<noscript><p class="description"><?php esc_html_e( 'JavaScript is required for the feature buttons. You can still edit the policy directly in the text field above.', 'playful-sparkle-security-headers' ); ?></p></noscript>
							<p class="description"><?php esc_html_e( 'The buttons add or remove feature=() directives. Any custom allowlists and other directives are preserved. For example, camera=(self) allows this site while blocking other origins. Browser support varies by feature.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-coop"><?php esc_html_e( 'Cross-Origin-Opener-Policy', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<?php self::hidden_checkbox( 'enable_coop', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_coop]" value="1" <?php checked( $settings['enable_coop'] ); ?>> <?php esc_html_e( 'Enable COOP', 'playful-sparkle-security-headers' ); ?></label>
							<p><select id="playful-sparkle-security-headers-coop" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[coop]">
								<option value="same-origin-allow-popups" <?php selected( $settings['coop'], 'same-origin-allow-popups' ); ?>><?php esc_html_e( 'Preserve compatible pop-up relationships (same-origin-allow-popups)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="same-origin" <?php selected( $settings['coop'], 'same-origin' ); ?>><?php esc_html_e( 'Isolate this page from cross-origin documents (same-origin)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="unsafe-none" <?php selected( $settings['coop'], 'unsafe-none' ); ?>><?php esc_html_e( 'No COOP isolation (unsafe-none)', 'playful-sparkle-security-headers' ); ?></option>
							</select></p>
							<p class="description"><?php esc_html_e( 'Controls whether this page shares a browsing context with pages opened from other origins. A restrictive setting can affect OAuth, payment, login and other popup-based integrations.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-corp"><?php esc_html_e( 'Cross-Origin-Resource-Policy', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<?php self::hidden_checkbox( 'enable_corp', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_corp]" value="1" <?php checked( $settings['enable_corp'] ); ?>> <?php esc_html_e( 'Enable CORP', 'playful-sparkle-security-headers' ); ?></label>
							<p><select id="playful-sparkle-security-headers-corp" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[corp]">
								<option value="same-site" <?php selected( $settings['corp'], 'same-site' ); ?>><?php esc_html_e( 'Allow same-site loading, including eligible related subdomains (same-site)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="same-origin" <?php selected( $settings['corp'], 'same-origin' ); ?>><?php esc_html_e( 'Allow loading only from this exact origin (same-origin)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="cross-origin" <?php selected( $settings['corp'], 'cross-origin' ); ?>><?php esc_html_e( 'Allow cross-origin loading (cross-origin)', 'playful-sparkle-security-headers' ); ?></option>
							</select></p>
							<p class="description"><?php esc_html_e( 'Controls whether other websites can load this site’s resources in no-CORS contexts. A restrictive setting can break externally embedded images, scripts and other resources.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Cross-Origin-Embedder-Policy', 'playful-sparkle-security-headers' ); ?></th>
						<td>
							<?php self::hidden_checkbox( 'enable_coep', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_coep]" value="1" <?php checked( $settings['enable_coep'] ); ?>> <?php esc_html_e( 'Enable COEP on front-end HTML', 'playful-sparkle-security-headers' ); ?></label>
							<p><label for="playful-sparkle-security-headers-coep"><?php esc_html_e( 'Policy value', 'playful-sparkle-security-headers' ); ?></label></p>
							<select id="playful-sparkle-security-headers-coep" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[coep]">
								<option value="unsafe-none" <?php selected( $settings['coep'], 'unsafe-none' ); ?>><?php esc_html_e( 'No cross-origin embedding restrictions (unsafe-none)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="require-corp" <?php selected( $settings['coep'], 'require-corp' ); ?>><?php esc_html_e( 'Require resources to explicitly allow cross-origin use (require-corp)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="credentialless" <?php selected( $settings['coep'], 'credentialless' ); ?>><?php esc_html_e( 'Load eligible cross-origin resources without credentials (credentialless)', 'playful-sparkle-security-headers' ); ?></option>
							</select>
							<p class="description"><?php esc_html_e( 'Controls which cross-origin resources a page may embed. The stricter options can block or change third-party resource loading. Keep this policy disabled unless you need cross-origin isolation and have tested all external resources.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
				</tbody>
			</table>

			<h2><?php esc_html_e( 'HTTP Strict Transport Security (HSTS)', 'playful-sparkle-security-headers' ); ?></h2>
			<div class="notice notice-warning inline">
				<p><strong><?php esc_html_e( 'HSTS can make a site unreachable when HTTPS or its certificate is misconfigured.', 'playful-sparkle-security-headers' ); ?></strong> <?php esc_html_e( 'Browsers remember the policy for its max-age. Turning this plugin off does not immediately clear an HSTS policy already stored by visitors’ browsers.', 'playful-sparkle-security-headers' ); ?></p>
			</div>
			<table class="form-table" role="presentation">
				<tbody>
					<tr>
						<th scope="row"><?php esc_html_e( 'Enable HSTS', 'playful-sparkle-security-headers' ); ?></th>
						<td>
							<?php self::hidden_checkbox( 'enable_hsts', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[enable_hsts]" value="1" <?php checked( $settings['enable_hsts'] ); ?>> <?php esc_html_e( 'Send Strict-Transport-Security on HTTPS requests', 'playful-sparkle-security-headers' ); ?></label>
							<p class="description"><?php esc_html_e( 'Disabled by default. The plugin will not send HSTS unless WordPress recognizes the current request as HTTPS.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-hsts-age"><?php esc_html_e( 'HSTS max-age', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<select id="playful-sparkle-security-headers-hsts-age" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[hsts_max_age]">
								<option value="0" <?php selected( (int) $settings['hsts_max_age'], 0 ); ?>><?php esc_html_e( 'Remove a previously stored HSTS policy (0 seconds)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="300" <?php selected( (int) $settings['hsts_max_age'], 300 ); ?>><?php esc_html_e( 'Short test period — 5 minutes', 'playful-sparkle-security-headers' ); ?></option>
								<option value="86400" <?php selected( (int) $settings['hsts_max_age'], 86400 ); ?>><?php esc_html_e( '1 day', 'playful-sparkle-security-headers' ); ?></option>
								<option value="604800" <?php selected( (int) $settings['hsts_max_age'], 604800 ); ?>><?php esc_html_e( '1 week', 'playful-sparkle-security-headers' ); ?></option>
								<option value="2592000" <?php selected( (int) $settings['hsts_max_age'], 2592000 ); ?>><?php esc_html_e( '30 days', 'playful-sparkle-security-headers' ); ?></option>
								<option value="31536000" <?php selected( (int) $settings['hsts_max_age'], 31536000 ); ?>><?php esc_html_e( '1 year', 'playful-sparkle-security-headers' ); ?></option>
								<option value="63072000" <?php selected( (int) $settings['hsts_max_age'], 63072000 ); ?>><?php esc_html_e( '2 years', 'playful-sparkle-security-headers' ); ?></option>
							</select>
							<p class="description"><?php esc_html_e( 'Start with a short duration. Increase it only after confirming that the entire site consistently works over HTTPS. Choose 0 seconds to send a removal policy to browsers that previously cached HSTS for this host.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Subdomains and preload', 'playful-sparkle-security-headers' ); ?></th>
						<td>
							<fieldset>
							<legend><?php esc_html_e( 'Subdomains and preload', 'playful-sparkle-security-headers' ); ?></legend>
							<?php self::hidden_checkbox( 'hsts_include_subdomains', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[hsts_include_subdomains]" value="1" <?php checked( $settings['hsts_include_subdomains'] ); ?>> <?php esc_html_e( 'Include all subdomains', 'playful-sparkle-security-headers' ); ?></label>
							<p class="description"><?php esc_html_e( 'Enable only when every current and future subdomain supports HTTPS with a valid certificate.', 'playful-sparkle-security-headers' ); ?></p>
							<?php self::hidden_checkbox( 'hsts_preload', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[hsts_preload]" value="1" <?php checked( $settings['hsts_preload'] ); ?>> <?php esc_html_e( 'Add the preload directive', 'playful-sparkle-security-headers' ); ?></label><br>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[hsts_preload_confirm]" value="1" <?php checked( $settings['hsts_preload'] ); ?>> <?php esc_html_e( 'I confirm that all subdomains support HTTPS and I understand preload removal can take time.', 'playful-sparkle-security-headers' ); ?></label>
							<p class="description"><?php esc_html_e( 'Preload requires at least one year of max-age and includeSubDomains. Adding this token does not submit your domain to browser preload lists.', 'playful-sparkle-security-headers' ); ?> <a href="https://hstspreload.org/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Read the HSTS preload requirements', 'playful-sparkle-security-headers' ); ?></a>.</p>
							</fieldset>
						</td>
					</tr>
				</tbody>
			</table>

			<?php submit_button( __( 'Save settings', 'playful-sparkle-security-headers' ) ); ?>
		</form>
		<?php
	}

	/**
	 * Render CSP configuration.
	 *
	 * @return void
	 */
	private static function render_csp(): void {
		$settings = Settings::get();
		$endpoint = rest_url( 'playful-sparkle-security-headers/v1/csp-report' );
		?>
		<h2><?php esc_html_e( 'Content Security Policy', 'playful-sparkle-security-headers' ); ?></h2>
		<p><?php esc_html_e( 'CSP controls which sources a browser may load for a document. A restrictive policy can block scripts, styles, images, fonts, frames, payments, analytics and WordPress editor features.', 'playful-sparkle-security-headers' ); ?></p>

		<div class="notice notice-warning inline">
			<p><strong><?php esc_html_e( 'Use Report-Only before enforcement.', 'playful-sparkle-security-headers' ); ?></strong> <?php esc_html_e( 'Start with a policy that reflects your site, observe reports, update the policy, and test key workflows before switching to enforcement. This plugin does not automatically discover every dependency or guarantee a policy will be compatible.', 'playful-sparkle-security-headers' ); ?></p>
		</div>

		<form method="post" action="options.php">
			<?php settings_fields( Settings::OPTION_GROUP ); ?>
			<h3><?php esc_html_e( 'Policy presets', 'playful-sparkle-security-headers' ); ?></h3>
			<p><?php esc_html_e( 'Choose a starting policy instead of writing every directive manually. Applying a preset replaces the policy field and switches CSP to Report-Only. Review and customize it for your site before considering enforcement.', 'playful-sparkle-security-headers' ); ?></p>
			<table class="form-table" role="presentation">
				<tbody>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-csp-preset"><?php esc_html_e( 'Choose a CSP preset', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<select id="playful-sparkle-security-headers-csp-preset">
								<option value=""><?php esc_html_e( 'Select a preset', 'playful-sparkle-security-headers' ); ?></option>
								<option value="safe"><?php esc_html_e( 'Safe default — strict same-origin starter', 'playful-sparkle-security-headers' ); ?></option>
								<option value="optimal"><?php esc_html_e( 'Optimal baseline — balanced HTTPS compatibility', 'playful-sparkle-security-headers' ); ?></option>
								<option value="reset"><?php esc_html_e( 'Reset — clear the policy and disable CSP', 'playful-sparkle-security-headers' ); ?></option>
							</select>
							<p class="description"><?php esc_html_e( 'There is no universally optimal CSP. The balanced preset permits resources from HTTPS origins to reduce compatibility issues, but you should replace broad sources with specific trusted origins. Presets are never enforced automatically.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-csp-mode"><?php esc_html_e( 'Policy mode', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<select id="playful-sparkle-security-headers-csp-mode" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[csp_mode]">
								<option value="off" <?php selected( $settings['csp_mode'], 'off' ); ?>><?php esc_html_e( 'Disabled — do not send a Content Security Policy', 'playful-sparkle-security-headers' ); ?></option>
								<option value="report-only" <?php selected( $settings['csp_mode'], 'report-only' ); ?>><?php esc_html_e( 'Monitor only — report violations without blocking (recommended first step)', 'playful-sparkle-security-headers' ); ?></option>
								<option value="enforce" <?php selected( $settings['csp_mode'], 'enforce' ); ?>><?php esc_html_e( 'Enforce — block resources that violate the policy', 'playful-sparkle-security-headers' ); ?></option>
							</select>
							<p class="description"><?php esc_html_e( 'The policy is applied to front-end HTML responses only. It is not applied to wp-admin, the login screen, REST responses or AJAX responses.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-csp-policy"><?php esc_html_e( 'CSP policy', 'playful-sparkle-security-headers' ); ?></label></th>
						<td>
							<textarea class="large-text code" rows="9" id="playful-sparkle-security-headers-csp-policy" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[csp_policy]" placeholder="default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';"><?php echo esc_textarea( $settings['csp_policy'] ); ?></textarea>
							<p class="description"><?php esc_html_e( 'Enter a semicolon-separated CSP policy. This field is validated against header-injection characters and a conservative token grammar. Validation does not guarantee that the policy is effective or compatible with your site.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Enforcement confirmation', 'playful-sparkle-security-headers' ); ?></th>
						<td>
							<label><input type="checkbox" id="playful-sparkle-security-headers-csp-enforce-confirm" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[csp_enforce_confirm]" value="1"> <?php esc_html_e( 'I have tested this policy in Report-Only mode and understand that enforcement can block site functionality.', 'playful-sparkle-security-headers' ); ?></label>
							<p class="description"><?php esc_html_e( 'If this confirmation is not checked when saving Enforce mode, the policy is saved as Report-Only instead.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
				</tbody>
			</table>
			<h3><?php esc_html_e( 'Local reporting endpoint', 'playful-sparkle-security-headers' ); ?></h3>
			<p><?php esc_html_e( 'When CSP is enabled, this plugin advertises a same-site Reporting API endpoint. Reports are normalized and stored locally; raw payloads and visitor IP addresses are not retained.', 'playful-sparkle-security-headers' ); ?></p>
			<p><code><?php echo esc_html( $endpoint ); ?></code></p>
			<p><?php esc_html_e( 'Browsers submit actual CSP reports using POST. Reports are accepted only while CSP is enabled in Report-Only or Enforce mode. The endpoint is public by design because browsers send reports without a WordPress login; request-size limits, rate limits and bounded report retention are applied.', 'playful-sparkle-security-headers' ); ?></p>
			<?php submit_button( __( 'Save CSP settings', 'playful-sparkle-security-headers' ) ); ?>
		</form>
		<?php
	}

	/**
	 * Render notification settings and recent CSP reports.
	 *
	 * @return void
	 */
	private static function render_notifications(): void {
		$settings = Settings::get();
		$reports  = Reports::get_reports();
		$per_page = 20;
		$pages    = max( 1, (int) ceil( count( $reports ) / $per_page ) );
		$requested_page = '';
		if ( isset( $_GET['reports_page'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$requested_page = sanitize_text_field( wp_unslash( $_GET['reports_page'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		$current_page   = ctype_digit( $requested_page ) ? min( $pages, max( 1, (int) $requested_page ) ) : 1;
		$page_reports   = array_slice( $reports, ( $current_page - 1 ) * $per_page, $per_page );
		$columns = array(
			'time'            => __( 'Received (UTC)', 'playful-sparkle-security-headers' ),
			'directive'       => __( 'Directive', 'playful-sparkle-security-headers' ),
			'blocked_origin'  => __( 'Blocked origin', 'playful-sparkle-security-headers' ),
			'document_origin' => __( 'Document origin', 'playful-sparkle-security-headers' ),
			'disposition'     => __( 'Disposition', 'playful-sparkle-security-headers' ),
		);
		?>
		<h2><?php esc_html_e( 'Email notifications', 'playful-sparkle-security-headers' ); ?></h2>
		<p><?php esc_html_e( 'Notifications use the WordPress mail system configured by your site. No external monitoring account or paid service is required.', 'playful-sparkle-security-headers' ); ?></p>

		<form id="playful-sparkle-security-headers-notification-settings" method="post" action="options.php">
			<?php settings_fields( Settings::OPTION_GROUP ); ?>
			<table class="form-table" role="presentation">
				<tbody>
					<tr>
						<th scope="row"><?php esc_html_e( 'CSP violation email alerts', 'playful-sparkle-security-headers' ); ?></th>
						<td>
							<?php self::hidden_checkbox( 'notifications_enabled', $settings ); ?>
							<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[notifications_enabled]" value="1" <?php checked( $settings['notifications_enabled'] ); ?>> <?php esc_html_e( 'Email me when a CSP violation report is received', 'playful-sparkle-security-headers' ); ?></label>
							<p class="description"><?php esc_html_e( 'Notifications are rate-limited to one email per hour to avoid flooding your inbox.', 'playful-sparkle-security-headers' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="playful-sparkle-security-headers-notification-email"><?php esc_html_e( 'Notification recipient', 'playful-sparkle-security-headers' ); ?></label></th>
						<td><input class="regular-text" type="email" id="playful-sparkle-security-headers-notification-email" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[notification_email]" value="<?php echo esc_attr( $settings['notification_email'] ); ?>"></td>
					</tr>
				</tbody>
			</table>
		</form>

		<div class="playful-sparkle-security-headers-actions playful-sparkle-security-headers-notification-actions">
			<button type="submit" class="button button-primary" form="playful-sparkle-security-headers-notification-settings" name="submit"><?php esc_html_e( 'Save notification settings', 'playful-sparkle-security-headers' ); ?></button>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="playful_sparkle_security_headers_send_test_email">
				<?php wp_nonce_field( 'playful_sparkle_security_headers_send_test_email' ); ?>
				<?php submit_button( __( 'Send test email', 'playful-sparkle-security-headers' ), 'secondary', 'submit', false ); ?>
			</form>
		</div>

		<hr>
		<h2 id="recent-csp-reports" class="playful-sparkle-security-headers-reports-heading"><?php esc_html_e( 'Recent CSP reports', 'playful-sparkle-security-headers' ); ?></h2>
		<button type="submit" class="page-title-action" form="playful-sparkle-security-headers-clear-reports"><?php esc_html_e( 'Clear stored reports', 'playful-sparkle-security-headers' ); ?></button>
		<form id="playful-sparkle-security-headers-clear-reports" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="playful_sparkle_security_headers_clear_reports">
			<?php wp_nonce_field( 'playful_sparkle_security_headers_clear_reports' ); ?>
		</form>
		<p><?php
		printf(
			/* translators: %1$s: Maximum number of normalized Content Security Policy reports stored by the plugin. */
			esc_html__( 'The plugin stores up to %1$s normalized reports locally. Older records are displaced as new reports arrive; records are not automatically deleted by age. Reports contain origins and policy directives, not full URLs, query strings, raw request bodies or visitor IP addresses.', 'playful-sparkle-security-headers' ),
			esc_html( (string) Reports::MAX_REPORTS )
		);
		?></p>

		<form method="get" action="<?php echo esc_url( admin_url( 'options-general.php' ) . '#recent-csp-reports' ); ?>">
			<input type="hidden" name="page" value="playful-sparkle-security-headers">
			<input type="hidden" name="tab" value="notifications">
			<?php self::render_report_pagination( count( $reports ), $current_page, $pages, 'top' ); ?>
			<table class="wp-list-table widefat fixed striped table-view-list">
				<thead>
					<tr>
						<?php foreach ( $columns as $key => $label ) : ?>
							<th scope="col" class="manage-column column-<?php echo esc_attr( $key ); ?><?php echo 'time' === $key ? ' column-primary' : ''; ?>"><?php echo esc_html( $label ); ?></th>
						<?php endforeach; ?>
					</tr>
				</thead>
				<tbody id="the-list">
					<?php if ( empty( $page_reports ) ) : ?>
						<tr class="no-items"><td colspan="<?php echo esc_attr( (string) count( $columns ) ); ?>"><?php esc_html_e( 'No CSP reports have been received.', 'playful-sparkle-security-headers' ); ?></td></tr>
					<?php endif; ?>
					<?php foreach ( $page_reports as $report ) : ?>
						<tr>
							<th scope="row" class="time column-time column-primary" data-colname="<?php echo esc_attr( $columns['time'] ); ?>">
								<?php echo esc_html( $report['time'] ); ?>
								<button type="button" class="toggle-row"><span class="screen-reader-text"><?php esc_html_e( 'Show more details', 'playful-sparkle-security-headers' ); ?></span></button>
							</th>
							<td class="directive column-directive" data-colname="<?php echo esc_attr( $columns['directive'] ); ?>"><code><?php echo esc_html( $report['directive'] ); ?></code></td>
							<td class="blocked_origin column-blocked_origin" data-colname="<?php echo esc_attr( $columns['blocked_origin'] ); ?>"><?php echo esc_html( $report['blocked_origin'] ); ?></td>
							<td class="document_origin column-document_origin" data-colname="<?php echo esc_attr( $columns['document_origin'] ); ?>"><?php echo esc_html( $report['document_origin'] ); ?></td>
							<td class="disposition column-disposition" data-colname="<?php echo esc_attr( $columns['disposition'] ); ?>"><?php echo esc_html( $report['disposition'] ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
				<tfoot>
					<tr>
						<?php foreach ( $columns as $key => $label ) : ?>
							<th scope="col" class="manage-column column-<?php echo esc_attr( $key ); ?><?php echo 'time' === $key ? ' column-primary' : ''; ?>"><?php echo esc_html( $label ); ?></th>
						<?php endforeach; ?>
					</tr>
				</tfoot>
			</table>
			<?php self::render_report_pagination( count( $reports ), $current_page, $pages, 'bottom' ); ?>
		</form>
		<?php
	}

	/**
	 * Render WordPress-style list table pagination.
	 *
	 * @param int    $total Number of reports.
	 * @param int    $current Current page.
	 * @param int    $pages Total pages.
	 * @param string $position Table position.
	 * @return void
	 */
	private static function render_report_pagination( int $total, int $current, int $pages, string $position ): void {
		?>
		<div class="tablenav <?php echo esc_attr( $position ); ?>">
			<div class="tablenav-pages<?php echo 0 === $total ? ' no-pages' : ( $pages < 2 ? ' one-page' : '' ); ?>">
				<span class="displaying-num"><?php
				printf(
					/* translators: %s: Number of items. */
					esc_html( _n( '%s item', '%s items', $total, 'playful-sparkle-security-headers' ) ),
					esc_html( number_format_i18n( $total ) )
				);
				?></span>
				<?php if ( $pages > 1 ) : ?>
					<span class="pagination-links">
						<?php self::render_report_page_link( 'first-page', __( 'First page', 'playful-sparkle-security-headers' ), "\u{00AB}", 1, 1 === $current ); ?>
						<?php self::render_report_page_link( 'prev-page', __( 'Previous page', 'playful-sparkle-security-headers' ), "\u{2039}", $current - 1, 1 === $current ); ?>
						<span class="paging-input"<?php echo 'bottom' === $position ? ' id="table-paging"' : ''; ?>>
							<?php
							if ( 'top' === $position ) {
								?>
								<label for="current-page-selector" class="screen-reader-text"><?php esc_html_e( 'Current Page', 'playful-sparkle-security-headers' ); ?></label>
								<input class="current-page" id="current-page-selector" type="text" name="reports_page" value="<?php echo esc_attr( (string) $current ); ?>" size="<?php echo esc_attr( (string) strlen( (string) $pages ) ); ?>" aria-describedby="table-paging">
								<span class="tablenav-paging-text">
								<?php esc_html_e( 'of', 'playful-sparkle-security-headers' ); ?>
								<span class="total-pages"><?php echo esc_html( number_format_i18n( $pages ) ); ?></span>
								</span>
								<?php
							} else {
								?>
								<span class="tablenav-paging-text">
									<span class="screen-reader-text"><?php esc_html_e( 'Current Page', 'playful-sparkle-security-headers' ); ?></span>
									<?php echo esc_html( number_format_i18n( $current ) ); ?>
									<?php esc_html_e( 'of', 'playful-sparkle-security-headers' ); ?>
									<span class="total-pages"><?php echo esc_html( number_format_i18n( $pages ) ); ?></span>
								</span>
								<?php
							}
							?>
						</span>
						<?php self::render_report_page_link( 'next-page', __( 'Next page', 'playful-sparkle-security-headers' ), "\u{203A}", $current + 1, $current === $pages ); ?>
						<?php self::render_report_page_link( 'last-page', __( 'Last page', 'playful-sparkle-security-headers' ), "\u{00BB}", $pages, $current === $pages ); ?>
					</span>
				<?php endif; ?>
			</div>
			<br class="clear">
		</div>
		<?php
	}

	/**
	 * Render a list-table pagination control.
	 *
	 * @param string $class Control class.
	 * @param string $label Accessible label.
	 * @param string $symbol Arrow entity.
	 * @param int    $page Target page.
	 * @param bool   $disabled Whether the control is unavailable.
	 * @return void
	 */
	private static function render_report_page_link( string $class, string $label, string $symbol, int $page, bool $disabled ): void {
		if ( $disabled ) {
			printf( '<span class="tablenav-pages-navspan button disabled" aria-hidden="true">%s</span>', esc_html( $symbol ) );
			return;
		}

		printf(
			'<a class="%1$s button" href="%2$s"><span class="screen-reader-text">%3$s</span><span aria-hidden="true">%4$s</span></a>',
			esc_attr( $class ),
			esc_url( add_query_arg( 'reports_page', $page, self::tab_url( 'notifications' ) ) . '#recent-csp-reports' ),
			esc_html( $label ),
			esc_html( $symbol )
		);
	}

	/**
	 * Render the FAQ using native disclosure elements.
	 *
	 * @return void
	 */
	private static function render_faq(): void {
		$questions = array(
			__( 'Does this plugin make my website completely secure?', 'playful-sparkle-security-headers' ) => __( 'No. Security headers are one layer of defense-in-depth. They do not replace secure WordPress code, timely updates, strong authentication, least-privilege permissions, backups, input validation, output escaping or CSRF protection. This plugin does not claim to fix vulnerabilities in other plugins.', 'playful-sparkle-security-headers' ),
			__( 'Why is HSTS disabled by default?', 'playful-sparkle-security-headers' ) => __( 'HSTS tells browsers to use HTTPS for future connections. If HTTPS or a certificate is not ready, visitors may be unable to reach the site. includeSubDomains can also affect every subdomain. Browsers retain an HSTS policy until its max-age expires, even after the plugin stops sending it.', 'playful-sparkle-security-headers' ),
			__( 'Should I enable CSP enforcement immediately?', 'playful-sparkle-security-headers' ) => __( 'No. Start in Report-Only mode, review reports, identify legitimate scripts, styles, frames, images and other resources, and test critical workflows. Switch to enforcement only after a policy has been verified on the live site.', 'playful-sparkle-security-headers' ),
			__( 'Do security headers cover static files and cached responses?', 'playful-sparkle-security-headers' ) => __( 'With PHP-only delivery, headers are applied to responses that execute WordPress. On supported Apache and LiteSpeed single-site installations, explicitly applying the managed .htaccess block allows enabled server-managed headers to cover compatible static files and cached responses handled by that server. CSP and Reporting-Endpoints remain PHP-managed. Nginx and IIS administrators can use the generated manual samples. A CDN or upstream reverse proxy must be configured separately. The verification request checks one cache-busted static WordPress asset; it is not a full-site scan.', 'playful-sparkle-security-headers' ),
			__( 'Can this plugin prevent CSRF attacks in other plugins?', 'playful-sparkle-security-headers' ) => __( 'No. CSRF protection must be implemented by the application handling each state-changing action, usually with WordPress nonces and capability checks. Security headers do not automatically add nonce verification to vulnerable plugins.', 'playful-sparkle-security-headers' ),
			__( 'Does the plugin modify .htaccess or server configuration?', 'playful-sparkle-security-headers' ) => __( 'Only after an administrator explicitly applies server-level delivery. On supported Apache and LiteSpeed single-site installations, the plugin manages one clearly marked .htaccess block, backs up the previous file contents, verifies the resulting headers on a static WordPress asset, and rolls back if verification fails. It never writes Nginx, IIS, hosting-panel or CDN configuration. CSP and Reporting-Endpoints remain PHP-managed. X-Frame-Options DENY also remains PHP-managed in automatic mode to avoid changing server-wide WordPress preview behavior.', 'playful-sparkle-security-headers' ),
			__( 'Do I need to update server rules after changing settings?', 'playful-sparkle-security-headers' ) => __( 'No. After server-level delivery has been enabled successfully, changes to supported server-managed header settings automatically regenerate and verify the managed .htaccess block. You do not need to use the manual rebuild action after every save. If an automatic update fails, the Delivery tab marks the saved settings as stale and lets you retry. Nginx and IIS samples are generated from saved settings when the Delivery tab loads, but those configurations must be applied manually.', 'playful-sparkle-security-headers' ),
			__( 'What happens to HSTS when I deactivate the plugin?', 'playful-sparkle-security-headers' ) => __( 'During deactivation, the plugin attempts to remove its managed .htaccess block. If cleanup succeeds, the server stops sending the plugin-managed HSTS header. If cleanup fails, the server directive may remain in the file and must be removed manually or by restoring the verified backup after checking for other file changes. Browsers that already received HSTS retain the policy until its max-age expires. To clear a policy for a browser, the HTTPS site must send max-age=0.', 'playful-sparkle-security-headers' ),
			__( 'Are any features paid or remotely locked?', 'playful-sparkle-security-headers' ) => __( 'No. All features included in Playful Sparkle Security Headers are free. The plugin has no paid tier, activation key, license server, advertising, tracking or external monitoring subscription.', 'playful-sparkle-security-headers' ),
		);
		?>
		<h2><?php esc_html_e( 'Frequently asked questions', 'playful-sparkle-security-headers' ); ?></h2>
		<?php foreach ( $questions as $question => $answer ) : ?>
			<details>
				<summary><strong><?php echo esc_html( $question ); ?></strong></summary>
				<p><?php echo esc_html( $answer ); ?></p>
			</details>
		<?php endforeach; ?>
		<?php
	}

	/**
	 * Determine whether a Permissions-Policy feature is explicitly blocked.
	 *
	 * @param string $policy Sanitized Permissions-Policy.
	 * @param string $feature Feature identifier.
	 * @return bool
	 */
	private static function permission_feature_is_blocked( string $policy, string $feature ): bool {
		foreach ( explode( ',', $policy ) as $directive ) {
			if ( preg_match( '/^\s*' . preg_quote( $feature, '/' ) . '\s*=\s*\(\s*\)\s*$/iD', $directive ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Determine whether a feature has a nonempty custom allowlist.
	 *
	 * @param string $policy Sanitized Permissions-Policy.
	 * @param string $feature Feature identifier.
	 * @return bool
	 */
	private static function permission_feature_has_custom_allowlist( string $policy, string $feature ): bool {
		foreach ( explode( ',', $policy ) as $directive ) {
			if ( preg_match( '/^\s*' . preg_quote( $feature, '/' ) . '\s*=\s*\(([^()]*)\)\s*$/iD', $directive, $matches ) ) {
				return '' !== trim( $matches[1] );
			}
		}
		return false;
	}

	/**
	 * Render a checkbox row and its description.
	 *
	 * @param string $key Setting key.
	 * @param string $label Label.
	 * @param string $description Description.
	 * @param array  $settings Current settings.
	 * @param string|null $checkbox_label Optional checkbox text.
	 * @return void
	 */
	private static function checkbox_row( string $key, string $label, string $description, array $settings, ?string $checkbox_label = null ): void {
		?>
		<tr>
			<th scope="row"><?php echo esc_html( $label ); ?></th>
			<td>
				<?php self::hidden_checkbox( $key, $settings ); ?>
				<label><input type="checkbox" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[<?php echo esc_attr( $key ); ?>]" value="1" <?php checked( $settings[ $key ] ); ?>> <?php echo esc_html( $checkbox_label ?? $label ); ?></label>
				<p class="description"><?php echo esc_html( $description ); ?></p>
			</td>
		</tr>
		<?php
	}

	/**
	 * Add the hidden zero value required for unchecked checkboxes in partial forms.
	 *
	 * @param string $key Setting key.
	 * @param array  $settings Current settings.
	 * @return void
	 */
	private static function hidden_checkbox( string $key, array $settings ): void {
		printf(
			'<input type="hidden" name="%1$s[%2$s]" value="0">',
			esc_attr( Settings::OPTION_NAME ),
			esc_attr( $key )
		);
	}
}
