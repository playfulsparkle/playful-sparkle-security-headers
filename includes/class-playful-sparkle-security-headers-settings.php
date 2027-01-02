<?php
/**
 * Settings registration, defaults, validation, and admin forms.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

namespace PlayfulSparkle\SecurityHeaders;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers, migrates, and validates the plugin's settings option.
 *
 * Header delivery, reporting, and administration consume the normalized
 * snapshot returned by get(); form submissions may update only one tab.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */
final class Settings {

	const OPTION_NAME = 'playful_sparkle_security_headers_settings';

	const OPTION_GROUP = 'playful_sparkle_security_headers_settings_group';

	const MIGRATION_OPTION = 'playful_sparkle_security_headers_migration_version';

	/**
	 * Return the conservative first-install defaults.
	 *
	 * HSTS and CSP are intentionally disabled until the administrator
	 * explicitly configures and enables them.
	 *
	 * The notification address defaults to the current site's admin email.
	 *
	 * @return array<string,mixed> Default option values keyed by setting name.
	 */
	public static function defaults(): array {
		return array(
			'enable_x_content_type_options' => true,
			'enable_referrer_policy'       => true,
			'referrer_policy'              => 'strict-origin-when-cross-origin',
			'enable_x_frame_options'       => true,
			'x_frame_options'              => 'SAMEORIGIN',
			'enable_hsts'                  => false,
			'hsts_max_age'                 => 300,
			'hsts_include_subdomains'      => false,
			'hsts_preload'                 => false,
			'enable_permissions_policy'    => false,
			'permissions_policy'           => 'camera=(), microphone=(), geolocation=()',
			'enable_coop'                  => false,
			'coop'                         => 'same-origin-allow-popups',
			'enable_corp'                  => false,
			'corp'                         => 'same-site',
			'enable_coep'                  => false,
			'coep'                         => 'unsafe-none',
			'csp_mode'                     => 'off',
			'csp_policy'                   => '',
			'notifications_enabled'        => false,
			'notification_email'           => get_option( 'admin_email', '' ),
		);
	}

	/**
	 * Migrate legacy data and add defaults on plugin activation.
	 *
	 * The settings option is not overwritten if it already exists.
	 *
	 * @return void
	 */
	public static function activate(): void {
		self::migrate_legacy_options();
		add_option( self::OPTION_NAME, self::defaults(), '', false );
	}

	/**
	 * Migrate persistent data created by the original abbreviated plugin prefix.
	 *
	 * The old option names are retained here only for upgrade compatibility.
	 * Existing values are copied without overwriting data already stored under
	 * the new names, and the old option is removed after the copy is confirmed.
	 * A non-autoloaded version option suppresses later checks once all legacy
	 * options have been removed; incomplete migrations are retried.
	 *
	 * @return void
	 */
	public static function migrate_legacy_options(): void {
		if ( 1 === (int) get_option( self::MIGRATION_OPTION, 0 ) ) {
			return;
		}
		$option_map = array(
			'pssh_settings'                => self::OPTION_NAME,
			'pssh_csp_reports'              => 'playful_sparkle_security_headers_csp_reports',
			'pssh_server_delivery_state'    => 'playful_sparkle_security_headers_server_delivery_state',
			'pssh_server_delivery_backup'   => 'playful_sparkle_security_headers_server_delivery_backup',
		);

		$complete = true;
		foreach ( $option_map as $legacy_name => $new_name ) {
			$legacy_value = get_option( $legacy_name, null );

			if ( null === $legacy_value ) {
				continue;
			}

			if ( null === get_option( $new_name, null ) ) {
				update_option( $new_name, $legacy_value, false );
			}

			if ( null !== get_option( $new_name, null ) ) {
				delete_option( $legacy_name );
			}
			if ( null !== get_option( $legacy_name, null ) ) {
				$complete = false;
			}
		}
		if ( $complete ) {
			update_option( self::MIGRATION_OPTION, 1, false );
		}
	}

	/**
	 * Register the array option, defaults, and sanitize() callback with WordPress.
	 *
	 * Called on admin_init through Admin::init().
	 *
	 * @return void
	 */
	public static function register(): void {
		register_setting(
			self::OPTION_GROUP,
			self::OPTION_NAME,
			array(
				'type'              => 'array',
				'default'           => self::defaults(),
				'sanitize_callback' => array( __CLASS__, 'sanitize' ),
			)
		);
	}

	/**
	 * Read and revalidate the stored option, merged with defaults.
	 *
	 * Unknown keys are discarded, invalid values are normalized, and CSP and
	 * HSTS prerequisites are enforced without modifying the stored option.
	 *
	 * @return array<string,mixed> Normalized settings keyed by setting name.
	 */
	public static function get(): array {
		$defaults = self::defaults();
		$stored   = get_option( self::OPTION_NAME, array() );

		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		// Ignore unknown keys and revalidate the database value at runtime. Options
		// may have been written by an older version, an import, or another plugin.
		$settings = array_merge( $defaults, array_intersect_key( $stored, $defaults ) );

		$boolean_keys = array(
			'enable_x_content_type_options',
			'enable_referrer_policy',
			'enable_x_frame_options',
			'enable_hsts',
			'hsts_include_subdomains',
			'hsts_preload',
			'enable_permissions_policy',
			'enable_coop',
			'enable_corp',
			'enable_coep',
			'notifications_enabled',
		);

		foreach ( $boolean_keys as $key ) {
			$settings[ $key ] = self::to_bool( $settings[ $key ] );
		}

		$referrer_policies = array(
			'no-referrer',
			'same-origin',
			'strict-origin',
			'strict-origin-when-cross-origin',
			'origin',
			'origin-when-cross-origin',
			'no-referrer-when-downgrade',
		);
		$settings['referrer_policy'] = self::normalize_choice(
			$settings['referrer_policy'],
			$referrer_policies,
			$defaults['referrer_policy']
		);
		$settings['x_frame_options'] = self::normalize_choice(
			$settings['x_frame_options'],
			array( 'DENY', 'SAMEORIGIN' ),
			$defaults['x_frame_options']
		);

		$allowed_ages = array( 0, 300, 86400, 604800, 2592000, 31536000, 63072000 );
		$max_age      = self::strict_integer( $settings['hsts_max_age'] );
		$settings['hsts_max_age'] = in_array( $max_age, $allowed_ages, true ) ? $max_age : $defaults['hsts_max_age'];

		$settings['permissions_policy'] = self::sanitize_permissions_policy( $settings['permissions_policy'] );

		$settings['coop'] = self::normalize_choice(
			$settings['coop'],
			array( 'same-origin', 'same-origin-allow-popups', 'unsafe-none' ),
			$defaults['coop']
		);
		$settings['corp'] = self::normalize_choice(
			$settings['corp'],
			array( 'same-origin', 'same-site', 'cross-origin' ),
			$defaults['corp']
		);
		$settings['coep'] = self::normalize_choice(
			$settings['coep'],
			array( 'unsafe-none', 'require-corp', 'credentialless' ),
			$defaults['coep']
		);

		$settings['csp_policy'] = self::sanitize_csp_policy( $settings['csp_policy'] );

		if ( ! is_string( $settings['csp_mode'] ) || ! in_array( $settings['csp_mode'], array( 'off', 'report-only', 'enforce' ), true ) ) {
			$settings['csp_mode'] = 'off';
		}

		if ( '' === $settings['csp_policy'] ) {
			$settings['csp_mode'] = 'off';
		}

		$email = is_string( $settings['notification_email'] ) ? sanitize_email( $settings['notification_email'] ) : '';
		$settings['notification_email'] = is_email( $email ) ? $email : sanitize_email( get_option( 'admin_email', '' ) );

		self::apply_hsts_prerequisites( $settings );

		return $settings;
	}

	/**
	 * Sanitize a partial settings form submission.
	 *
	 * Each tab submits only its own fields, so existing values from other tabs
	 * must be preserved. Invalid nonempty policies retain their previous values
	 * and add settings errors; empty policies clear them. New CSP enforcement
	 * and HSTS preload require confirmation. A request-local last-result cache
	 * preserves a confirmed result when WordPress sanitizes it a second time.
	 *
	 * @param mixed $input Submitted settings.
	 * @return array<string,mixed> Sanitized settings, or the current snapshot for non-array input.
	 */
	public static function sanitize( $input ): array {
		static $last_baseline = null;
		static $last_output = null;
		$current = self::get();

		if ( ! is_array( $input ) ) {
			return $current;
		}

		// WordPress may sanitize a new option again before it is stored.
		if ( $current === $last_baseline && $input === $last_output ) {
			return $last_output;
		}
		$baseline = $current;
		$previous_preload = $current['hsts_preload'];
		$previous_csp_mode = $current['csp_mode'];

		$boolean_keys = array(
			'enable_x_content_type_options',
			'enable_referrer_policy',
			'enable_x_frame_options',
			'enable_hsts',
			'hsts_include_subdomains',
			'hsts_preload',
			'enable_permissions_policy',
			'enable_coop',
			'enable_corp',
			'enable_coep',
			'notifications_enabled',
		);

		foreach ( $boolean_keys as $key ) {
			if ( array_key_exists( $key, $input ) ) {
				$current[ $key ] = self::to_bool( $input[ $key ] );
			}
		}

		if ( array_key_exists( 'referrer_policy', $input ) ) {
			$allowed = array(
				'no-referrer',
				'same-origin',
				'strict-origin',
				'strict-origin-when-cross-origin',
				'origin',
				'origin-when-cross-origin',
				'no-referrer-when-downgrade',
			);
			$current['referrer_policy'] = self::normalize_choice(
				$input['referrer_policy'] ?? '',
				$allowed,
				self::defaults()['referrer_policy']
			);
		}

		if ( array_key_exists( 'x_frame_options', $input ) ) {
			$value = is_string( $input['x_frame_options'] ) ? strtoupper( trim( $input['x_frame_options'] ) ) : '';
			$current['x_frame_options'] = self::normalize_choice( $value, array( 'DENY', 'SAMEORIGIN' ), 'SAMEORIGIN' );
		}

		if ( array_key_exists( 'hsts_max_age', $input ) ) {
			$allowed_ages = array( 0, 300, 86400, 604800, 2592000, 31536000, 63072000 );
			$value        = self::strict_integer( $input['hsts_max_age'] );
			$current['hsts_max_age'] = in_array( $value, $allowed_ages, true ) ? $value : 300;
		}

		if ( array_key_exists( 'hsts_preload', $input ) ) {
			$confirmed = isset( $input['hsts_preload_confirm'] ) && self::to_bool( $input['hsts_preload_confirm'] );
			$valid_preload = $current['hsts_include_subdomains']
				&& $current['hsts_max_age'] >= 31536000
				&& ( $confirmed || $previous_preload );
			$current['hsts_preload'] = self::to_bool( $input['hsts_preload'] ) && $valid_preload;
		}

		if ( array_key_exists( 'permissions_policy', $input ) ) {
			$policy = self::sanitize_permissions_policy( $input['permissions_policy'] );
			if ( '' === $policy && ( ! is_string( $input['permissions_policy'] ) || '' !== trim( $input['permissions_policy'], " \r\n\t" ) ) ) {
				self::policy_error( 'invalid_permissions_policy', __( 'The Permissions-Policy is invalid. The previous policy was retained.', 'playful-sparkle-security-headers' ) );
			} else {
				$current['permissions_policy'] = $policy;
			}
		}

		if ( array_key_exists( 'coop', $input ) ) {
			$allowed = array( 'same-origin', 'same-origin-allow-popups', 'unsafe-none' );
			$current['coop'] = self::normalize_choice(
				$input['coop'] ?? '',
				$allowed,
				'same-origin-allow-popups'
			);
		}

		if ( array_key_exists( 'corp', $input ) ) {
			$allowed = array( 'same-origin', 'same-site', 'cross-origin' );
			$current['corp'] = self::normalize_choice( $input['corp'] ?? '', $allowed, 'same-site' );
		}

		if ( array_key_exists( 'coep', $input ) ) {
			$allowed = array( 'unsafe-none', 'require-corp', 'credentialless' );
			$current['coep'] = self::normalize_choice( $input['coep'] ?? '', $allowed, 'unsafe-none' );
		}

		$invalid_csp = false;
		if ( array_key_exists( 'csp_policy', $input ) ) {
			$policy = self::sanitize_csp_policy( $input['csp_policy'] );
			if ( '' === $policy && ( ! is_string( $input['csp_policy'] ) || '' !== trim( $input['csp_policy'], " \r\n\t" ) ) ) {
				$invalid_csp = true;
				self::policy_error( 'invalid_csp_policy', __( 'The Content Security Policy is invalid. The previous policy and mode were retained.', 'playful-sparkle-security-headers' ) );
			} else {
				$current['csp_policy'] = $policy;
				if ( '' === $policy ) {
					$current['csp_mode'] = 'off';
				}
			}
		}

		if ( ! $invalid_csp && array_key_exists( 'csp_mode', $input ) ) {
			$value = is_string( $input['csp_mode'] ) ? $input['csp_mode'] : 'off';
			if ( ! in_array( $value, array( 'off', 'report-only', 'enforce' ), true ) ) {
				$value = 'off';
			}

			// A transition to enforcement requires explicit confirmation.
			if ( 'enforce' === $value && 'enforce' !== $previous_csp_mode && empty( $input['csp_enforce_confirm'] ) ) {
				$value = 'report-only';
			}

			if ( '' === $current['csp_policy'] ) {
				$value = 'off';
			}

			$current['csp_mode'] = $value;
		}

		if ( array_key_exists( 'notification_email', $input ) ) {
			$email = is_string( $input['notification_email'] ) ? sanitize_email( $input['notification_email'] ) : '';
			$current['notification_email'] = is_email( $email ) ? $email : get_option( 'admin_email', '' );
		}

		// Preload cannot remain enabled if its prerequisites are no longer met.
		self::apply_hsts_prerequisites( $current );

		$last_baseline = $baseline;
		$last_output = $current;
		return $current;
	}

	/**
	 * Normalize one string setting against an explicit allowlist.
	 *
	 * @param mixed       $value Submitted or stored value.
	 * @param string[]    $allowed Allowed values.
	 * @param string      $default Conservative fallback.
	 * @return string Normalized value.
	 */
	private static function normalize_choice( $value, array $allowed, string $default ): string {
		return is_string( $value ) && in_array( $value, $allowed, true )
			? $value
			: $default;
	}

	/**
	 * Apply HSTS prerequisite invariants without changing the stored option.
	 *
	 * @param array<string,mixed> $settings Settings snapshot.
	 * @return void
	 */
	private static function apply_hsts_prerequisites( array &$settings ): void {
		if ( 0 === (int) $settings['hsts_max_age'] ) {
			// A zero max-age is an explicit removal signal for this host.
			$settings['hsts_include_subdomains'] = false;
			$settings['hsts_preload'] = false;
		} elseif ( ! $settings['hsts_include_subdomains'] || $settings['hsts_max_age'] < 31536000 ) {
			$settings['hsts_preload'] = false;
		}
	}

	/**
	 * Report a policy validation error, including outside wp-admin.
	 *
	 * @param string $code Error code.
	 * @param string $message Error message.
	 * @return void
	 */
	private static function policy_error( string $code, string $message ): void {
		if ( ! function_exists( 'add_settings_error' ) ) {
			require_once ABSPATH . 'wp-admin/includes/template.php';
		}
		add_settings_error( self::OPTION_NAME, $code, $message );
	}

	/**
	 * Convert common checkbox representations to a boolean.
	 *
	 * @param mixed $value Input value.
	 * @return bool
	 */
	private static function to_bool( $value ): bool {
		return in_array( $value, array( true, 1, '1', 'yes', 'on' ), true );
	}

	/**
	 * Accept an integer or coerce a digits-only string without loose parsing.
	 *
	 * @param mixed $value Input value.
	 * @return int The integer value, or -1 unless the input is an integer or digits-only string.
	 */
	private static function strict_integer( $value ): int {
		if ( is_int( $value ) ) {
			return $value;
		}

		if ( is_string( $value ) && preg_match( '/^\d+$/D', $value ) ) {
			return (int) $value;
		}

		return -1;
	}

	/**
	 * Validate a single-line HTTP header value.
	 *
	 * @param mixed $value Input value.
	 * @param int   $max_length Maximum length.
	 * @return string Trimmed printable ASCII value, or an empty string if invalid.
	 */
	public static function sanitize_header_value( $value, int $max_length ): string {
		if ( ! is_string( $value ) ) {
			return '';
		}

		$value = trim( $value );

		if ( strlen( $value ) > $max_length || preg_match( '/[\x00-\x1F\x7F]/', $value ) ) {
			return '';
		}

		// Header values are deliberately restricted to printable ASCII.
		if ( preg_match( '/[^\x20-\x7E]/', $value ) ) {
			return '';
		}

		return $value;
	}

	/**
	 * Validate and normalize a Permissions-Policy header value.
	 *
	 * The accepted grammar is intentionally limited to feature allowlists. It
	 * rejects control characters, unknown syntax, duplicate features and values
	 * that could escape the HTTP header context. Line breaks and tabs become
	 * spaces, except for header-like lines that are rejected before normalization.
	 *
	 * @param mixed $policy Submitted policy.
	 * @return string Normalized directives, or an empty string for empty or invalid input.
	 */
	public static function sanitize_permissions_policy( $policy ): string {
		if ( ! is_string( $policy ) ) {
			return '';
		}

		if ( preg_match( '/[\r\n][ \t]*[a-z][a-z0-9-]*:[ \t]/i', $policy ) ) {
			return '';
		}
		$policy = trim( str_replace( array( "\r", "\n", "\t" ), ' ', $policy ), ' ' );

		if ( '' === $policy || strlen( $policy ) > 4096 || preg_match( '/[\x00-\x1F\x7F]/', $policy ) || preg_match( '/[^\x20-\x7E]/', $policy ) ) {
			return '';
		}

		$directives = array();
		$seen       = array();

		foreach ( explode( ',', $policy ) as $part ) {
			$part = trim( $part );

			if ( ! preg_match( '/^([a-z][a-z0-9-]*)\s*=\s*\(([^()]*)\)$/iD', $part, $matches ) ) {
				return '';
			}

			$feature = strtolower( $matches[1] );

			if ( isset( $seen[ $feature ] ) ) {
				return '';
			}

			$allowlist = trim( $matches[2] );

			if ( '' !== $allowlist ) {
				$tokens = preg_split( '/\s+/', $allowlist );
				$normalized_tokens = array();
				$seen_tokens = array();

				foreach ( $tokens as $token ) {
					$is_keyword = in_array( $token, array( '*', 'self' ), true );
					$is_origin  = self::is_valid_permissions_origin_token( $token );

					if ( ! $is_keyword && ! $is_origin ) {
						return '';
					}

					if ( isset( $seen_tokens[ $token ] ) ) {
						continue;
					}

					$seen_tokens[ $token ] = true;
					$normalized_tokens[] = $token;
				}

				$allowlist = implode( ' ', $normalized_tokens );
			}

			$seen[ $feature ] = true;
			$directives[] = $feature . '=(' . $allowlist . ')';
		}

		return implode( ', ', $directives );
	}

	/**
	 * Validate a quoted HTTP(S) origin in a Permissions-Policy allowlist.
	 *
	 * Only an origin is accepted. Paths, credentials, query strings, fragments,
	 * malformed hosts and out-of-range ports are rejected.
	 *
	 * @param string $token Quoted origin token.
	 * @return bool
	 */
	private static function is_valid_permissions_origin_token( string $token ): bool {
		if ( strlen( $token ) < 10 || '"' !== $token[0] || '"' !== substr( $token, -1 ) ) {
			return false;
		}

		$origin = substr( $token, 1, -1 );

		if ( preg_match( '/[\x00-\x20\x7f"<>]/', $origin ) ) {
			return false;
		}

		$parts = wp_parse_url( $origin );

		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return false;
		}

		if ( ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) ) {
			return false;
		}

		foreach ( array( 'user', 'pass', 'path', 'query', 'fragment' ) as $disallowed_part ) {
			if ( isset( $parts[ $disallowed_part ] ) && '' !== $parts[ $disallowed_part ] ) {
				return false;
			}
		}

		$host = strtolower( $parts['host'] );

		if ( '[' === substr( $host, 0, 1 ) && ']' === substr( $host, -1 ) ) {
			$host = substr( $host, 1, -1 );

			if ( false === filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
				return false;
			}
		} elseif ( false === filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			if ( strlen( $host ) > 253 || ! preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $host ) ) {
				return false;
			}
		}

		if ( isset( $parts['port'] ) && ( $parts['port'] < 1 || $parts['port'] > 65535 ) ) {
			return false;
		}

		return true;
	}

	/**
	 * Validate and normalize a Content Security Policy.
	 *
	 * This validates header safety and a conservative token grammar. It does
	 * not prove that the policy is logically safe or compatible with a site.
	 * Line breaks and tabs become spaces, except for header-like lines that are
	 * rejected; reporting directives are reserved for the plugin.
	 *
	 * @param mixed $policy Submitted policy.
	 * @return string Normalized directives, or an empty string for empty or invalid input.
	 */
	public static function sanitize_csp_policy( $policy ): string {
		if ( ! is_string( $policy ) ) {
			return '';
		}

		if ( preg_match( '/[\r\n][ \t]*[a-z][a-z0-9-]*:[ \t]/i', $policy ) ) {
			return '';
		}
		$policy = trim( str_replace( array( "\r", "\n", "\t" ), ' ', $policy ), ' ' );

		if ( '' === $policy || strlen( $policy ) > 8192 || preg_match( '/[\x00-\x1F\x7F]/', $policy ) ) {
			return '';
		}

		if ( preg_match( '/[^\x20-\x7E]/', $policy ) ) {
			return '';
		}

		$directives = array();
		$seen       = array();
		$parts      = explode( ';', $policy );
		$token_pattern = '/^[A-Za-z0-9*\'"\:\/\?=+._%#\[\]\(\),@!$~-]+$/D';

		foreach ( $parts as $part ) {
			$part = trim( $part );

			if ( '' === $part ) {
				continue;
			}

			$tokens = preg_split( '/\s+/', $part );

			if ( empty( $tokens ) || ! preg_match( '/^[a-z][a-z0-9-]*$/iD', $tokens[0] ) ) {
				return '';
			}

			$name = strtolower( $tokens[0] );

			if ( in_array( $name, array( 'report-to', 'report-uri', 'reporting-endpoints' ), true ) ) {
				// Reporting is managed by this plugin's local endpoint.
				return '';
			}
			
			if ( isset( $seen[ $name ] ) ) {
				return '';
			}

			foreach ( array_slice( $tokens, 1 ) as $token ) {
				if ( ! preg_match( $token_pattern, $token ) ) {
					return '';
				}
			}

			$seen[ $name ] = true;
			$normalized_tokens = array( $tokens[0] );
			$seen_tokens = array();

			foreach ( array_slice( $tokens, 1 ) as $token ) {
				if ( isset( $seen_tokens[ $token ] ) ) {
					continue;
				}

				$seen_tokens[ $token ] = true;
				$normalized_tokens[] = $token;
			}

			$directives[] = implode( ' ', $normalized_tokens );
		}

		return implode( '; ', $directives );
	}
}
