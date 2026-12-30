<?php
/**
 * Server-level delivery for static-safe security headers.
 *
 * @package PlayfulSparkle\SecurityHeaders
 */

namespace PlayfulSparkle\SecurityHeaders;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manages a narrowly scoped Apache/LiteSpeed .htaccess block.
 *
 * CSP and Reporting-Endpoints remain PHP-managed. Explicitly enabled static-safe
 * response policies may be written to the server layer; advanced policies are
 * opt-in because server rules can affect admin and static responses too. No file
 * is changed until an administrator explicitly applies server delivery.
 */
final class Server_Delivery {

	const STATE_OPTION  = 'playful_sparkle_security_headers_server_delivery_state';

	const BACKUP_OPTION = 'playful_sparkle_security_headers_server_delivery_backup';

	const MARKER        = 'PLAYFUL_SPARKLE_SECURITY_HEADERS';

	const MAX_FILE_SIZE = 1048576;

	const INTEGRITY_RECHECK_INTERVAL = 300;

	/**
	 * Cache the managed-block integrity result for the current request.
	 *
	 * @var bool|null
	 */
	private static $managed_block_current = null;
	private static $managed_block_current_key = '';
	private static $response_managed_headers = null;
	private static $response_managed_hash = null;

	/**
	 * Build and cache the managed-header snapshot for the current response.
	 *
	 * Callers may pass the already validated Settings::get() snapshot once.
	 * Applying or saving settings invalidates this cache explicitly.
	 *
	 * @param array|null $settings Validated settings snapshot.
	 * @return array<string,mixed>
	 */
	public static function get_response_managed_snapshot( $settings = null ): array {
		if ( null === $settings ) {
			if ( null !== self::$response_managed_headers && null !== self::$response_managed_hash ) {
				return array(
					'headers' => self::$response_managed_headers,
					'settings_hash' => self::$response_managed_hash,
				);
			}
			$settings = Settings::get();
		}

		$headers = self::get_server_managed_headers( $settings );
		$hash = hash( 'sha256', wp_json_encode( $headers ) );
		self::$response_managed_headers = $headers;
		self::$response_managed_hash = $hash;

		return array(
			'headers' => $headers,
			'settings_hash' => $hash,
		);
	}

	/**
	 * Invalidate request-local delivery calculation caches.
	 *
	 * @return void
	 */
	public static function invalidate_response_managed_snapshot(): void {
		self::$response_managed_headers = null;
		self::$response_managed_hash = null;
		self::$managed_block_current = null;
		self::$managed_block_current_key = '';
	}

	/**
	 * Register administrative actions and settings synchronization.
	 *
	 * @return void
	 */
	public static function init(): void {
		if ( is_admin() ) {
			add_action( 'admin_post_playful_sparkle_security_headers_apply_server_delivery', array( __CLASS__, 'apply_action' ) );
			add_action( 'admin_post_playful_sparkle_security_headers_remove_server_delivery', array( __CLASS__, 'remove_action' ) );
			add_action( 'admin_post_playful_sparkle_security_headers_verify_server_delivery', array( __CLASS__, 'verify_action' ) );
		}
		add_action( 'update_option_' . Settings::OPTION_NAME, array( __CLASS__, 'settings_updated' ), 10, 2 );
	}

	/**
	 * Detect the front-facing server family from the current server software.
	 * Nginx takes precedence because an Nginx edge may proxy to Apache behind it.
	 *
	 * @param string $software SERVER_SOFTWARE value.
	 * @return string
	 */
	public static function detect_server( string $software ): string {
		$software = strtolower( $software );

		if ( false !== strpos( $software, 'nginx' ) ) {
			return 'nginx';
		}

		if ( false !== strpos( $software, 'litespeed' ) || false !== strpos( $software, 'openlitespeed' ) ) {
			return 'litespeed';
		}

		if ( false !== strpos( $software, 'apache' ) ) {
			return 'apache';
		}

		if ( false !== strpos( $software, 'microsoft-iis' ) || preg_match( '/\biis\b/', $software ) ) {
			return 'iis';
		}

		return 'unknown';
	}

	/**
	 * Return detected server information for the admin interface.
	 *
	 * @return array<string,string|bool>
	 */
	public static function get_environment(): array {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) && is_string( $_SERVER['SERVER_SOFTWARE'] )
			? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) )
			: '';

		$family   = self::detect_server( $software );

		$labels   = array(
			'apache'    => 'Apache',
			'litespeed' => 'LiteSpeed',
			'nginx'     => 'Nginx',
			'iis'       => 'Microsoft IIS',
			'unknown'   => __( 'Unknown web server', 'playful-sparkle-security-headers' ),
		);

		return array(
			'family'              => $family,
			'label'               => $labels[ $family ],
			'software'            => $software,
			'automatic_supported' => in_array( $family, array( 'apache', 'litespeed' ), true ) && ! is_multisite(),
		);
	}

	/**
	 * Build the enabled header set for server delivery or manual snippets.
	 *
	 * CSP and Reporting-Endpoints remain PHP-managed because they are scoped to
	 * front-end HTML and may require per-response behavior. The automatic
	 * .htaccess writer deliberately keeps X-Frame-Options DENY in PHP because a
	 * site-wide DENY can break WordPress Customizer previews. Manual snippets may
	 * include DENY because the administrator chooses their server scope.
	 *
	 * Optional Permissions-Policy and cross-origin policies are included only
	 * when enabled. Server-level rules apply across the server's response scope,
	 * including documents outside the public front end, so advanced policies
	 * remain opt-in in Settings.
	 *
	 * @param array|null $settings Optional settings snapshot.
	 * @param bool       $for_manual Whether to include values unsuitable for the
	 *                               automatic, site-wide .htaccess block.
	 * @return array<string,string>
	 */
	public static function get_server_managed_headers( $settings = null, bool $for_manual = false ): array {
		$settings = is_array( $settings )
			? array_merge( Settings::defaults(), $settings )
			: Settings::get();
		$headers  = array();

		if ( ! empty( $settings['enable_x_content_type_options'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}

		if ( ! empty( $settings['enable_referrer_policy'] ) ) {
			$value = Settings::sanitize_header_value( $settings['referrer_policy'] ?? '', 128 );

			if ( '' !== $value ) {
				$headers['Referrer-Policy'] = $value;
			}
		}

		if ( ! empty( $settings['enable_x_frame_options'] ) ) {
			$value = isset( $settings['x_frame_options'] ) && is_string( $settings['x_frame_options'] )
				? strtoupper( trim( $settings['x_frame_options'] ) )
				: 'SAMEORIGIN';

			if ( 'SAMEORIGIN' === $value || ( $for_manual && 'DENY' === $value ) ) {
				$headers['X-Frame-Options'] = $value;
			}
		}

		if ( ! empty( $settings['enable_permissions_policy'] ) ) {
			$value = Settings::sanitize_permissions_policy( $settings['permissions_policy'] ?? '' );

			if ( '' !== $value ) {
				$headers['Permissions-Policy'] = $value;
			}
		}

		if ( ! empty( $settings['enable_coop'] ) && isset( $settings['coop'] ) ) {
			$value = Settings::sanitize_header_value( $settings['coop'], 64 );

			if ( in_array( $value, array( 'same-origin', 'same-origin-allow-popups', 'unsafe-none' ), true ) ) {
				$headers['Cross-Origin-Opener-Policy'] = $value;
			}
		}

		if ( ! empty( $settings['enable_corp'] ) && isset( $settings['corp'] ) ) {
			$value = Settings::sanitize_header_value( $settings['corp'], 32 );

			if ( in_array( $value, array( 'same-origin', 'same-site', 'cross-origin' ), true ) ) {
				$headers['Cross-Origin-Resource-Policy'] = $value;
			}
		}

		if ( ! empty( $settings['enable_coep'] ) && isset( $settings['coep'] ) ) {
			$value = Settings::sanitize_header_value( $settings['coep'], 32 );

			if ( in_array( $value, array( 'unsafe-none', 'require-corp', 'credentialless' ), true ) ) {
				$headers['Cross-Origin-Embedder-Policy'] = $value;
			}
		}

		if ( ! empty( $settings['enable_hsts'] ) ) {
			$max_age = isset( $settings['hsts_max_age'] ) ? (int) $settings['hsts_max_age'] : 0;
			$value   = 'max-age=' . max( 0, $max_age );

			if ( $max_age > 0 && ! empty( $settings['hsts_include_subdomains'] ) ) {
				$value .= '; includeSubDomains';
			}

			if ( $max_age > 0 && ! empty( $settings['hsts_preload'] ) ) {
				$value .= '; preload';
			}

			$headers['Strict-Transport-Security'] = $value;
		}

		return $headers;
	}

	/**
	 * Escape a header value for an Apache-compatible quoted directive.
	 *
	 * @param string $value Header value.
	 * @return string
	 */
	public static function escape_apache_value( string $value ): string {
		$value = preg_replace( '/[\r\n]+/', ' ', $value );
		$value = str_replace( '\\', '\\\\', $value );
		$value = str_replace( '"', '\\"', $value );

		return trim( $value );
	}

	/**
	 * Build the stable marker-wrapped .htaccess block.
	 *
	 * The onsuccess unset plus always set pattern handles Apache's distinct
	 * response-header tables and replaces values already emitted by PHP.
	 *
	 * @param array<string,string> $headers Header map.
	 * @return string
	 */
	public static function build_htaccess_block( array $headers ): string {
		$lines   = array();
		$lines[] = '# BEGIN ' . self::MARKER;
		$lines[] = '# Managed by Playful Sparkle Security Headers. Edit settings in WordPress.';
		$lines[] = '<IfModule mod_headers.c>';

		foreach ( $headers as $name => $value ) {
			if ( ! self::is_allowed_server_header( $name ) ) {
				continue;
			}

			$value = Settings::sanitize_header_value( $value, 8192 );

			if ( '' === $value ) {
				continue;
			}

			$lines[] = '    Header onsuccess unset ' . $name;

			if ( 'Strict-Transport-Security' === $name ) {
				// mod_ssl sets the HTTPS environment variable for TLS requests.
				// The env guard prevents HSTS from being emitted on plain HTTP.
				$lines[] = '    Header always set ' . $name . ' "' . self::escape_apache_value( $value ) . '" env=HTTPS';
			} else {
				$lines[] = '    Header always set ' . $name . ' "' . self::escape_apache_value( $value ) . '"';
			}
		}

		$lines[] = '</IfModule>';
		$lines[] = '# END ' . self::MARKER;

		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Remove the plugin-owned block while preserving every unrelated line.
	 *
	 * @param string $contents Original .htaccess contents.
	 * @return array{ok:bool,contents:string,found:bool}
	 */
	public static function strip_managed_block( string $contents ): array {
		$begin = '# BEGIN ' . self::MARKER;
		$end   = '# END ' . self::MARKER;
		$begins = substr_count( $contents, $begin );
		$ends   = substr_count( $contents, $end );

		if ( 0 === $begins && 0 === $ends ) {
			return array(
				'ok'       => true,
				'contents' => $contents,
				'found'    => false,
			);
		}

		if ( 1 !== $begins || 1 !== $ends ) {
			return array(
				'ok'       => false,
				'contents' => $contents,
				'found'    => true,
			);
		}

		$pattern = '/(?:\r?\n)?^' . preg_quote( $begin, '/' ) . '\r?\n.*?^' . preg_quote( $end, '/' ) . '(?:\r?\n|$)/ms';
		$cleaned = preg_replace( $pattern, '', $contents, 1, $count );

		if ( 1 !== $count || ! is_string( $cleaned ) ) {
			return array(
				'ok'       => false,
				'contents' => $contents,
				'found'    => true,
			);
		}

		return array(
			'ok'       => true,
			'contents' => $cleaned,
			'found'    => true,
		);
	}

	/**
	 * Replace an existing managed block or append a new one.
	 *
	 * @param string $contents Existing file contents.
	 * @param string $block New managed block.
	 * @return string|false
	 */
	public static function replace_managed_block( string $contents, string $block ) {
		$stripped = self::strip_managed_block( $contents );

		if ( ! $stripped['ok'] ) {
			return false;
		}

		$cleaned = $stripped['contents'];
		$newline = false !== strpos( $contents, "\r\n" ) ? "\r\n" : "\n";
		$block   = str_replace( "\n", $newline, $block );

		return '' === $cleaned ? $block : $cleaned . $newline . $block;
	}

	/**
	 * Build a conservative Nginx snippet for manual installation.
	 *
	 * @param array|null $settings Settings snapshot.
	 * @return string
	 */
	public static function build_nginx_snippet( $settings = null ): string {
		$headers = self::get_server_managed_headers( $settings, true );
		$lines   = array(
			'# Playful Sparkle Security Headers - merge into the appropriate server/location context.',
			'# Generated from the currently saved plugin settings.',
			'# Advanced policies apply to every response in this context and may affect wp-admin and integrations.',
			'# Review add_header inheritance when merging this with existing location rules.',
		);

		if ( isset( $headers['Strict-Transport-Security'] ) ) {
			$lines[] = '# IMPORTANT: place the HSTS directive only inside the HTTPS/TLS server block (for example, listen 443 ssl).';
		}

		foreach ( $headers as $name => $value ) {
			$value = str_replace( array( '\\', '"', '$' ), array( '\\\\', '\"', '\\$' ), $value );
			$lines[] = 'add_header ' . $name . ' "' . $value . '" always;';
		}

		return implode( "\n", $lines );
	}

	/**
	 * Build an IIS web.config snippet for manual installation.
	 *
	 * @param array|null $settings Settings snapshot.
	 * @return string
	 */
	public static function build_iis_snippet( $settings = null ): string {
		$headers = self::get_server_managed_headers( $settings, true );
		$lines   = array(
			'<!-- Playful Sparkle Security Headers - merge into system.webServer/httpProtocol. -->',
			'<!-- Generated from saved settings. Advanced policies apply to all responses in this IIS site. -->',
			'<!-- If HSTS is present, use this only on an HTTPS-only IIS site/binding; do not emit it on an HTTP binding. -->',
			'<configuration>',
			'  <system.webServer>',
			'    <httpProtocol>',
			'      <customHeaders>',
		);

		foreach ( $headers as $name => $value ) {
			$lines[] = '        <remove name="' . esc_attr( $name ) . '" />';
			$lines[] = '        <add name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" />';
		}

		$lines[] = '      </customHeaders>';
		$lines[] = '    </httpProtocol>';
		$lines[] = '  </system.webServer>';
		$lines[] = '</configuration>';

		return implode( "\n", $lines );
	}

	/**
	 * Return current delivery status and whether settings differ from the block.
	 *
	 * @return array<string,mixed>
	 */
	public static function get_status(): array {
		$environment = self::get_environment();
		$state       = get_option( self::STATE_OPTION, array() );
		$headers     = self::get_server_managed_headers();
		$settings_hash = hash( 'sha256', wp_json_encode( $headers ) );
		$active       = is_array( $state ) && ! empty( $state['active'] );
		$file_current = $active && self::is_managed_block_current( $state );

		return array(
			'environment'    => $environment,
			'active'         => $active,
			'delivery_usable' => $file_current,
			'stale'          => $active && ( ! isset( $state['settings_hash'] ) || ! is_string( $state['settings_hash'] ) || ! hash_equals( $state['settings_hash'], $settings_hash ) ),
			'headers'        => $headers,
			'state'          => is_array( $state ) ? $state : array(),
			'last_verified'  => $active && ! empty( $state['verified_at'] ) ? (int) $state['verified_at'] : 0,
		);
	}

	/**
	 * Determine whether a header is currently owned by the verified server block.
	 *
	 * @param string $name Header name.
	 * @return bool
	 */
	public static function is_header_managed( string $name, $snapshot = null ): bool {
		$state = get_option( self::STATE_OPTION, array() );

		if ( is_array( $state )
			&& ! empty( $state['active'] )
			&& isset( $state['managed_headers'] )
			&& is_array( $state['managed_headers'] )
			&& in_array( $name, $state['managed_headers'], true )
			&& self::is_managed_block_current( $state )
		) {
			$snapshot = is_array( $snapshot )
				? $snapshot
				: self::get_response_managed_snapshot();
			$settings_hash = isset( $snapshot['settings_hash'] ) ? (string) $snapshot['settings_hash'] : '';

			return isset( $state['settings_hash'] )
				&& is_string( $state['settings_hash'] )
				&& hash_equals( $state['settings_hash'], $settings_hash );
		}

		return false;
	}

	/**
	 * Check that the exact plugin-owned block remains in the file that was verified.
	 *
	 * This read-only check is cached for the current PHP request. File integrity is
	 * intentionally separate from settings freshness: an intact but stale block
	 * continues to own its previous header values until an update succeeds, avoiding
	 * conflicting duplicate PHP values. The dashboard reports stale settings. If
	 * the file or block changes, PHP delivery resumes.
	 *
	 * @param array $state Stored delivery state.
	 * @return bool
	 */
	private static function is_managed_block_current( array $state ): bool {
		$key = hash( 'sha256', wp_json_encode( array(
			'state' => $state,
			'abspath' => defined( 'ABSPATH' ) ? wp_normalize_path( ABSPATH ) : '',
			'server_software' => isset( $_SERVER['SERVER_SOFTWARE'] ) && is_string( $_SERVER['SERVER_SOFTWARE'] )
				? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) )
				: '',
		) ) );

		if ( null !== self::$managed_block_current && hash_equals( self::$managed_block_current_key, $key ) ) {
			return self::$managed_block_current;
		}

		self::$managed_block_current = false;
		self::$managed_block_current_key = $key;

		if ( empty( $state['file_path'] ) || empty( $state['managed_block_hash'] ) || empty( $state['server'] ) ) {
			return false;
		}

		if ( ! is_string( $state['file_path'] ) || ! is_string( $state['managed_block_hash'] ) || ! is_string( $state['path_hash'] ?? null ) || ! is_string( $state['installation_path_hash'] ?? null ) || ! is_string( $state['home_option_hash'] ?? null ) || ! is_string( $state['server'] ) ) {
			return false;
		}

		$environment = self::get_environment();

		if ( $environment['family'] !== $state['server'] || ! defined( 'ABSPATH' ) ) {
			return false;
		}

		// File integrity and settings freshness are separate checks. If a settings
		// update cannot be written/verified, the old verified block may still be
		// active. Keep PHP from emitting a conflicting second value for a header
		// that the intact block already owns; get_status() reports the stale
		// settings hash and the admin UI asks the administrator to retry the update.
		// If the block itself changes or disappears, this method returns false and
		// PHP fallback resumes.

		// Lightweight identity checks detect a moved installation without loading
		// wp-admin/includes/file.php on normal front-end requests. Use the raw
		// stored home option so URL filters (for example language plugins) cannot
		// make the check vary between front-end requests.
		$installation_hash = hash( 'sha256', wp_normalize_path( ABSPATH ) );
		$home_option       = get_option( 'home', '' );
		$home_option_hash  = is_string( $home_option ) ? hash( 'sha256', $home_option ) : '';

		if ( ! hash_equals( $state['installation_path_hash'], $installation_hash ) || '' === $home_option_hash || ! hash_equals( $state['home_option_hash'], $home_option_hash ) ) {
			return false;
		}

		$path = wp_normalize_path( $state['file_path'] );

		if ( '.htaccess' !== basename( $path ) ) {
			return false;
		}

		if ( ! hash_equals( hash( 'sha256', $path ), (string) $state['path_hash'] ) ) {
			return false;
		}

		$metadata = self::get_file_metadata( $path );

		if ( false === $metadata || ! is_file( $path ) || ! is_readable( $path ) ) {
			return false;
		}

		if ( $metadata['size'] > self::MAX_FILE_SIZE ) {
			return false;
		}

		$cached_metadata = isset( $state['file_metadata'] ) && is_array( $state['file_metadata'] )
			? $state['file_metadata']
			: array();
		$metadata_matches = self::file_metadata_matches( $metadata, $cached_metadata );
		$checked_at       = isset( $state['integrity_checked_at'] ) ? (int) $state['integrity_checked_at'] : 0;
		$recheck_due      = 0 === $checked_at || ( time() - $checked_at ) >= self::INTEGRITY_RECHECK_INTERVAL;

		if ( $metadata_matches && ! $recheck_due ) {
			self::$managed_block_current = true;
			return true;
		}

		$contents = file_get_contents( $path );

		if ( ! is_string( $contents ) ) {
			return false;
		}

		$block = self::extract_managed_block( $contents );

		if ( false === $block ) {
			return false;
		}

		if ( ! hash_equals( (string) $state['managed_block_hash'], hash( 'sha256', $block ) ) ) {
			return false;
		}

		$metadata_after = self::get_file_metadata( $path );

		if ( false === $metadata_after || ! self::file_metadata_matches( $metadata, $metadata_after ) ) {
			return false;
		}

		$state['file_metadata']       = $metadata_after;
		$state['integrity_checked_at'] = time();
		update_option( self::STATE_OPTION, $state, false );

		self::$managed_block_current = true;
		return true;
	}

	/**
	 * Read the lightweight stat fields used to detect .htaccess changes.
	 *
	 * @param string $path Absolute .htaccess path.
	 * @return array<string,int>|false
	 */
	private static function get_file_metadata( string $path ) {
		clearstatcache( true, $path );

		$stat = @stat( $path );

		if ( ! is_array( $stat ) || ! isset( $stat['size'], $stat['mtime'], $stat['ctime'] ) ) {
			return false;
		}

		return array(
			'size'  => (int) $stat['size'],
			'mtime' => (int) $stat['mtime'],
			'ctime' => (int) $stat['ctime'],
			'inode' => isset( $stat['ino'] ) ? (int) $stat['ino'] : 0,
		);
	}

	/**
	 * Compare cached and current file metadata without changing file contents.
	 *
	 * @param array<string,int> $metadata Current metadata.
	 * @param array<string,mixed>|array<string,int> $cached Cached metadata.
	 * @return bool
	 */
	private static function file_metadata_matches( array $metadata, array $cached ): bool {
		foreach ( array( 'size', 'mtime', 'ctime', 'inode' ) as $key ) {
			if ( ! isset( $cached[ $key ] ) || (int) $cached[ $key ] !== $metadata[ $key ] ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Extract exactly one complete managed block from a file.
	 *
	 * @param string $contents File contents.
	 * @return string|false
	 */
	private static function extract_managed_block( string $contents ) {
		$begin = '# BEGIN ' . self::MARKER;
		$end   = '# END ' . self::MARKER;

		if ( 1 !== substr_count( $contents, $begin ) || 1 !== substr_count( $contents, $end ) ) {
			return false;
		}

		$pattern = '/^' . preg_quote( $begin, '/' ) . '\r?\n.*?^' . preg_quote( $end, '/' ) . '(?:\r?\n|$)/ms';

		if ( ! preg_match( $pattern, $contents, $matches ) || empty( $matches[0] ) ) {
			return false;
		}

		return $matches[0];
	}

	/**
	 * Resolve safe contents for removal, restoring the original snapshot only
	 * when no unrelated file changes have been made since the backup was taken.
	 *
	 * @param string $current Current file contents.
	 * @param array  $stripped Result from strip_managed_block().
	 * @param mixed  $backup Stored first-apply backup.
	 * @param string $path File path.
	 * @return string
	 */
	public static function get_safe_removal_contents( string $current, array $stripped, $backup, string $path ): string {
		if ( empty( $stripped['ok'] ) || empty( $stripped['found'] ) || ! is_array( $backup ) || ! isset( $backup['contents'], $backup['path_hash'] ) || ! is_string( $backup['contents'] ) ) {
			return $stripped['contents'] ?? $current;
		}

		$expected_path_hash = hash( 'sha256', $path );

		if ( ! hash_equals( $expected_path_hash, (string) $backup['path_hash'] ) ) {
			return $stripped['contents'];
		}

		// Restore the exact original bytes only if everything outside our block
		// still matches the first-apply snapshot. Otherwise preserve current edits.
		if ( hash_equals( hash( 'sha256', $backup['contents'] ), hash( 'sha256', (string) $stripped['contents'] ) ) ) {
			return $backup['contents'];
		}

		return $stripped['contents'];
	}

	/**
	 * Apply or refresh server-level headers after explicit administrator approval.
	 *
	 * @return true|\WP_Error
	 */
	public static function apply() {
		$environment = self::get_environment();
		if ( empty( $environment['automatic_supported'] ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_server_unsupported', __( 'Automatic .htaccess delivery is available only on detected Apache or LiteSpeed single-site installations. Use the generated Nginx/IIS instructions where applicable.', 'playful-sparkle-security-headers' ) );
		}

		$headers = self::get_server_managed_headers();

		if ( empty( $headers ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_no_server_headers', __( 'Enable at least one server-managed header in Settings before applying server-level delivery.', 'playful-sparkle-security-headers' ) );
		}

		$path = self::get_htaccess_path();

		if ( is_wp_error( $path ) ) {
			return $path;
		}

		$state  = get_option( self::STATE_OPTION, array() );
		$backup = get_option( self::BACKUP_OPTION, false );
		$path_hash = hash( 'sha256', $path );

		if ( is_array( $state ) && ! empty( $state['path_hash'] ) && ( ! is_string( $state['path_hash'] ) || ! hash_equals( $state['path_hash'], $path_hash ) ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_path_changed', __( 'The website root path has changed since server delivery was installed. Automatic updates were stopped to avoid modifying a different .htaccess file. Review the previous installation path and remove its managed block manually if it still exists.', 'playful-sparkle-security-headers' ) );
		}

		if ( is_array( $backup ) && ! empty( $backup['path_hash'] ) && ( ! is_string( $backup['path_hash'] ) || ! hash_equals( $backup['path_hash'], $path_hash ) ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_backup_path_changed', __( 'The stored .htaccess backup belongs to a different website root. Automatic updates were stopped so the original backup is not applied to the wrong file. Resolve the previous installation manually before retrying.', 'playful-sparkle-security-headers' ) );
		}

		$filesystem = self::get_filesystem( $path );

		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}

		$current = $filesystem->get_contents( $path );

		if ( ! is_string( $current ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_read_failed', __( 'The root .htaccess file could not be read. No changes were made.', 'playful-sparkle-security-headers' ) );
		}

		if ( strlen( $current ) > self::MAX_FILE_SIZE ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_too_large', __( 'The .htaccess file is larger than 1 MB. Automatic editing was stopped to avoid unsafe file handling.', 'playful-sparkle-security-headers' ) );
		}

		$block   = self::build_htaccess_block( $headers );
		$updated = self::replace_managed_block( $current, $block );

		if ( false === $updated ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_markers_invalid', __( 'The existing Playful Sparkle marker block is incomplete or duplicated. No changes were made. Inspect the .htaccess file manually before retrying.', 'playful-sparkle-security-headers' ) );
		}

		$existing_backup = $backup;

		if ( false === $existing_backup ) {
			update_option(
				self::BACKUP_OPTION,
				array(
					'contents'   => $current,
					'created_at' => time(),
					'path_hash'  => $path_hash,
				),
				false
			);
		}

		if ( ! self::write_file( $filesystem, $path, $updated ) ) {
			self::invalidate_response_managed_snapshot();
			$after_write = $filesystem->get_contents( $path );
			$unchanged   = is_string( $after_write ) && hash_equals( hash( 'sha256', $current ), hash( 'sha256', $after_write ) );

			if ( $unchanged && false === $existing_backup ) {
				delete_option( self::BACKUP_OPTION );
			}

			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_write_failed', __( 'WordPress could not write and verify the .htaccess file. The original backup has been retained if the file may have changed; inspect the file before retrying.', 'playful-sparkle-security-headers' ) );
		}

		$verification = self::verify_headers( $headers );
		if ( is_wp_error( $verification ) ) {
			// Roll back only if the file still contains exactly the version we wrote.
			$after_write = $filesystem->get_contents( $path );
			$rollback_ok = false;

			if ( is_string( $after_write ) && hash_equals( hash( 'sha256', $updated ), hash( 'sha256', $after_write ) ) ) {
				$rollback_ok = self::write_file( $filesystem, $path, $current );

				if ( $rollback_ok && false === $existing_backup ) {
					delete_option( self::BACKUP_OPTION );
				}
			}

			self::invalidate_response_managed_snapshot();

			return new \WP_Error(
				'playful_sparkle_security_headers_server_verification_failed',
				sprintf(
					/* translators: 1: verification error, 2: rollback status. */
					__( 'The server configuration could not be verified. %1$s. %2$s PHP delivery remains enabled for headers not already managed by a previously verified block.', 'playful-sparkle-security-headers' ),
					$verification->get_error_message(),
					$rollback_ok ? __( 'The previous file contents were restored.', 'playful-sparkle-security-headers' ) : __( 'Automatic rollback could not be confirmed. The backup has been retained for manual recovery.', 'playful-sparkle-security-headers' )
				)
			);
		}

		$managed_block = self::extract_managed_block( $updated );

		if ( false === $managed_block ) {
			return new \WP_Error( 'playful_sparkle_security_headers_managed_block_hash_failed', __( 'The managed server block could not be extracted for integrity tracking. PHP delivery remains enabled.', 'playful-sparkle-security-headers' ) );
		}

		self::invalidate_response_managed_snapshot();
		$file_metadata = self::get_file_metadata( $path );

		update_option(
			self::STATE_OPTION,
			array(
				'active'          => true,
				'server'          => $environment['family'],
				'managed_headers' => array_keys( $headers ),
				'settings_hash'      => hash( 'sha256', wp_json_encode( $headers ) ),
				'managed_block_hash' => hash( 'sha256', $managed_block ),
				'file_path'              => $path,
				'installation_path_hash' => hash( 'sha256', wp_normalize_path( ABSPATH ) ),
				'home_option_hash'       => hash( 'sha256', (string) get_option( 'home', '' ) ),
				'verified_at'            => time(),
				'path_hash'              => $path_hash,
				'file_metadata'          => false === $file_metadata ? array() : $file_metadata,
				'integrity_checked_at'   => time(),
				'last_error'         => '',
			),
			false
		);

		return true;
	}

	/**
	 * Verify the currently configured server headers without changing files.
	 *
	 * @return true|\WP_Error
	 */
	public static function verify() {
		$headers = self::get_server_managed_headers();

		if ( empty( $headers ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_no_server_headers', __( 'No server-managed headers are currently enabled.', 'playful-sparkle-security-headers' ) );
		}

		$result = self::verify_headers( $headers );

		if ( ! is_wp_error( $result ) ) {
			$state = get_option( self::STATE_OPTION, array() );

			if ( is_array( $state ) && ! empty( $state['active'] ) ) {
				$state['verified_at'] = time();
				$state['last_error']  = '';

				update_option( self::STATE_OPTION, $state, false );
				self::invalidate_response_managed_snapshot();
				self::is_managed_block_current( get_option( self::STATE_OPTION, array() ) );
			}
		}

		return $result;
	}

	/**
	 * Remove only the plugin-owned .htaccess block.
	 *
	 * @return true|\WP_Error
	 */
	public static function remove() {
		$state  = get_option( self::STATE_OPTION, array() );
		$backup = get_option( self::BACKUP_OPTION, false );

		if ( ( ! is_array( $state ) || empty( $state['active'] ) ) && false === $backup ) {
			return true;
		}

		$path = self::get_htaccess_path();

		if ( is_wp_error( $path ) ) {
			return $path;
		}

		$path_hash = hash( 'sha256', $path );

		if ( is_array( $state ) && ! empty( $state['path_hash'] ) && ( ! is_string( $state['path_hash'] ) || ! hash_equals( $state['path_hash'], $path_hash ) ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_path_changed', __( 'The website root path has changed since server delivery was installed. The plugin did not modify the new .htaccess file. Review the previous installation path and remove its managed block manually if it still exists.', 'playful-sparkle-security-headers' ) );
		}

		if ( is_array( $backup ) && ! empty( $backup['path_hash'] ) && ( ! is_string( $backup['path_hash'] ) || ! hash_equals( $backup['path_hash'], $path_hash ) ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_backup_path_changed', __( 'The stored .htaccess backup belongs to a different website root. The plugin left the current file untouched. Resolve the previous installation manually before retrying.', 'playful-sparkle-security-headers' ) );
		}

		$filesystem = self::get_filesystem( $path );

		if ( is_wp_error( $filesystem ) ) {
			return $filesystem;
		}

		if ( ! $filesystem->exists( $path ) ) {
			delete_option( self::STATE_OPTION );
			delete_option( self::BACKUP_OPTION );
			self::invalidate_response_managed_snapshot();
			return true;
		}

		$current = $filesystem->get_contents( $path );

		if ( ! is_string( $current ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_read_failed', __( 'The .htaccess file could not be read. No changes were made.', 'playful-sparkle-security-headers' ) );
		}

		$stripped = self::strip_managed_block( $current );

		if ( ! $stripped['ok'] ) {
			return new \WP_Error( 'playful_sparkle_security_headers_htaccess_markers_invalid', __( 'The Playful Sparkle marker block is incomplete or duplicated. The file was left untouched.', 'playful-sparkle-security-headers' ) );
		}

		if ( $stripped['found'] ) {
			$removal_contents = self::get_safe_removal_contents( $current, $stripped, $backup, $path );

			if ( ! self::write_file( $filesystem, $path, $removal_contents ) ) {
				return new \WP_Error( 'playful_sparkle_security_headers_htaccess_remove_failed', __( 'The managed block could not be removed and verified. The backup has been retained for manual recovery.', 'playful-sparkle-security-headers' ) );
			}
		}

		delete_option( self::STATE_OPTION );
		delete_option( self::BACKUP_OPTION );

		self::invalidate_response_managed_snapshot();

		return true;
	}

	/**
	 * Try to clean up the managed block during plugin deactivation.
	 *
	 * @return void
	 */
	public static function deactivate(): void {
		$state  = get_option( self::STATE_OPTION, array() );
		$backup = get_option( self::BACKUP_OPTION, false );

		if ( ( ! is_array( $state ) || empty( $state['active'] ) ) && false === $backup ) {
			return;
		}

		$result = self::remove();

		if ( is_wp_error( $result ) ) {
			$state = get_option( self::STATE_OPTION, array() );

			if ( ! is_array( $state ) ) {
				$state = array();
			}

			$state['cleanup_pending'] = true;
			$state['last_error']      = $result->get_error_message();

			update_option( self::STATE_OPTION, $state, false );
		}
	}

	/**
	 * Refresh the managed block after the administrator has saved header settings.
	 *
	 * @param mixed $old_value Previous settings.
	 * @param mixed $new_value Updated settings.
	 * @return void
	 */
	public static function settings_updated( $old_value, $new_value ): void {
		self::invalidate_response_managed_snapshot();
		$old_headers = self::get_server_managed_headers( is_array( $old_value ) ? $old_value : array() );
		$new_headers = self::get_server_managed_headers( is_array( $new_value ) ? $new_value : array() );

		// Do not rewrite .htaccess when only CSP, email or other non-server
		// settings changed. The manual snippets are rendered from the current
		// saved settings whenever the Delivery page is loaded.
		if ( $old_headers === $new_headers ) {
			return;
		}

		$state = get_option( self::STATE_OPTION, array() );

		if ( ! is_array( $state ) || empty( $state['active'] ) ) {
			return;
		}

		if ( empty( self::get_server_managed_headers() ) ) {
			$result = self::remove();

			if ( is_wp_error( $result ) ) {
				$state['last_error'] = $result->get_error_message();

				update_option( self::STATE_OPTION, $state, false );

				set_transient( 'playful_sparkle_security_headers_delivery_notice', array( 'type' => 'error', 'message' => $result->get_error_message() ), 5 * MINUTE_IN_SECONDS );
			} else {
				set_transient( 'playful_sparkle_security_headers_delivery_notice', array( 'type' => 'success', 'message' => __( 'Server-level rules were removed because all server-managed headers are now disabled.', 'playful-sparkle-security-headers' ) ), 5 * MINUTE_IN_SECONDS );
			}

			return;
		}

		$result = self::apply();

		if ( is_wp_error( $result ) ) {
			$state['last_error'] = $result->get_error_message();
			$state['cleanup_pending'] = true;

			$cleanup = self::remove();

			if ( is_wp_error( $cleanup ) ) {
				$state['cleanup_pending'] = true;
				$state['last_error'] = $result->get_error_message() . ' ' . $cleanup->get_error_message();
				update_option( self::STATE_OPTION, $state, false );
			}

			set_transient( 'playful_sparkle_security_headers_delivery_notice', array( 'type' => 'error', 'message' => $result->get_error_message() ), 5 * MINUTE_IN_SECONDS );

			return;
		}

		set_transient(
			'playful_sparkle_security_headers_delivery_notice',
			array(
				'type'    => 'success',
				'message' => __( 'The server-level header rules were updated and verified after saving your settings.', 'playful-sparkle-security-headers' ),
			),
			5 * MINUTE_IN_SECONDS
		);
	}

	/**
	 * Handle the explicit apply/update action.
	 *
	 * @return void
	 */
	public static function apply_action(): void {
		self::check_admin_action( 'playful_sparkle_security_headers_apply_server_delivery' );

		$result = self::apply();

		$redirect = add_query_arg(
			'playful-sparkle-security-headers-delivery',
			is_wp_error( $result ) ? rawurlencode( 'failed' ) : rawurlencode( 'applied' ),
			admin_url( 'options-general.php?page=playful-sparkle-security-headers&tab=delivery' )
		);

		if ( is_wp_error( $result ) ) {
			set_transient( 'playful_sparkle_security_headers_delivery_action_error', $result->get_error_message(), 5 * MINUTE_IN_SECONDS );
		}

		$redirect = add_query_arg( 'playful_sparkle_security_headers_notice_nonce', wp_create_nonce( 'playful_sparkle_security_headers_admin_notice' ), $redirect );

		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Handle the explicit removal action.
	 *
	 * @return void
	 */
	public static function remove_action(): void {
		self::check_admin_action( 'playful_sparkle_security_headers_remove_server_delivery' );

		$result = self::remove();

		$redirect = add_query_arg(
			'playful-sparkle-security-headers-delivery',
			is_wp_error( $result ) ? rawurlencode( 'failed' ) : rawurlencode( 'removed' ),
			admin_url( 'options-general.php?page=playful-sparkle-security-headers&tab=delivery' )
		);

		if ( is_wp_error( $result ) ) {
			set_transient( 'playful_sparkle_security_headers_delivery_action_error', $result->get_error_message(), 5 * MINUTE_IN_SECONDS );
		}

		$redirect = add_query_arg( 'playful_sparkle_security_headers_notice_nonce', wp_create_nonce( 'playful_sparkle_security_headers_admin_notice' ), $redirect );

		wp_safe_redirect( $redirect );

		exit;
	}

	/**
	 * Handle the explicit verification action.
	 *
	 * @return void
	 */
	public static function verify_action(): void {
		self::check_admin_action( 'playful_sparkle_security_headers_verify_server_delivery' );

		$result = self::verify();

		$redirect = add_query_arg(
			'playful-sparkle-security-headers-delivery',
			is_wp_error( $result ) ? rawurlencode( 'failed' ) : rawurlencode( 'verified' ),
			admin_url( 'options-general.php?page=playful-sparkle-security-headers&tab=delivery' )
		);

		if ( is_wp_error( $result ) ) {
			set_transient( 'playful_sparkle_security_headers_delivery_action_error', $result->get_error_message(), 5 * MINUTE_IN_SECONDS );
		}

		$redirect = add_query_arg( 'playful_sparkle_security_headers_notice_nonce', wp_create_nonce( 'playful_sparkle_security_headers_admin_notice' ), $redirect );

		wp_safe_redirect( $redirect );

		exit;
	}

	/**
	 * Confirm that a verification target has the configured WordPress site origin.
	 *
	 * The WordPress includes_url() filter can point assets at a CDN or another
	 * host. Do not send an administrative loopback verification request there.
	 * Origin comparison includes scheme, hostname and effective port.
	 *
	 * @param string $candidate_url URL returned by includes_url().
	 * @param string $site_url      Configured WordPress site URL.
	 * @return bool
	 */
	private static function is_same_origin( string $candidate_url, string $site_url ): bool {
		$candidate = wp_parse_url( $candidate_url );
		$site      = wp_parse_url( $site_url );

		if ( ! is_array( $candidate ) || ! is_array( $site ) ) {
			return false;
		}

		if (
			! isset( $candidate['scheme'], $candidate['host'], $site['scheme'], $site['host'] ) ||
			isset( $candidate['user'] ) ||
			isset( $candidate['pass'] ) ||
			isset( $candidate['fragment'] ) ||
			isset( $site['user'] ) ||
			isset( $site['pass'] )
		) {
			return false;
		}

		$candidate_scheme = strtolower( $candidate['scheme'] );
		$site_scheme      = strtolower( $site['scheme'] );

		if ( ! in_array( $candidate_scheme, array( 'http', 'https' ), true ) || $candidate_scheme !== $site_scheme ) {
			return false;
		}

		$candidate_port = isset( $candidate['port'] )
			? (int) $candidate['port']
			: ( 'https' === $candidate_scheme ? 443 : 80 );
		$site_port      = isset( $site['port'] )
			? (int) $site['port']
			: ( 'https' === $site_scheme ? 443 : 80 );

		return strtolower( $candidate['host'] ) === strtolower( $site['host'] ) && $candidate_port === $site_port;
	}

	/**
	 * Verify all expected server headers on a cache-busted static WordPress asset.
	 *
	 * @param array<string,string> $expected Expected headers.
	 * @return true|\WP_Error
	 */
	private static function verify_headers( array $expected ) {
		if ( ! function_exists( 'wp_remote_get' ) || ! function_exists( 'includes_url' ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_probe_unavailable', __( 'WordPress HTTP functions are unavailable.', 'playful-sparkle-security-headers' ) );
		}

		$url       = add_query_arg( 'playful_sparkle_security_headers_verify', (string) time() . '-' . (string) wp_rand( 100000, 999999 ), includes_url( 'js/jquery/jquery.min.js' ) );
		$site_url = get_option( 'siteurl', '' );

		if ( ! is_string( $site_url ) || ! self::is_same_origin( $url, $site_url ) ) {
			return new \WP_Error(
				'playful_sparkle_security_headers_probe_cross_origin',
				__( 'The static asset verification URL does not use the configured WordPress site origin. To prevent third-party requests, the verification request was not sent.', 'playful-sparkle-security-headers' )
			);
		}

		$url_parts = wp_parse_url( $url );

		if ( ! is_array( $url_parts ) || ! isset( $url_parts['scheme'] ) || 'https' !== strtolower( $url_parts['scheme'] ) ) {
			// The Apache block emits HSTS only when mod_ssl sets env=HTTPS.
			// Do not expect it from an HTTP probe; all other configured headers
			// must still pass verification.
			unset( $expected['Strict-Transport-Security'] );
		}

		if ( empty( $expected ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_probe_no_verifiable_headers', __( 'No enabled server header can be verified over the current connection. Open WordPress administration over HTTPS to verify HSTS, or enable another server-managed header.', 'playful-sparkle-security-headers' ) );
		}

		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'headers'             => array(
					'Cache-Control' => 'no-cache, no-store, max-age=0',
					'Pragma'        => 'no-cache',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return new \WP_Error(
				'playful_sparkle_security_headers_probe_request_failed',
				sprintf(
					/* translators: %s: WordPress HTTP error. */
					__( 'The loopback verification request failed: %s', 'playful-sparkle-security-headers' ),
					$response->get_error_message()
				)
			);
		}

		$status = wp_remote_retrieve_response_code( $response );

		if ( $status < 200 || $status >= 400 ) {
			return new \WP_Error(
				'playful_sparkle_security_headers_probe_bad_status',
				sprintf(
					/* translators: %d: HTTP response status code returned by the verification request. */
					__( 'The static asset verification request returned HTTP %d.', 'playful-sparkle-security-headers' ),
					$status
				)
			);
		}

		foreach ( $expected as $name => $value ) {
			$observed = wp_remote_retrieve_header( $response, $name );

			if ( is_array( $observed ) ) {
				if ( 1 !== count( $observed ) ) {
					return new \WP_Error(
						'playful_sparkle_security_headers_probe_duplicate_header',
						sprintf(
							/* translators: %s: HTTP response header name. */
							__( 'The server returned more than one %s header. Server-level delivery was not enabled.', 'playful-sparkle-security-headers' ),
							$name
						)
					);
				}

				$observed = reset( $observed );
			}

			if ( ! is_string( $observed ) || trim( $observed ) !== $value ) {
				return new \WP_Error(
					'playful_sparkle_security_headers_probe_header_mismatch',
					sprintf(
						/* translators: 1: header name, 2: observed value. */
					__( 'The static asset response did not contain the expected %1$s value. Observed: %2$s. The server configuration was not accepted.', 'playful-sparkle-security-headers' ),
					$name,
					is_scalar( $observed ) ? (string) $observed : __( '(not present)', 'playful-sparkle-security-headers' )
					)
				);
			}
		}

		return true;
	}

	/**
	 * Resolve the site's root .htaccess path.
	 *
	 * @return string|\WP_Error
	 */
	private static function get_htaccess_path() {
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}

		if ( ! function_exists( 'get_home_path' ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_home_path_unavailable', __( 'WordPress could not determine the website root directory.', 'playful-sparkle-security-headers' ) );
		}

		$root = trailingslashit( get_home_path() );

		return wp_normalize_path( $root . '.htaccess' );
	}

	/**
	 * Initialize the WordPress Filesystem API using direct access only.
	 *
	 * FTP/SSH credential forms are intentionally not triggered from an admin-post
	 * action. Sites without direct access can use the generated manual snippet.
	 *
	 * @param string $path Target file path.
	 * @return object|\WP_Error
	 */
	private static function get_filesystem( string $path ) {
		if ( ! function_exists( 'get_filesystem_method' ) || ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}

		if ( ! function_exists( 'get_filesystem_method' ) || 'direct' !== get_filesystem_method( array(), dirname( $path ) ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_filesystem_credentials_required', __( 'WordPress does not have direct filesystem access to the site root. For safety, automatic editing was not attempted. Use the generated manual server configuration or configure WordPress filesystem access first.', 'playful-sparkle-security-headers' ) );
		}

		if ( ! WP_Filesystem() ) {
			return new \WP_Error( 'playful_sparkle_security_headers_filesystem_unavailable', __( 'The WordPress Filesystem API could not be initialized. No file was changed.', 'playful-sparkle-security-headers' ) );
		}

		global $wp_filesystem;

		if ( ! is_object( $wp_filesystem ) || ! method_exists( $wp_filesystem, 'get_contents' ) || ! method_exists( $wp_filesystem, 'put_contents' ) ) {
			return new \WP_Error( 'playful_sparkle_security_headers_filesystem_incomplete', __( 'The active WordPress filesystem transport does not support the required operations.', 'playful-sparkle-security-headers' ) );
		}

		return $wp_filesystem;
	}

	/**
	 * Write and read back a file using the initialized WordPress Filesystem API.
	 *
	 * @param object $filesystem Filesystem instance.
	 * @param string $path File path.
	 * @param string $contents File contents.
	 * @return bool
	 */
	private static function write_file( $filesystem, string $path, string $contents ): bool {
		$permissions = method_exists( $filesystem, 'getchmod' ) ? $filesystem->getchmod( $path ) : false;

		if ( false === $permissions || '' === $permissions ) {
			$permissions = defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644;
		}

		if ( ! $filesystem->put_contents( $path, $contents, $permissions ) ) {
			return false;
		}

		$written = $filesystem->get_contents( $path );

		return is_string( $written ) && hash_equals( hash( 'sha256', $contents ), hash( 'sha256', $written ) );
	}

	/**
	 * Check whether a header may be managed by this class.
	 *
	 * @param string $name Header name.
	 * @return bool
	 */
	private static function is_allowed_server_header( string $name ): bool {
		return in_array(
			$name,
			array(
				'X-Content-Type-Options',
				'Referrer-Policy',
				'X-Frame-Options',
				'Permissions-Policy',
				'Cross-Origin-Opener-Policy',
				'Cross-Origin-Resource-Policy',
				'Cross-Origin-Embedder-Policy',
				'Strict-Transport-Security',
			),
			true
		);
	}

	/**
	 * Check capability and nonce for a server-delivery admin action.
	 *
	 * @param string $action Action and nonce name.
	 * @return void
	 */
	private static function check_admin_action( string $action ): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to change server delivery settings.', 'playful-sparkle-security-headers' ) );
		}

		check_admin_referer( $action );
	}
}
