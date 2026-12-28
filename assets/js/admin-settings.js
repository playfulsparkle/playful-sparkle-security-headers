( function () {
	'use strict';

	/**
	 * Keep simple Permissions-Policy feature buttons synchronized with the
	 * editable policy field. Custom allowlists are never overwritten by a toggle.
	 * All explanatory text is rendered and translated in PHP, not JavaScript.
	 */
	function initPermissionsPolicyControls() {
		const policyField = document.getElementById(
			'playful-sparkle-security-headers-permissions-policy'
		);
		const featureToggles = document.querySelectorAll(
			'[data-playful-sparkle-security-headers-permission-feature]'
		);

		if ( ! policyField || ! featureToggles.length ) {
			return;
		}

		function parseDirectives() {
			return policyField.value
				.split( ',' )
				.map( ( raw ) => {
					const trimmed = raw.trim();
					const match = trimmed.match(
						/^([a-z][a-z0-9-]*)\s*=\s*\((.*)\)$/i
					);

					return {
						raw: trimmed,
						feature: match ? match[ 1 ].toLowerCase() : null,
						allowlist: match ? match[ 2 ].trim() : null,
					};
				} )
				.filter( ( directive ) => directive.raw !== '' );
		}

		function updateToggleStates() {
			const directives = parseDirectives();

			featureToggles.forEach( ( toggle ) => {
				const feature =
					toggle.dataset
						.playfulSparkleSecurityHeadersPermissionFeature;
				const directive = directives.find(
					( item ) => item.feature === feature
				);
				const label = toggle.dataset.label || feature;

				if ( directive && directive.allowlist !== '' ) {
					toggle.checked = false;
					toggle.disabled = true;
					toggle.setAttribute( 'aria-pressed', 'false' );
					toggle.setAttribute(
						'aria-label',
						toggle.dataset.customLabel || label
					);
					toggle.className = toggle.className.replace(
						/ active/g,
						''
					);
					return;
				}

				toggle.disabled = false;
				toggle.checked = Boolean( directive );
				toggle.setAttribute(
					'aria-pressed',
					toggle.checked ? 'true' : 'false'
				);
				toggle.setAttribute(
					'aria-label',
					toggle.checked
						? toggle.dataset.blockedLabel || label
						: label
				);
				toggle.className = toggle.checked
					? toggle.className.replace( / active/g, '' ) + ' active'
					: toggle.className.replace( / active/g, '' );
			} );
		}

		featureToggles.forEach( ( toggle ) => {
			toggle.addEventListener( 'click', () => {
				if ( toggle.disabled ) {
					return;
				}

				const feature =
					toggle.dataset
						.playfulSparkleSecurityHeadersPermissionFeature;
				const directives = parseDirectives().filter(
					( item ) => item.feature !== feature
				);
				const isBlocked =
					toggle.getAttribute( 'aria-pressed' ) === 'true';

				// Preserve all other known, custom and unrecognized directives.
				if ( ! isBlocked ) {
					directives.push( {
						raw: feature + '=()',
						feature,
						allowlist: '',
					} );
				}

				policyField.value = directives
					.map( ( item ) => item.raw )
					.filter( Boolean )
					.join( ', ' );

				updateToggleStates();
			} );
		} );

		policyField.addEventListener( 'input', updateToggleStates );
		updateToggleStates();
	}

	/**
	 * Apply a CSP starter policy. Presets always switch to Report-Only so the
	 * administrator can review violations before considering enforcement.
	 */
	function initCspPresets() {
		const presetSelect = document.getElementById(
			'playful-sparkle-security-headers-csp-preset'
		);
		const applyButton = document.getElementById(
			'playful-sparkle-security-headers-apply-csp-preset'
		);
		const policyField = document.getElementById(
			'playful-sparkle-security-headers-csp-policy'
		);
		const modeSelect = document.getElementById(
			'playful-sparkle-security-headers-csp-mode'
		);

		if (
			! presetSelect ||
			! applyButton ||
			! policyField ||
			! modeSelect
		) {
			return;
		}

		const enforceConfirmation = document.getElementById(
			'playful-sparkle-security-headers-csp-enforce-confirm'
		);

		const presets = {
			safe: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'",
			optimal:
				"default-src 'self' https:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'; upgrade-insecure-requests",
		};

		applyButton.addEventListener( 'click', () => {
			const selectedPreset = presetSelect.value;

			if ( 'reset' === selectedPreset ) {
				policyField.value = '';
				modeSelect.value = 'off';
			} else if (
				Object.prototype.hasOwnProperty.call( presets, selectedPreset )
			) {
				policyField.value = presets[ selectedPreset ];
				modeSelect.value = 'report-only';
			} else {
				return;
			}

			if ( enforceConfirmation ) {
				enforceConfirmation.checked = false;
			}

			policyField.focus();
		} );
	}

	document.addEventListener( 'DOMContentLoaded', function () {
		initPermissionsPolicyControls();
		initCspPresets();
	} );
} )();
