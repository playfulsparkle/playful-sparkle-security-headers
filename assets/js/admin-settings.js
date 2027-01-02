/**
 * Admin settings controls and on-demand AJAX diagnostics.
 *
 * The script consumes data localized by WordPress and updates only the
 * controls present on the current plugin administration tab.
 * Listeners remain registered for the lifetime of the page.
 *
 * @file
 */
( function () {
	'use strict';

	/**
	 * Keep simple Permissions-Policy feature buttons synchronized with the
	 * editable policy field. Custom allowlists are never overwritten by a toggle.
	 * All explanatory text is rendered and translated in PHP, not JavaScript.
	 *
	 * @return {void} Initializes controls when the required form fields exist.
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

		/**
		 * Parse comma-separated policy text into normalized directive records.
		 *
		 * Each record preserves its trimmed raw text; unrecognized directives
		 * have null feature and allowlist values.
		 *
		 * @return {Array<{raw:string, feature:string|null, allowlist:string|null}>}
		 * Policy directives in their original comma-separated field order.
		 */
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

		/**
		 * Synchronize pressed states and custom-allowlist locking.
		 *
		 * @return {void}
		 */
		function updateToggleStates() {
			const directives = parseDirectives();

			/**
			 * Reflect one directive on its matching button without editing the policy.
			 *
			 * @param {HTMLButtonElement} toggle Feature button.
			 * @return {void}
			 */
			featureToggles.forEach( ( toggle ) => {
				const feature =
					toggle.dataset
						.playfulSparkleSecurityHeadersPermissionFeature;
				const directive = directives.find(
					( item ) => item.feature === feature
				);
				if ( directive && directive.allowlist !== '' ) {
					toggle.checked = false;
					toggle.setAttribute( 'aria-disabled', 'true' );
					toggle.setAttribute( 'aria-pressed', 'false' );
					toggle.className = toggle.className.replace(
						/ active/g,
						''
					);
					return;
				}

				toggle.setAttribute( 'aria-disabled', 'false' );
				toggle.checked = Boolean( directive );
				toggle.setAttribute(
					'aria-pressed',
					toggle.checked ? 'true' : 'false'
				);
				toggle.className = toggle.checked
					? toggle.className.replace( / active/g, '' ) + ' active'
					: toggle.className.replace( / active/g, '' );
			} );
		}

		/**
		 * Attach the policy-editing click handler to one feature button.
		 *
		 * @param {HTMLButtonElement} toggle Feature button.
		 * @return {void}
		 */
		featureToggles.forEach( ( toggle ) => {
			/**
			 * Toggle an empty allowlist without replacing custom directives.
			 *
			 * @return {void}
			 */
			toggle.addEventListener( 'click', () => {
				if ( toggle.getAttribute( 'aria-disabled' ) === 'true' ) {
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
	 * Initialize CSP starter policy controls. Presets switch to Report-Only;
	 * reset clears the field and switches CSP off.
	 *
	 * @return {void} Initializes preset controls when all required fields exist.
	 */
	function initCspPresets() {
		const presetSelect = document.getElementById(
			'playful-sparkle-security-headers-csp-preset'
		);
		const policyField = document.getElementById(
			'playful-sparkle-security-headers-csp-policy'
		);
		const modeSelect = document.getElementById(
			'playful-sparkle-security-headers-csp-mode'
		);

		if ( ! presetSelect || ! policyField || ! modeSelect ) {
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

		/**
		 * Apply the selected preset or reset and clear enforcement confirmation.
		 *
		 * @return {void}
		 */
		presetSelect.addEventListener( 'change', () => {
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
		} );
	}

	/**
	 * Set the ARIA-disabled and active-loading states of a diagnostic control.
	 *
	 * The button remains focusable; click handlers prevent repeated requests.
	 *
	 * @param {HTMLButtonElement|null} button         Button that submits the diagnostic request.
	 * @param {HTMLElement|null}       loadingElement Optional loading indicator.
	 * @param {boolean}                loading        Whether the request is in progress.
	 * @return {void}
	 */
	function setLoading( button, loadingElement, loading ) {
		if ( button ) {
			button.setAttribute( 'aria-disabled', loading ? 'true' : 'false' );
		}

		if ( loadingElement ) {
			loadingElement.classList.toggle( 'is-active', loading );
		}
	}

	/**
	 * Retrieve translated strings exposed by the WordPress admin page.
	 *
	 * @return {Object<string,string>|undefined} Localized labels, or an empty object when configuration is absent.
	 */
	function getI18n() {
		return window.playfulSparkleSecurityHeadersAdmin
			? window.playfulSparkleSecurityHeadersAdmin.i18n
			: {};
	}

	/**
	 * Append a header-based HTML table to a diagnostic results container.
	 *
	 * Cell and heading text is assigned through textContent.
	 *
	 * @param {HTMLElement}          container Results container.
	 * @param {string}               title     Table heading.
	 * @param {string[]}             headers   Column headings.
	 * @param {Array<Array<string>>} rows      Table cell values.
	 * @return {void}
	 */
	function appendTable( container, title, headers, rows ) {
		const heading = document.createElement( 'h3' );
		heading.textContent = title;
		container.appendChild( heading );

		const table = document.createElement( 'table' );
		table.className = 'widefat striped';
		const thead = document.createElement( 'thead' );
		const headRow = document.createElement( 'tr' );

		headers.forEach( ( header ) => {
			const th = document.createElement( 'th' );
			th.scope = 'col';
			th.textContent = header;
			headRow.appendChild( th );
		} );

		thead.appendChild( headRow );
		table.appendChild( thead );
		const tbody = document.createElement( 'tbody' );

		rows.forEach( ( row ) => {
			const tr = document.createElement( 'tr' );
			row.forEach( ( cell ) => {
				const td = document.createElement( 'td' );
				td.textContent = cell;
				tr.appendChild( td );
			} );
			tbody.appendChild( tr );
		} );

		table.appendChild( tbody );
		container.appendChild( table );
	}

	/**
	 * Initialize the delivery-audit AJAX request and result rendering.
	 *
	 * @return {void}
	 */
	function initDeliveryAudit() {
		const button = document.getElementById(
			'playful-sparkle-security-headers-run-audit'
		);

		if ( ! button || ! window.playfulSparkleSecurityHeadersAdmin ) {
			return;
		}

		const loading = document.getElementById(
			'playful-sparkle-security-headers-audit-loading'
		);
		const message = document.getElementById(
			'playful-sparkle-security-headers-audit-message'
		);
		const i18n = getI18n();

		/**
		 * Submit the AJAX audit and render its frontend and static-asset results.
		 *
		 * @return {void}
		 */
		button.addEventListener( 'click', function () {
			if ( button.getAttribute( 'aria-disabled' ) === 'true' ) {
				return;
			}
			setLoading( button, loading, true );
			message.textContent = '';

			const form = new FormData();
			form.append(
				'action',
				'playful_sparkle_security_headers_delivery_audit'
			);
			form.append(
				'nonce',
				window.playfulSparkleSecurityHeadersAdmin.nonce
			);

			fetch( window.playfulSparkleSecurityHeadersAdmin.ajaxUrl, {
				method: 'POST',
				credentials: 'same-origin',
				body: form,
			} )
				.then( ( response ) => response.json() )
				/**
				 * Render the WordPress JSON response and re-enable the control.
				 *
				 * Successful data contains rows, per-target results, and a
				 * completed count; failures can provide a message in data.
				 *
				 * @param {Object} payload Decoded AJAX response.
				 * @return {void}
				 */
				.then( ( payload ) => {
					setLoading( button, loading, false );

					if ( ! payload.success ) {
						message.textContent =
							payload.data && payload.data.message
								? payload.data.message
								: i18n.auditFailed;
						return;
					}

					const tbody = document.getElementById(
						'playful-sparkle-security-headers-audit-results'
					);

					if ( tbody ) {
						tbody.replaceChildren();
					}

					/**
					 * Render one header's configuration, target results, and status.
					 *
					 * @param {Object} row Audit result for a header.
					 * @return {void}
					 */
					payload.data.rows.forEach( ( row ) => {
						if ( ! tbody ) {
							return;
						}

						const tr = document.createElement( 'tr' );
						const nameCell = document.createElement( 'th' );
						nameCell.scope = 'row';
						nameCell.textContent = row.name;

						const configurationCell =
							document.createElement( 'td' );
						configurationCell.textContent = row.enabled
							? i18n.enabled
							: i18n.disabled;

						const configuredValueCell =
							document.createElement( 'td' );
						const configuredCode = document.createElement( 'code' );
						configuredCode.textContent =
							row.configured || i18n.notConfigured;
						configuredValueCell.appendChild( configuredCode );

						const detectedCell = document.createElement( 'td' );
						[ 'frontend', 'static' ].forEach( ( targetName ) => {
							const target = row.targets_status
								? row.targets_status[ targetName ]
								: null;
							const label = document.createElement( 'div' );
							const targetLabel =
								'frontend' === targetName
									? i18n.frontendTarget
									: i18n.staticTarget;
							const detectedCode =
								document.createElement( 'code' );
							const hasDetected =
								target &&
								Array.isArray( target.detected ) &&
								target.detected.length;
							const stateLabels = {
								match: i18n.targetMatch,
								missing: i18n.targetMissing,
								mismatch: i18n.targetMismatch,
								conflict: i18n.targetConflict,
								additional: i18n.targetAdditional,
								inconclusive: i18n.targetInconclusive,
							};
							label.textContent =
								targetLabel +
								': ' +
								( target
									? stateLabels[ target.state ] ||
										i18n.targetInconclusive
									: i18n.targetInconclusive );
							detectedCell.appendChild( label );
							if ( target && target.state !== 'inconclusive' ) {
								detectedCode.textContent = hasDetected
									? target.detected.join( ' | ' )
									: i18n.notDetected;
								detectedCell.appendChild( detectedCode );
							}
						} );

						const statusCell = document.createElement( 'td' );
						statusCell.textContent = row.status;
						statusCell.className =
							'playful-sparkle-security-headers-status-' +
							row.status_type;

						tr.append(
							nameCell,
							configurationCell,
							configuredValueCell,
							detectedCell,
							statusCell
						);
						tbody.appendChild( tr );
					} );

					message.textContent =
						payload.data.completed === 2
							? i18n.auditComplete
							: i18n.auditInconclusive;
					if ( payload.data.rows.length ) {
						const targets = payload.data.rows[ 0 ].targets_status;
						[ 'frontend', 'static' ].forEach( ( targetName ) => {
							const target = targets && targets[ targetName ];
							if (
								target &&
								target.state === 'inconclusive' &&
								target.error
							) {
								const label =
									targetName === 'frontend'
										? i18n.frontendTarget
										: i18n.staticTarget;
								message.textContent +=
									' ' + label + ': ' + target.error;
							}
						} );
					}
				} )
				/**
				 * Restore the control and show a generic request or rendering error.
				 *
				 * @return {void}
				 */
				.catch( () => {
					setLoading( button, loading, false );
					message.textContent = i18n.auditFailed;
				} );
		} );
	}

	/**
	 * Initialize the CSP response-header analysis request and table rendering.
	 *
	 * @return {void}
	 */
	function initCspAnalysis() {
		const button = document.getElementById(
			'playful-sparkle-security-headers-run-csp-analysis'
		);

		if ( ! button || ! window.playfulSparkleSecurityHeadersAdmin ) {
			return;
		}

		const container = document.getElementById(
			'playful-sparkle-security-headers-csp-analysis-results'
		);

		if ( ! container ) {
			return;
		}

		const status = document.getElementById(
			'playful-sparkle-security-headers-csp-analysis-status'
		);
		if ( ! status ) {
			return;
		}
		const loading = document.getElementById(
			'playful-sparkle-security-headers-csp-loading'
		);
		const i18n = getI18n();

		/**
		 * Submit the AJAX CSP analysis and replace the results container.
		 *
		 * @return {void}
		 */
		button.addEventListener( 'click', function () {
			if ( button.getAttribute( 'aria-disabled' ) === 'true' ) {
				return;
			}
			setLoading( button, loading, true );
			status.textContent = '';
			container.textContent = '';

			const form = new FormData();
			form.append(
				'action',
				'playful_sparkle_security_headers_csp_analysis'
			);
			form.append(
				'nonce',
				window.playfulSparkleSecurityHeadersAdmin.nonce
			);

			fetch( window.playfulSparkleSecurityHeadersAdmin.ajaxUrl, {
				method: 'POST',
				credentials: 'same-origin',
				body: form,
			} )
				.then( ( response ) => response.json() )
				/**
				 * Render policy comparisons, parsed directives, and violation counts.
				 *
				 * The response's completed flag controls the short status message;
				 * server-supplied failures can include a message in data.
				 *
				 * @param {Object} payload Decoded AJAX response.
				 * @return {void}
				 */
				.then( ( payload ) => {
					setLoading( button, loading, false );

					if ( ! payload.success ) {
						status.textContent =
							payload.data && payload.data.message
								? payload.data.message
								: i18n.cspAnalysisFailed;
						return;
					}

					const data = payload.data;
					status.textContent = data.completed
						? i18n.cspDetected
						: i18n.cspInconclusive;

					appendTable(
						container,
						i18n.cspPolicyComparison,
						[
							i18n.disposition,
							i18n.configuredOrDetected,
							i18n.policy,
						],
						[
							[
								data.configured.mode,
								i18n.configured,
								data.configured.policy || i18n.notConfigured,
							],
							...data.detected.enforce.map( ( policy ) => [
								i18n.enforce,
								i18n.detected,
								policy,
							] ),
							...data.detected.report_only.map( ( policy ) => [
								i18n.reportOnly,
								i18n.detected,
								policy,
							] ),
						]
					);

					if ( data.policies.length ) {
						/**
						 * Render one detected policy's parsed directive table.
						 *
						 * @param {Object} policy Detected policy and analysis.
						 * @param {number} index  Zero-based policy position.
						 * @return {void}
						 */
						data.policies.forEach( ( policy, index ) => {
							const rows = Object.entries(
								policy.analysis.directives
							).map( ( [ directive, sources ] ) => [
								directive,
								sources.join( ' ' ) ||
									i18n.directiveWithoutSources,
							] );
							appendTable(
								container,
								i18n.parsedDirectives +
									' - ' +
									( policy.disposition === 'report-only'
										? i18n.reportOnly
										: i18n.enforce ) +
									' ' +
									i18n.policy +
									' ' +
									( index + 1 ),
								[ i18n.directive, i18n.sources ],
								rows
							);
						} );
					}

					appendTable(
						container,
						i18n.recommendations,
						[ i18n.recommendation ],
						data.recommendations.map( ( item ) => [ item ] )
					);

					appendTable(
						container,
						i18n.collectedViolations,
						[
							i18n.directive,
							i18n.blockedOrigin,
							i18n.occurrences,
							i18n.enforce,
							i18n.reportOnly,
						],
						data.violations.map( ( violation ) => [
							violation.directive,
							violation.blocked_origin,
							String( violation.occurrences ),
							String( violation.enforce_count ),
							String( violation.report_count ),
						] )
					);
				} )
				/**
				 * Restore the control and announce a generic request or rendering error.
				 *
				 * @return {void}
				 */
				.catch( () => {
					setLoading( button, loading, false );
					status.textContent = i18n.cspAnalysisFailed;
				} );
		} );
	}

	/**
	 * Initialize the controls belonging to the current admin tab after DOM load.
	 *
	 * @return {void}
	 */
	document.addEventListener( 'DOMContentLoaded', function () {
		initPermissionsPolicyControls();
		initCspPresets();
		initDeliveryAudit();
		initCspAnalysis();
	} );
} )();
