/**
 * Isolated admin-settings behavior tests using a minimal fake DOM and VM.
 *
 * @file
 */
'use strict';

const assert = require( 'node:assert/strict' );
const fs = require( 'node:fs' );
const path = require( 'node:path' );
const vm = require( 'node:vm' );

/**
 * Minimal element substitute for exercising controls without a browser.
 */
class FakeElement {
	/**
	 * Create a minimal browser-element substitute for the admin script test.
	 *
	 * @param {Object<string,string>} dataset Element data attributes.
	 */
	constructor( dataset = {} ) {
		this.dataset = dataset;
		this.children = [];
		this.listeners = {};
		this.value = '';
		this.checked = false;
		this.disabled = false;
		this.focused = false;
		this.className = 'button button-secondary';
		this.attributes = {};
		this.classList = {
			/**
			 * Ignore class-list changes in this fake element.
			 *
			 * @return {void}
			 */
			toggle() {},
		};
	}

	/**
	 * Register an event callback in the fake event system.
	 *
	 * @param {string}   eventName Event name.
	 * @param {Function} callback  Listener callback.
	 * @return {void}
	 */
	addEventListener( eventName, callback ) {
		this.listeners[ eventName ] = callback;
	}

	/**
	 * Invoke a registered listener with a target-shaped event.
	 *
	 * @param {string} eventName Event name.
	 * @return {void}
	 */
	trigger( eventName ) {
		if ( this.listeners[ eventName ] ) {
			this.listeners[ eventName ]( { target: this } );
		}
	}

	/**
	 * Record that the element was focused.
	 *
	 * @return {void}
	 */
	focus() {
		this.focused = true;
	}

	/**
	 * Store an attribute value in the fake DOM.
	 *
	 * @param {string} name  Attribute name.
	 * @param {string} value Attribute value.
	 * @return {void}
	 */
	setAttribute( name, value ) {
		this.attributes[ name ] = value;
	}

	/**
	 * Read an attribute value from the fake DOM.
	 *
	 * @param {string} name Attribute name.
	 * @return {string|null} Attribute value or null.
	 */
	getAttribute( name ) {
		return this.attributes[ name ] || null;
	}

	appendChild( child ) {
		this.children.push( child );
	}

	append( ...children ) {
		this.children.push( ...children );
	}

	replaceChildren() {
		this.children = [];
	}
}

const elements = {
	'playful-sparkle-security-headers-permissions-policy': new FakeElement(),
	'playful-sparkle-security-headers-csp-preset': new FakeElement(),
	'playful-sparkle-security-headers-csp-policy': new FakeElement(),
	'playful-sparkle-security-headers-csp-mode': new FakeElement(),
	'playful-sparkle-security-headers-csp-enforce-confirm': new FakeElement(),
};

const features = [ 'camera', 'microphone', 'geolocation', 'fullscreen' ];
const toggles = features.map(
	( feature ) =>
		new FakeElement( {
			playfulSparkleSecurityHeadersPermissionFeature: feature,
			label: feature,
		} )
);

const document = {
	readyCallback: null,
	/**
	 * Capture DOMContentLoaded or ignore other event registrations.
	 *
	 * @param {string}   eventName Event name.
	 * @param {Function} callback  DOM-ready callback.
	 * @return {void}
	 */
	addEventListener( eventName, callback ) {
		if ( 'DOMContentLoaded' === eventName ) {
			this.readyCallback = callback;
		}
	},
	/**
	 * Return a fake element by its test identifier.
	 *
	 * @param {string} id Element identifier.
	 * @return {FakeElement|null} Matching fake element.
	 */
	getElementById( id ) {
		return elements[ id ] || null;
	},
	/**
	 * Return fake feature toggles for the permissions-policy selector.
	 *
	 * @param {string} selector CSS selector.
	 * @return {FakeElement[]} Matching elements.
	 */
	querySelectorAll( selector ) {
		return '[data-playful-sparkle-security-headers-permission-feature]' ===
			selector
			? toggles
			: [];
	},
};

const sourcePath = path.join(
	__dirname,
	'..',
	'assets',
	'js',
	'admin-settings.js'
);
const source = fs.readFileSync( sourcePath, 'utf8' );

vm.runInNewContext( source, { document } );

elements[ 'playful-sparkle-security-headers-permissions-policy' ].value =
	'camera=(), microphone=(), geolocation=(), custom-feature=(self)';
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'safe';
elements[ 'playful-sparkle-security-headers-csp-mode' ].value = 'enforce';
elements[ 'playful-sparkle-security-headers-csp-enforce-confirm' ].checked =
	true;

document.readyCallback();

/**
 * Find a Permissions-Policy fake toggle by feature name.
 *
 * @param {string} feature Feature identifier.
 * @return {FakeElement|undefined} Matching fake toggle.
 */
const toggle = ( feature ) =>
	toggles.find(
		( item ) =>
			item.dataset.playfulSparkleSecurityHeadersPermissionFeature ===
			feature
	);

assert.equal(
	toggle( 'camera' ).getAttribute( 'aria-pressed' ),
	'true',
	'empty allowlist initializes as blocked'
);
assert.equal(
	toggle( 'microphone' ).getAttribute( 'aria-pressed' ),
	'true',
	'second empty allowlist initializes as blocked'
);
assert.equal(
	toggle( 'fullscreen' ).getAttribute( 'aria-pressed' ),
	'false',
	'missing directive initializes inactive'
);
// Removing a feature preserves all other known and custom directives.
toggle( 'camera' ).trigger( 'click' );

assert.equal(
	elements[ 'playful-sparkle-security-headers-permissions-policy' ].value,
	'microphone=(), geolocation=(), custom-feature=(self)',
	'unchecking removes only the selected directive and preserves custom directives'
);

// Adding a feature appends a full block directive.
toggle( 'fullscreen' ).trigger( 'click' );

assert.match(
	elements[ 'playful-sparkle-security-headers-permissions-policy' ].value,
	/fullscreen=\(\)$/,
	'checking adds a feature=() directive'
);

// Custom allowlists disable the simple full-block checkbox without overwriting the text.
elements[ 'playful-sparkle-security-headers-permissions-policy' ].value =
	'geolocation=(self)';
elements[ 'playful-sparkle-security-headers-permissions-policy' ].trigger(
	'input'
);

assert.equal(
	toggle( 'geolocation' ).getAttribute( 'aria-disabled' ),
	'true',
	'custom allowlists use a focusable disabled control'
);
toggle( 'geolocation' ).trigger( 'click' );
assert.equal(
	elements[ 'playful-sparkle-security-headers-permissions-policy' ].value,
	'geolocation=(self)',
	'custom allowlists remain unchanged'
);

// Selecting a preset applies it immediately and switches to Report-Only.
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'safe';
elements[ 'playful-sparkle-security-headers-csp-preset' ].trigger( 'change' );

assert.match(
	elements[ 'playful-sparkle-security-headers-csp-policy' ].value,
	/default-src 'self'.*object-src 'none'/,
	'safe CSP preset is applied'
);
assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-mode' ].value,
	'report-only',
	'presets always switch CSP to Report-Only'
);
assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-enforce-confirm' ].checked,
	false,
	'preset clears enforcement confirmation'
);
// The balanced preset is available and includes its documented HTTPS upgrade.
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'optimal';
elements[ 'playful-sparkle-security-headers-csp-preset' ].trigger( 'change' );

assert.match(
	elements[ 'playful-sparkle-security-headers-csp-policy' ].value,
	/upgrade-insecure-requests/,
	'balanced CSP preset includes its HTTPS upgrade directive'
);
assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-mode' ].value,
	'report-only',
	'balanced preset remains Report-Only'
);

// Reset clears the text and turns CSP off.
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'reset';
elements[ 'playful-sparkle-security-headers-csp-preset' ].trigger( 'change' );

assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-policy' ].value,
	'',
	'reset clears the policy field'
);
assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-mode' ].value,
	'off',
	'reset disables CSP'
);
assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-enforce-confirm' ].checked,
	false,
	'reset clears enforcement confirmation'
);

/**
 * Verify an in-flight CSP analysis remains focusable and suppresses repeat clicks.
 *
 * Resolves the fake AJAX response as a failure and waits for the promise
 * handlers to restore the control and update its short status. The promise
 * rejects if an assertion fails.
 *
 * @return {Promise<void>} Resolves after assertions complete.
 */
async function testAnalysisLoading() {
	const button = new FakeElement();
	const status = new FakeElement();
	const results = new FakeElement();
	const loading = new FakeElement();
	const diagnosticElements = {
		'playful-sparkle-security-headers-run-csp-analysis': button,
		'playful-sparkle-security-headers-csp-analysis-status': status,
		'playful-sparkle-security-headers-csp-analysis-results': results,
		'playful-sparkle-security-headers-csp-loading': loading,
	};
	const diagnosticDocument = {
		/**
		 * Capture the DOM-ready callback for the diagnostic test.
		 *
		 * @param {string}   name     Event name.
		 * @param {Function} callback Listener to retain.
		 * @return {void}
		 */
		addEventListener( name, callback ) {
			if ( name === 'DOMContentLoaded' ) {
				this.ready = callback;
			}
		},
		/**
		 * Look up a fake diagnostic element.
		 *
		 * @param {string} id Element identifier.
		 * @return {FakeElement|null} Matching element, if present.
		 */
		getElementById( id ) {
			return diagnosticElements[ id ] || null;
		},
		/**
		 * Provide no permission-feature controls in the diagnostic test.
		 *
		 * @return {Array} Empty result.
		 */
		querySelectorAll() {
			return [];
		},
	};
	let resolveRequest;
	let requests = 0;
	/**
	 * Capture the resolver so the test controls when the request completes.
	 *
	 * @param {Function} resolve Promise resolver.
	 * @return {void}
	 */
	const request = new Promise( ( resolve ) => {
		resolveRequest = resolve;
	} );
	vm.runInNewContext( source, {
		document: diagnosticDocument,
		window: {
			playfulSparkleSecurityHeadersAdmin: {
				i18n: {
					cspAnalysisFailed: 'Failed',
				},
			},
		},
		/**
		 * FormData substitute that ignores appended diagnostic parameters.
		 */
		FormData: class {
			/**
			 * Ignore appended fields in this loading-state test.
			 *
			 * @return {void}
			 */
			append() {}
		},
		/**
		 * Count calls and return the pending test request.
		 *
		 * @return {Promise<Object>} Controlled HTTP response promise.
		 */
		fetch() {
			requests++;
			return request;
		},
	} );
	diagnosticDocument.ready();
	button.focus();
	button.trigger( 'click' );
	button.trigger( 'click' );
	assert.equal( requests, 1, 'in-flight scans cannot be repeated' );
	assert.equal( button.disabled, false, 'loading control remains focusable' );
	assert.equal( button.focused, true );
	assert.equal( button.getAttribute( 'aria-disabled' ), 'true' );
	assert.equal( status.textContent, '' );
	resolveRequest( { json: () => ( { success: false } ) } );
	await new Promise( ( resolve ) => setImmediate( resolve ) );
	assert.equal( button.getAttribute( 'aria-disabled' ), 'false' );
	assert.equal( status.textContent, 'Failed' );
}

async function testDeliveryAuditFailureDetails() {
	const button = new FakeElement();
	const message = new FakeElement();
	const results = new FakeElement();
	const diagnosticElements = {
		'playful-sparkle-security-headers-run-audit': button,
		'playful-sparkle-security-headers-audit-message': message,
		'playful-sparkle-security-headers-audit-results': results,
	};
	const diagnosticDocument = {
		addEventListener( name, callback ) {
			if ( name === 'DOMContentLoaded' ) {
				this.ready = callback;
			}
		},
		getElementById( id ) {
			return diagnosticElements[ id ] || null;
		},
		querySelectorAll() {
			return [];
		},
		createElement() {
			return new FakeElement();
		},
	};
	const targets = {
		frontend: {
			state: 'inconclusive',
			detected: [],
			error: 'Request timed out',
		},
		static: { state: 'missing', detected: [], error: '' },
	};
	const row = {
		name: 'X-Content-Type-Options',
		enabled: true,
		configured: 'nosniff',
		targets_status: targets,
		status: 'Inconclusive',
		status_type: 'warning',
	};
	vm.runInNewContext( source, {
		document: diagnosticDocument,
		window: {
			playfulSparkleSecurityHeadersAdmin: {
				i18n: {
					enabled: 'Enabled',
					notDetected: 'Not detected',
					frontendTarget: 'Frontend',
					staticTarget: 'Static asset',
					targetMissing: 'Header missing',
					targetInconclusive: 'Verification inconclusive',
					auditInconclusive: 'Scan inconclusive.',
				},
			},
		},
		FormData: class {
			append() {}
		},
		fetch: () =>
			Promise.resolve( {
				json: () => ( {
					success: true,
					data: { completed: 1, rows: [ row, row ] },
				} ),
			} ),
	} );
	diagnosticDocument.ready();
	button.trigger( 'click' );
	await new Promise( ( resolve ) => setImmediate( resolve ) );
	const detectedCell = results.children[ 0 ].children[ 3 ];
	assert.equal(
		detectedCell.children[ 0 ].textContent,
		'Frontend: Verification inconclusive'
	);
	assert.equal(
		detectedCell.children[ 1 ].textContent,
		'Static asset: Header missing'
	);
	assert.equal( detectedCell.children[ 2 ].textContent, 'Not detected' );
	assert.equal(
		message.textContent,
		'Scan inconclusive. Frontend: Request timed out'
	);
	targets.static = {
		state: 'inconclusive',
		detected: [],
		error: 'HTTP 503',
	};
	button.trigger( 'click' );
	await new Promise( ( resolve ) => setImmediate( resolve ) );
	assert.equal(
		message.textContent,
		'Scan inconclusive. Frontend: Request timed out Static asset: HTTP 503'
	);
	assert.equal( results.children[ 0 ].children[ 3 ].children.length, 2 );
}

testAnalysisLoading()
	.then( testDeliveryAuditFailureDetails )
	.then( () => process.stdout.write( 'Admin settings tests passed.\n' ) )
	/**
	 * Report asynchronous assertion failures using the process exit code.
	 *
	 * @param {unknown} error Failed assertion or other test error.
	 * @return {void}
	 */
	.catch( ( error ) => {
		process.stderr.write( String( error ) + '\n' );
		process.exitCode = 1;
	} );
