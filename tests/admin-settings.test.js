'use strict';

const assert = require( 'node:assert/strict' );
const fs = require( 'node:fs' );
const path = require( 'node:path' );
const vm = require( 'node:vm' );

class FakeElement {
	constructor( dataset = {} ) {
		this.dataset = dataset;
		this.listeners = {};
		this.value = '';
		this.checked = false;
		this.disabled = false;
		this.focused = false;
	}

	addEventListener( eventName, callback ) {
		this.listeners[ eventName ] = callback;
	}

	trigger( eventName ) {
		if ( this.listeners[ eventName ] ) {
			this.listeners[ eventName ]( { target: this } );
		}
	}

	focus() {
		this.focused = true;
	}
}

const elements = {
	'pssh-permissions-policy': new FakeElement(),
	'pssh-csp-preset': new FakeElement(),
	'pssh-apply-csp-preset': new FakeElement(),
	'pssh-csp-policy': new FakeElement(),
	'pssh-csp-mode': new FakeElement(),
	'pssh-csp-enforce-confirm': new FakeElement(),
};

const features = [ 'camera', 'microphone', 'geolocation', 'fullscreen' ];
const toggles = features.map(
	( feature ) => new FakeElement( { psshPermissionFeature: feature } )
);

const document = {
	readyCallback: null,
	addEventListener( eventName, callback ) {
		if ( 'DOMContentLoaded' === eventName ) {
			this.readyCallback = callback;
		}
	},
	getElementById( id ) {
		return elements[ id ] || null;
	},
	querySelectorAll( selector ) {
		return '[data-pssh-permission-feature]' === selector ? toggles : [];
	},
};

const sourcePath = path.join( __dirname, '..', 'assets', 'js', 'admin-settings.js' );
const source = fs.readFileSync( sourcePath, 'utf8' );

vm.runInNewContext( source, { document } );

assert.equal( typeof document.readyCallback, 'function', 'registers DOMContentLoaded initialization' );
assert.equal( source.includes( 'textContent' ), false, 'does not contain hard-coded dynamic status text' );
assert.equal( source.includes( 'innerHTML' ), false, 'does not inject HTML into the admin interface' );

elements[ 'pssh-permissions-policy' ].value = 'camera=(), microphone=(), geolocation=(), custom-feature=(self)';
elements[ 'pssh-csp-preset' ].value = 'safe';
elements[ 'pssh-csp-mode' ].value = 'enforce';
elements[ 'pssh-csp-enforce-confirm' ].checked = true;

document.readyCallback();

const toggle = ( feature ) => toggles.find(
	( item ) => item.dataset.psshPermissionFeature === feature
);

assert.equal( toggle( 'camera' ).checked, true, 'empty allowlist initializes as blocked' );
assert.equal( toggle( 'microphone' ).checked, true, 'second empty allowlist initializes as blocked' );
assert.equal( toggle( 'fullscreen' ).checked, false, 'missing directive initializes unchecked' );

// Removing a feature preserves all other known and custom directives.
toggle( 'camera' ).checked = false;
toggle( 'camera' ).trigger( 'change' );

assert.equal(
	elements[ 'pssh-permissions-policy' ].value,
	'microphone=(), geolocation=(), custom-feature=(self)',
	'unchecking removes only the selected directive and preserves custom directives'
);

// Adding a feature appends a full block directive.
toggle( 'fullscreen' ).checked = true;
toggle( 'fullscreen' ).trigger( 'change' );

assert.match(
	elements[ 'pssh-permissions-policy' ].value,
	/fullscreen=\(\)$/,
	'checking adds a feature=() directive'
);

// Custom allowlists disable the simple full-block checkbox without overwriting the text.
elements[ 'pssh-permissions-policy' ].value = 'geolocation=(self)';
elements[ 'pssh-permissions-policy' ].trigger( 'input' );

assert.equal( toggle( 'geolocation' ).disabled, true, 'custom allowlists disable the simple full-block checkbox' );
assert.equal( elements[ 'pssh-permissions-policy' ].value, 'geolocation=(self)', 'custom allowlists remain unchanged' );

// Applying a preset fills the policy, switches to Report-Only and focuses the policy field.
elements[ 'pssh-csp-preset' ].value = 'safe';
elements[ 'pssh-apply-csp-preset' ].trigger( 'click' );

assert.match(
	elements[ 'pssh-csp-policy' ].value,
	/default-src 'self'.*object-src 'none'/,
	'safe CSP preset is applied'
);
assert.equal( elements[ 'pssh-csp-mode' ].value, 'report-only', 'presets always switch CSP to Report-Only' );
assert.equal( elements[ 'pssh-csp-enforce-confirm' ].checked, false, 'preset clears enforcement confirmation' );
assert.equal( elements[ 'pssh-csp-policy' ].focused, true, 'preset moves focus to the changed policy field' );

// The balanced preset is available and includes its documented HTTPS upgrade.
elements[ 'pssh-csp-policy' ].focused = false;
elements[ 'pssh-csp-preset' ].value = 'optimal';
elements[ 'pssh-apply-csp-preset' ].trigger( 'click' );

assert.match(
	elements[ 'pssh-csp-policy' ].value,
	/upgrade-insecure-requests/,
	'balanced CSP preset includes its HTTPS upgrade directive'
);
assert.equal( elements[ 'pssh-csp-mode' ].value, 'report-only', 'balanced preset remains Report-Only' );

// Reset clears the text and turns CSP off.
elements[ 'pssh-csp-preset' ].value = 'reset';
elements[ 'pssh-apply-csp-preset' ].trigger( 'click' );

assert.equal( elements[ 'pssh-csp-policy' ].value, '', 'reset clears the policy field' );
assert.equal( elements[ 'pssh-csp-mode' ].value, 'off', 'reset disables CSP' );
assert.equal( elements[ 'pssh-csp-enforce-confirm' ].checked, false, 'reset clears enforcement confirmation' );

process.stdout.write( 'All 18 admin settings JavaScript assertions passed.\n' );
