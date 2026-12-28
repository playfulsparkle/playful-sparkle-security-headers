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
		this.className = 'button button-secondary';
		this.attributes = {};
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

	setAttribute( name, value ) {
		this.attributes[ name ] = value;
	}

	getAttribute( name ) {
		return this.attributes[ name ] || null;
	}
}

const elements = {
	'playful-sparkle-security-headers-permissions-policy': new FakeElement(),
	'playful-sparkle-security-headers-csp-preset': new FakeElement(),
	'playful-sparkle-security-headers-apply-csp-preset': new FakeElement(),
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
	addEventListener( eventName, callback ) {
		if ( 'DOMContentLoaded' === eventName ) {
			this.readyCallback = callback;
		}
	},
	getElementById( id ) {
		return elements[ id ] || null;
	},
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

assert.equal(
	typeof document.readyCallback,
	'function',
	'registers DOMContentLoaded initialization'
);
assert.equal(
	source.includes( 'textContent' ),
	true,
	'uses DOM text nodes for dynamic diagnostic status'
);
assert.equal(
	source.includes( 'innerHTML' ),
	false,
	'does not inject HTML into the admin interface'
);
assert.equal(
	source.includes( 'playful_sparkle_security_headers_delivery_audit' ),
	true,
	'registers the delivery audit AJAX action'
);
assert.equal(
	source.includes( 'playful_sparkle_security_headers_csp_analysis' ),
	true,
	'registers the CSP analysis AJAX action'
);
assert.equal(
	source.includes( 'getI18n' ),
	true,
	'loads user-visible diagnostic text from PHP translations'
);

elements[ 'playful-sparkle-security-headers-permissions-policy' ].value =
	'camera=(), microphone=(), geolocation=(), custom-feature=(self)';
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'safe';
elements[ 'playful-sparkle-security-headers-csp-mode' ].value = 'enforce';
elements[ 'playful-sparkle-security-headers-csp-enforce-confirm' ].checked =
	true;

document.readyCallback();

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
assert.match(
	toggle( 'camera' ).className,
	/active/,
	'blocked feature receives active button styling'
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
	toggle( 'geolocation' ).disabled,
	true,
	'custom allowlists disable the simple full-block checkbox'
);
assert.equal(
	elements[ 'playful-sparkle-security-headers-permissions-policy' ].value,
	'geolocation=(self)',
	'custom allowlists remain unchanged'
);

// Applying a preset fills the policy, switches to Report-Only and focuses the policy field.
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'safe';
elements[ 'playful-sparkle-security-headers-apply-csp-preset' ].trigger(
	'click'
);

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
assert.equal(
	elements[ 'playful-sparkle-security-headers-csp-policy' ].focused,
	true,
	'preset moves focus to the changed policy field'
);

// The balanced preset is available and includes its documented HTTPS upgrade.
elements[ 'playful-sparkle-security-headers-csp-policy' ].focused = false;
elements[ 'playful-sparkle-security-headers-csp-preset' ].value = 'optimal';
elements[ 'playful-sparkle-security-headers-apply-csp-preset' ].trigger(
	'click'
);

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
elements[ 'playful-sparkle-security-headers-apply-csp-preset' ].trigger(
	'click'
);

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

process.stdout.write( 'All 18 admin settings JavaScript assertions passed.\n' );
