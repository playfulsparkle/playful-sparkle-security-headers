'use strict';

const fs = require( 'fs' );
const path = require( 'path' );

const root = path.resolve( __dirname, '..' );
const pluginSlug = 'playful-sparkle-security-headers';
const pluginName = 'Playful Sparkle Security Headers';
const requiredFiles = [
	`${ pluginSlug }.php`,
	`includes/class-${ pluginSlug }-settings.php`,
	`includes/class-${ pluginSlug }-headers.php`,
	`includes/class-${ pluginSlug }-server-delivery.php`,
	`includes/class-${ pluginSlug }-reports.php`,
	`includes/class-${ pluginSlug }-admin.php`,
	'uninstall.php',
	'readme.txt',
	'README.md',
	`languages/${ pluginSlug }.pot`,
	'LICENSE',
	'tests/smoke-validation.php',
	'tests/admin-settings.test.js',
	'assets/js/admin-settings.js',
	'assets/css/admin.css',
];

const missingFiles = requiredFiles.filter(
	( file ) => ! fs.existsSync( path.join( root, file ) )
);

if ( missingFiles.length > 0 ) {
	process.stderr.write(
		'Build validation failed. Required project files are missing:\n' +
			missingFiles.map( ( file ) => `- ${ file }` ).join( '\n' ) +
			'\n'
	);
	process.exit( 1 );
}

const packageJson = JSON.parse(
	fs.readFileSync( path.join( root, 'package.json' ), 'utf8' )
);
const pluginHeader = fs.readFileSync(
	path.join( root, 'playful-sparkle-security-headers.php' ),
	'utf8'
);
const readme = fs.readFileSync( path.join( root, 'readme.txt' ), 'utf8' );
const githubReadme = fs.readFileSync( path.join( root, 'README.md' ), 'utf8' );
const pluginNameHeader = pluginHeader
	.match( /^ \* Plugin Name: (.+)$/m )?.[ 1 ]
	?.trim();
const textDomain = pluginHeader
	.match( /^ \* Text Domain: (.+)$/m )?.[ 1 ]
	?.trim();
const pluginVersion = pluginHeader
	.match( /^ \* Version: (.+)$/m )?.[ 1 ]
	?.trim();
const stableTag = readme.match( /^Stable tag: (.+)$/m )?.[ 1 ]?.trim();

if (
	pluginNameHeader !== pluginName ||
	textDomain !== pluginSlug ||
	packageJson.name !== pluginSlug
) {
	process.stderr.write(
		'Plugin Name, main file slug, Text Domain and package.json name must remain aligned.\n'
	);
	process.exit( 1 );
}

if (
	! pluginVersion ||
	packageJson.version !== pluginVersion ||
	stableTag !== pluginVersion
) {
	process.stderr.write(
		'Version mismatch: package.json, the plugin header and readme.txt Stable tag must match.\n'
	);
	process.exit( 1 );
}

if ( ! githubReadme.startsWith( '# Playful Sparkle Security Headers' ) ) {
	process.stderr.write(
		'README.md must document Playful Sparkle Security Headers.\n'
	);
	process.exit( 1 );
}

if ( Buffer.byteLength( readme, 'utf8' ) >= 10000 ) {
	process.stderr.write(
		'readme.txt must remain below 10,000 bytes for reliable WordPress.org parsing.\n'
	);
	process.exit( 1 );
}

process.stdout.write(
	`Project structure, documentation and version ${ pluginVersion } are valid. This PHP-only plugin has no asset compilation step.\n`
);
