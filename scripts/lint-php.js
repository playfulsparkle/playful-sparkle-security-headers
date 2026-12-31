'use strict';

const fs = require( 'node:fs' );
const path = require( 'node:path' );
const { spawnSync } = require( 'node:child_process' );

const root = path.resolve( __dirname, '..' );
const ignoredDirectories = new Set( [
	'.git',
	'.phpunit.cache',
	'dist',
	'node_modules',
	'vendor',
] );
const phpFiles = [];

/**
 * Collect maintainable PHP source files below the repository root.
 *
 * Dependency and build directories are excluded by the ignored-directory set.
 * Discovered paths are appended to the module-level phpFiles array.
 *
 * @param {string} directory Absolute directory to scan.
 * @return {void}
 */
function collectPhpFiles( directory ) {
	for ( const entry of fs.readdirSync( directory, {
		withFileTypes: true,
	} ) ) {
		if ( entry.isDirectory() ) {
			if ( ! ignoredDirectories.has( entry.name ) ) {
				collectPhpFiles( path.join( directory, entry.name ) );
			}
			continue;
		}

		if ( entry.isFile() && entry.name.endsWith( '.php' ) ) {
			phpFiles.push( path.join( directory, entry.name ) );
		}
	}
}

collectPhpFiles( root );

if ( phpFiles.length === 0 ) {
	process.stderr.write( 'No PHP files were found to validate.\n' );
	process.exit( 1 );
}

let failed = false;

for ( const file of phpFiles ) {
	const result = spawnSync( 'php', [ '-l', file ], {
		cwd: root,
		encoding: 'utf8',
	} );

	if ( result.error ) {
		process.stderr.write(
			`Unable to run PHP: ${ result.error.message }\n`
		);
		process.exit( 1 );
	}

	if ( result.status !== 0 ) {
		failed = true;
		process.stderr.write( result.stdout || '' );
		process.stderr.write( result.stderr || '' );
	} else {
		process.stdout.write( `PASS ${ path.relative( root, file ) }\n` );
	}
}

if ( failed ) {
	process.stderr.write( 'PHP syntax validation failed.\n' );
	process.exit( 1 );
}

process.stdout.write( `Validated ${ phpFiles.length } PHP file(s).\n` );
