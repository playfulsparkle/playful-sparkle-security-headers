'use strict';

const crypto = require( 'node:crypto' );
const fs = require( 'node:fs' );
const path = require( 'node:path' );
const AdmZip = require( 'adm-zip' );

const root = path.resolve( __dirname, '..' );
const pluginSlug = 'playful-sparkle-security-headers';
const pluginName = 'Playful Sparkle Security Headers';
const distDirectory = path.join( root, 'dist' );
const stagingDirectory = path.join( distDirectory, '.staging' );
const pluginDirectory = path.join( stagingDirectory, pluginSlug );
const archivePath = path.join( distDirectory, `${ pluginSlug }.zip` );
const checksumPath = `${ archivePath }.sha256`;
const maxSizeBytes = 10 * 1024 * 1024;

const requiredFiles = [
	`${ pluginSlug }.php`,
	'uninstall.php',
	'includes/class-playful-sparkle-security-headers-settings.php',
	'includes/class-playful-sparkle-security-headers-headers.php',
	'includes/class-playful-sparkle-security-headers-server-delivery.php',
	'includes/class-playful-sparkle-security-headers-reports.php',
	'includes/class-playful-sparkle-security-headers-admin.php',
	'assets/css/admin.css',
	'assets/js/admin-settings.js',
	'readme.txt',
	'CHANGELOG.md',
	'LICENSE',
];

/**
 * Stop packaging with a concise user-facing error.
 *
 * @param {string} message Validation or packaging failure.
 * @return {never} Throws an Error to the surrounding try/catch block.
 * @throws {Error} Always, with the supplied message.
 */
function fail( message ) {
	throw new Error( message );
}

/**
 * Verify plugin metadata and version values agree across packaging inputs.
 *
 * @return {void}
 * @throws {Error} If required metadata, versions, or readme size are invalid.
 */
function validateMetadata() {
	const pluginHeader = fs.readFileSync(
		path.join( root, `${ pluginSlug }.php` ),
		'utf8'
	);
	const readme = fs.readFileSync( path.join( root, 'readme.txt' ), 'utf8' );
	const packageJson = JSON.parse(
		fs.readFileSync( path.join( root, 'package.json' ), 'utf8' )
	);
	const pluginNameMatch = pluginHeader.match(
		/^\s*\*\s*Plugin Name:\s*(.+?)\s*$/m
	);
	const textDomainMatch = pluginHeader.match(
		/^\s*\*\s*Text Domain:\s*(\S+)\s*$/m
	);
	const versionMatch = pluginHeader.match( /^\s*\*\s*Version:\s*(\S+)\s*$/m );
	const stableTagMatch = readme.match( /^Stable tag:\s*(\S+)\s*$/m );

	if (
		! pluginNameMatch ||
		pluginNameMatch[ 1 ] !== pluginName ||
		! textDomainMatch ||
		textDomainMatch[ 1 ] !== pluginSlug ||
		packageJson.name !== pluginSlug
	) {
		fail(
			'Plugin Name, main file, Text Domain and package.json name must match the plugin slug.'
		);
	}

	if ( Buffer.byteLength( readme, 'utf8' ) >= 10000 ) {
		fail(
			'readme.txt must remain below 10,000 bytes for reliable WordPress.org parsing.'
		);
	}

	if (
		! versionMatch ||
		! stableTagMatch ||
		versionMatch[ 1 ] !== stableTagMatch[ 1 ] ||
		versionMatch[ 1 ] !== packageJson.version
	) {
		fail(
			'The plugin header version, package.json version and readme Stable tag must match.'
		);
	}
}

/**
 * Replace the dist directory and stage the plugin's installation files.
 *
 * Copies required files, installation directories, and available PO/MO files.
 *
 * @return {void}
 * @throws {Error} If an installation file or directory is missing.
 */
function copyPluginFiles() {
	fs.rmSync( distDirectory, { recursive: true, force: true } );
	fs.mkdirSync( pluginDirectory, { recursive: true } );

	for ( const relativePath of requiredFiles ) {
		const source = path.join( root, relativePath );
		if ( ! fs.existsSync( source ) || ! fs.statSync( source ).isFile() ) {
			fail( `Required installation file is missing: ${ relativePath }` );
		}

		const destination = path.join( pluginDirectory, relativePath );
		fs.mkdirSync( path.dirname( destination ), { recursive: true } );
		fs.copyFileSync( source, destination );
	}

	for ( const relativeDirectory of [ 'includes', 'assets' ] ) {
		const source = path.join( root, relativeDirectory );
		if (
			! fs.existsSync( source ) ||
			! fs.statSync( source ).isDirectory()
		) {
			fail(
				`Required installation directory is missing: ${ relativeDirectory }`
			);
		}

		copyDirectory(
			source,
			path.join( pluginDirectory, relativeDirectory )
		);
	}

	const languagesDirectory = path.join( root, 'languages' );
	if ( fs.existsSync( languagesDirectory ) ) {
		const languageFiles = fs
			.readdirSync( languagesDirectory )
			.filter( ( name ) => /\.(?:mo|po)$/i.test( name ) );

		if ( languageFiles.length > 0 ) {
			const destinationDirectory = path.join(
				pluginDirectory,
				'languages'
			);
			fs.mkdirSync( destinationDirectory, { recursive: true } );

			for ( const file of languageFiles ) {
				fs.copyFileSync(
					path.join( languagesDirectory, file ),
					path.join( destinationDirectory, file )
				);
			}
		}
	}
}

/**
 * Recursively copy a source directory while excluding cache and staging paths.
 *
 * @param {string} source      Absolute source directory.
 * @param {string} destination Absolute destination directory.
 * @return {void}
 */
function copyDirectory( source, destination ) {
	fs.mkdirSync( destination, { recursive: true } );

	for ( const entry of fs.readdirSync( source, { withFileTypes: true } ) ) {
		if (
			entry.name === '.phpunit.cache' ||
			entry.name === '.phpunit.result.cache' ||
			entry.name.startsWith( '.staging' )
		) {
			continue;
		}
		const sourcePath = path.join( source, entry.name );
		const destinationPath = path.join( destination, entry.name );

		if ( entry.isDirectory() ) {
			copyDirectory( sourcePath, destinationPath );
		} else if ( entry.isFile() ) {
			fs.copyFileSync( sourcePath, destinationPath );
		}
	}
}

/**
 * Create the installation ZIP and corresponding SHA-256 checksum.
 *
 * @return {{archiveSize:number, digest:string}} Archive size and checksum.
 * @throws {Error} If the archive is missing, incomplete, empty, or too large.
 */
function createZip() {
	const zip = new AdmZip();
	zip.addLocalFolder( pluginDirectory, pluginSlug );
	zip.writeZip( archivePath );

	if (
		! fs.existsSync( archivePath ) ||
		fs.statSync( archivePath ).size === 0
	) {
		fail( 'The installation ZIP was not created or is empty.' );
	}

	const archive = new AdmZip( archivePath );
	const archiveEntries = new Set(
		archive.getEntries().map( ( entry ) => entry.entryName )
	);

	for ( const relativePath of requiredFiles ) {
		const zipPath = `${ pluginSlug }/${ relativePath }`;
		if ( ! archiveEntries.has( zipPath ) ) {
			fail( `The generated installation ZIP is missing: ${ zipPath }` );
		}
	}

	const archiveSize = fs.statSync( archivePath ).size;
	if ( archiveSize >= maxSizeBytes ) {
		fail( 'The installation ZIP exceeds the WordPress.org 10 MB limit.' );
	}

	const digest = crypto
		.createHash( 'sha256' )
		.update( fs.readFileSync( archivePath ) )
		.digest( 'hex' );
	fs.writeFileSync(
		checksumPath,
		`${ digest }  ${ pluginSlug }.zip\n`,
		'utf8'
	);

	return { archiveSize, digest };
}

try {
	for ( const relativePath of requiredFiles ) {
		const absolutePath = path.join( root, relativePath );
		if (
			! fs.existsSync( absolutePath ) ||
			! fs.statSync( absolutePath ).isFile()
		) {
			fail(
				`Cannot create the installation ZIP. Required file is missing: ${ relativePath }`
			);
		}
	}

	validateMetadata();
	copyPluginFiles();
	const { archiveSize, digest } = createZip();

	process.stdout.write(
		`Created ${ path.relative( root, archivePath ) } (${ archiveSize } bytes).\n`
	);
	process.stdout.write( `SHA-256: ${ digest }\n` );
} catch ( error ) {
	fs.rmSync( archivePath, { force: true } );
	fs.rmSync( checksumPath, { force: true } );
	process.stderr.write(
		`Unable to create the plugin ZIP: ${ error.message }\n`
	);
	process.exitCode = 1;
} finally {
	fs.rmSync( stagingDirectory, { recursive: true, force: true } );
}
