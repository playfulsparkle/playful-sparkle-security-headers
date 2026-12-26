'use strict';

const crypto = require( 'crypto' );
const fs = require( 'fs' );
const path = require( 'path' );
const { spawnSync } = require( 'child_process' );

const root = path.resolve( __dirname, '..' );
const pluginSlug = 'ps-security-headers';
const distDirectory = path.join( root, 'dist' );
const stagingDirectory = path.join( distDirectory, '.staging' );
const pluginDirectory = path.join( stagingDirectory, pluginSlug );
const archivePath = path.join( distDirectory, `${ pluginSlug }.zip` );
const checksumPath = `${ archivePath }.sha256`;

const requiredFiles = [
	'ps-security-headers.php',
	'includes/class-pssh-settings.php',
	'includes/class-pssh-headers.php',
	'includes/class-pssh-server-delivery.php',
	'includes/class-pssh-reports.php',
	'includes/class-pssh-admin.php',
	'uninstall.php',
	'assets/js/admin-settings.js',
	'assets/css/admin.css',
	'readme.txt',
	'LICENSE',
];

function fail( message ) {
	process.stderr.write( `${ message }\n` );
	fs.rmSync( stagingDirectory, { recursive: true, force: true } );
	process.exit( 1 );
}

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

fs.mkdirSync( distDirectory, { recursive: true } );
fs.rmSync( stagingDirectory, { recursive: true, force: true } );
fs.mkdirSync( pluginDirectory, { recursive: true } );

for ( const relativePath of requiredFiles ) {
	const source = path.join( root, relativePath );
	const destination = path.join( pluginDirectory, relativePath );
	fs.mkdirSync( path.dirname( destination ), { recursive: true } );
	fs.copyFileSync( source, destination );
}

const languagesDirectory = path.join( root, 'languages' );
if ( fs.existsSync( languagesDirectory ) ) {
	const languageFiles = fs
		.readdirSync( languagesDirectory )
		.filter(
			( name ) => name !== '.gitkeep' && /\.(?:mo|po)$/i.test( name )
		);

	if ( languageFiles.length > 0 ) {
		const destination = path.join( pluginDirectory, 'languages' );
		fs.mkdirSync( destination, { recursive: true } );
		for ( const file of languageFiles ) {
			fs.copyFileSync(
				path.join( languagesDirectory, file ),
				path.join( destination, file )
			);
		}
	}
}

fs.rmSync( archivePath, { force: true } );
fs.rmSync( checksumPath, { force: true } );

const isWindows = process.platform === 'win32';
let result;

if ( isWindows ) {
	const quote = ( value ) => value.replace( /'/g, "''" );
	const command = [
		"$ErrorActionPreference = 'Stop'",
		`Compress-Archive -Path '${ quote( pluginDirectory ) }' -DestinationPath '${ quote( archivePath ) }' -CompressionLevel Optimal -Force`,
	].join( '; ' );

	result = spawnSync(
		'powershell.exe',
		[ '-NoProfile', '-NonInteractive', '-Command', command ],
		{
			cwd: root,
			stdio: 'inherit',
			windowsHide: true,
		}
	);
} else {
	result = spawnSync( 'zip', [ '-qr', archivePath, pluginSlug ], {
		cwd: stagingDirectory,
		stdio: 'inherit',
	} );
}

if ( result.error ) {
	fail( `Unable to create the plugin ZIP: ${ result.error.message }` );
}
if ( result.status !== 0 ) {
	fail( `ZIP creation failed with exit code ${ result.status ?? 1 }.` );
}
if ( ! fs.existsSync( archivePath ) || fs.statSync( archivePath ).size === 0 ) {
	fail( 'The installation ZIP was not created or is empty.' );
}

const verifyDirectory = path.join( stagingDirectory, 'verify' );
fs.mkdirSync( verifyDirectory, { recursive: true } );

if ( isWindows ) {
	const quote = ( value ) => value.replace( /'/g, "''" );
	const command = [
		"$ErrorActionPreference = 'Stop'",
		`Expand-Archive -LiteralPath '${ quote( archivePath ) }' -DestinationPath '${ quote( verifyDirectory ) }' -Force`,
	].join( '; ' );
	result = spawnSync(
		'powershell.exe',
		[ '-NoProfile', '-NonInteractive', '-Command', command ],
		{
			cwd: root,
			stdio: 'inherit',
			windowsHide: true,
		}
	);
} else {
	result = spawnSync( 'unzip', [ '-t', archivePath ], {
		cwd: root,
		stdio: 'inherit',
	} );
	if ( result.status === 0 ) {
		result = spawnSync(
			'unzip',
			[ '-q', archivePath, '-d', verifyDirectory ],
			{
				cwd: root,
				stdio: 'inherit',
			}
		);
	}
}

if ( result.error || result.status !== 0 ) {
	fail( 'The generated ZIP could not be verified or extracted.' );
}

for ( const relativePath of requiredFiles ) {
	const extracted = path.join( verifyDirectory, pluginSlug, relativePath );
	if ( ! fs.existsSync( extracted ) ) {
		fail(
			`The generated ZIP is missing: ${ pluginSlug }/${ relativePath }`
		);
	}
}

const digest = crypto
	.createHash( 'sha256' )
	.update( fs.readFileSync( archivePath ) )
	.digest( 'hex' );
fs.writeFileSync( checksumPath, `${ digest }  ${ pluginSlug }.zip\n`, 'utf8' );

const archiveSize = fs.statSync( archivePath ).size;
fs.rmSync( stagingDirectory, { recursive: true, force: true } );

process.stdout.write(
	`Created ${ path.relative( root, archivePath ) } (${ archiveSize } bytes).\n`
);
process.stdout.write( `SHA-256: ${ digest }\n` );
