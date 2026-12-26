# WordPress PHP formatting setup for VS Code

`.editorconfig` controls basic editor behavior such as tabs, indentation width, line endings and trailing whitespace. It does **not** implement the complete WordPress PHP Coding Standards.

This setup uses PHP_CodeSniffer (PHPCS), WordPress Coding Standards (WPCS) and PHP Code Beautifier and Fixer (PHPCBF) to validate and automatically fix supported formatting issues.

## Requirements

- PHP CLI
- Composer
- Visual Studio Code
- VS Code extension: [PHP Sniffer](https://marketplace.visualstudio.com/items?itemName=wongjn.php-sniffer)

## Install project-local standards

Copy these files into the root of your WordPress plugin/theme repository:

- `.editorconfig`
- `.phpcs.xml.dist`
- `composer.json` (merge the `require-dev`, `config.allow-plugins` and `scripts` entries into an existing Composer file instead of overwriting it)
- `.vscode/settings.json`
- `.vscode/extensions.json`

Then run:

```powershell
composer install
```

The Composer installer plugin registers the WordPress Coding Standards rulesets with PHPCS. The VS Code extension detects `vendor/bin` automatically.

## Format PHP in VS Code

Install the recommended `wongjn.php-sniffer` extension, open the project folder, and reload VS Code. For PHP files, **Format Document** and format-on-save run PHPCBF using the project ruleset.

PHPCBF fixes only automatically fixable violations. It does not replace code review or resolve every PHPCS warning.

## Run checks manually

```powershell
composer phpcs
composer phpcbf
composer phpcs
```

Run `composer phpcs` before and after formatting. Review the PHPCBF diff before committing, because automatic fixes can change code layout and occasionally require manual follow-up.

## Important

Do not use a generic PHP formatter such as PSR-12 as the project's PHP formatter when the target is WordPress Coding Standards. The selected formatter must be PHPCBF configured with the repository's `.phpcs.xml.dist` ruleset.
