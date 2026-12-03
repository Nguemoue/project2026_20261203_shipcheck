# shipcheck

**Le `dd($user)` que tu as oublié est déjà en production.**

Un seul fichier PHP. Zéro dépendance. Il fait échouer le build quand un reste de debug, un secret ou un paquet local-only est sur le point de partir.

**The debug call you forgot is already in production.** One PHP file, no Composer, no config. `shipcheck` fails the build when leftover debug, a leaked secret, or a local-only package is about to ship.

```bash
php shipcheck.php .
```

```text
shipcheck 1.0.0  ·  7 blockers, 5 warnings  ·  do not deploy

  BLOCK  debug-leftover    app/Http/Controllers/OrderController.php:10
         Debug call left in executable code. Remove it before deploy.
         dd($order);

  BLOCK  debug-config      .env.production:3
         APP_DEBUG is on in a production env file.
         APP_DEBUG=true

  BLOCK  debug-package     composer.json:6
         Debugbar is in require. Move it to require-dev so production cannot boot it.
         barryvdh/laravel-debugbar

  WARN   debug-comment     app/Http/Controllers/CommentedController.php:9
         Commented-out debug call. Delete it so it cannot come back.
         // dd($order);

7 blockers, 5 warnings. Exit code 1.
```

A real key is reported redacted, never in full: `AKIA…EF`. Nothing is uploaded.

## Try the demo

```bash
git clone https://github.com/Nguemoue/project2026_20261203_shipcheck.git
cd project2026_20261203_shipcheck
php shipcheck.php tests/fixtures/app
php tests/run.php
```

Or drop the file into any project:

```bash
curl -fsSL https://raw.githubusercontent.com/Nguemoue/project2026_20261203_shipcheck/main/shipcheck.php -o shipcheck.php
php shipcheck.php .
```

## Why it exists

Laravel deploys die in public for boring reasons: a `dd()` left in a controller, `APP_DEBUG=true` in `.env.production`, `barryvdh/laravel-debugbar` in `require`, or an AWS key committed next to them. Those screenshots travel. This is the check you run before they do.

## What it catches

| Rule | Level | Catch |
| --- | --- | --- |
| `debug-leftover` | block | `dd`, `ddd`, `dump`, `var_dump`, `ray` in PHP or Blade |
| `debug-comment` | warn | the same calls, commented out |
| `debug-print` / `debug-export` / `debug-ds` | warn | `print_r` and `var_export` (unless they return a string with `, true`), and `ds()` |
| `debug-ini` | warn | `display_errors` forced on |
| `debug-config` | block | `APP_DEBUG=true` or `APP_ENV=local` in `.env.production`, `.env.prod`, `.env.staging` |
| `debug-package` | block or warn | debugbar, clockwork, dump-server (block); telescope, laravel-ray (warn) when they sit in `require` |
| `leaked-secret` | block | AWS key IDs, GitHub / GitLab / npm / Slack / Google / OpenAI-style tokens, Stripe live keys, private keys, URLs with a password |
| `committed-env` | block | a real `.env` that git tracks, or that is not gitignored |

It does **not** entropy-scan. Random 40-character strings and local `APP_KEY` values stay quiet, so you can run it on a real Laravel tree without a wall of false positives.

Calls inside strings are ignored. `->dump()` and `::dump()` are ignored. `print_r($rows, true)` is ignored. `tests/`, `vendor/`, `node_modules/`, `storage/`, and `public/build` are skipped. Pass `--include-tests` if you want the test suite scanned too.

## CI

Exit code `1` means do not deploy. Warnings alone exit `0` unless you pass `--strict`.

```yaml
- name: Install PHP
  run: sudo apt-get update && sudo apt-get install -y php-cli
- name: shipcheck
  run: php shipcheck.php .
```

JSON works for bots:

```bash
php shipcheck.php . --json
```

## Silence a line

```php
dd($legacy); // shipcheck-ignore
```

Or ignore paths from the project root in `.shipcheckignore` (one prefix or `fnmatch` pattern per line).

## Limits

This is a fast gate, not a security audit. Heredocs are not masked. It will not find a novel token format it does not know. Pair it with your host's secret scanner if you need that.

PHP 8.0+. No extensions required.

## License

MIT, see [LICENSE](LICENSE).
