#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * shipcheck — fail the build before debug leftovers and leaked secrets ship.
 * Zero dependencies. PHP 8.0+.
 *
 *   php shipcheck.php .
 *   php shipcheck.php . --json
 *   php shipcheck.php . --strict
 */

const SHIPCHECK_VERSION = '1.0.0';

if (PHP_SAPI === 'cli' && isset($argv[0]) && realpath((string) $argv[0]) === realpath(__FILE__)) {
    exit(main($argv));
}

function main(array $argv): int
{
    $opts = parseArgs($argv);
    if (!empty($opts['error'])) {
        fwrite(STDERR, usage());
        return 2;
    }
    if ($opts['help']) {
        fwrite(STDOUT, usage());
        return 0;
    }
    if ($opts['version']) {
        fwrite(STDOUT, 'shipcheck ' . SHIPCHECK_VERSION . "\n");
        return 0;
    }

    $root = realpath($opts['path']);
    if ($root === false || !is_dir($root)) {
        fwrite(STDERR, "shipcheck: not a directory: {$opts['path']}\n");
        return 2;
    }

    $started = hrtime(true);
    $result = scan($root, [
        'no_git' => $opts['no_git'],
        'include_tests' => $opts['include_tests'],
    ]);
    $result['ms'] = (int) round((hrtime(true) - $started) / 1e6);

    $blocks = 0;
    $warns = 0;
    foreach ($result['findings'] as $finding) {
        if ($finding['severity'] === 'block') {
            $blocks++;
        } else {
            $warns++;
        }
    }

    if ($opts['json']) {
        fwrite(STDOUT, json_encode([
            'tool' => 'shipcheck',
            'version' => SHIPCHECK_VERSION,
            'ok' => $blocks === 0 && (!$opts['strict'] || $warns === 0),
            'path' => $root,
            'files' => $result['files'],
            'elapsed_ms' => $result['ms'],
            'blockers' => $blocks,
            'warnings' => $warns,
            'findings' => $result['findings'],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
    } else {
        $color = $opts['color'] && function_exists('stream_isatty') && stream_isatty(STDOUT);
        renderText($result, $blocks, $warns, $opts['strict'], $color);
    }

    if ($blocks > 0) {
        return 1;
    }
    if ($opts['strict'] && $warns > 0) {
        return 1;
    }
    return 0;
}

/**
 * @param array<int, string> $argv
 * @return array{path:string,json:bool,strict:bool,no_color:bool,color:bool,no_git:bool,include_tests:bool,help:bool,version:bool,error?:bool}
 */
function parseArgs(array $argv): array
{
    $opts = [
        'path' => '.',
        'json' => false,
        'strict' => false,
        'no_color' => false,
        'color' => true,
        'no_git' => false,
        'include_tests' => false,
        'help' => false,
        'version' => false,
    ];
    $paths = [];
    foreach (array_slice($argv, 1) as $arg) {
        switch ($arg) {
            case '--json':
                $opts['json'] = true;
                break;
            case '--strict':
                $opts['strict'] = true;
                break;
            case '--no-color':
                $opts['no_color'] = true;
                $opts['color'] = false;
                break;
            case '--no-git':
                $opts['no_git'] = true;
                break;
            case '--include-tests':
                $opts['include_tests'] = true;
                break;
            case '-h':
            case '--help':
                $opts['help'] = true;
                break;
            case '--version':
                $opts['version'] = true;
                break;
            default:
                if (str_starts_with($arg, '-')) {
                    fwrite(STDERR, "shipcheck: unknown option {$arg}\n");
                    $opts['error'] = true;
                } else {
                    $paths[] = $arg;
                }
        }
    }
    if (count($paths) > 1) {
        fwrite(STDERR, "shipcheck: too many paths\n");
        $opts['error'] = true;
    } elseif (isset($paths[0])) {
        $opts['path'] = $paths[0];
    }
    return $opts;
}

function usage(): string
{
    $version = SHIPCHECK_VERSION;
    return <<<TXT
shipcheck $version — catch debug leftovers and leaked secrets before deploy.

Usage:
  php shipcheck.php [path] [--json] [--strict] [--include-tests] [--no-git] [--no-color]

Exit codes:
  0  nothing blocking (warnings allowed unless --strict)
  1  blockers found, or warnings with --strict
  2  bad arguments

What it flags:
  block  dd / ddd / dump / var_dump / ray left in executable PHP or Blade
  warn   the same calls commented out, plus print_r, var_export, and the ds helper
  warn   display_errors forced on
  block  APP_DEBUG=true or APP_ENV=local in .env.production / .env.staging
  block  debugbar, clockwork, or dump-server in composer require
  warn   telescope or laravel-ray in composer require
  block  high-confidence secrets (cloud keys, private keys, URLs with passwords)
  block  a real .env that git is tracking or that is not gitignored

Quiet on purpose: no entropy scanning, vendor/node_modules/storage/tests skipped.
Put shipcheck-ignore on a line to suppress it. Paths in .shipcheckignore are skipped.

TXT;
}

/**
 * @param array{no_git?:bool,include_tests?:bool} $opt
 * @return array{files:int,findings:array<int,array<string,mixed>>}
 */
function scan(string $root, array $opt = []): array
{
    $root = realpath($root) ?: $root;
    $noGit = (bool) ($opt['no_git'] ?? false);
    $includeTests = (bool) ($opt['include_tests'] ?? false);

    $tracked = $noGit ? null : gitPaths($root, '-c');
    $untracked = $tracked === null ? null : (gitPaths($root, '-o --exclude-standard') ?? []);
    $rels = $tracked === null
        ? walkFiles($root)
        : array_values(array_unique(array_merge($tracked, $untracked ?? [])));

    $ignore = loadIgnore($root);
    $self = realpath(__FILE__);
    $findings = [];
    $scanned = 0;

    foreach ($rels as $rel) {
        $rel = ltrim(str_replace('\\', '/', $rel), '/');
        if ($rel === '' || str_ends_with($rel, '/')) {
            continue;
        }
        if (skippedPath($rel, $includeTests) || isIgnoredRel($rel, $ignore)) {
            continue;
        }
        $kind = fileKind($rel);
        if ($kind === 'skip') {
            continue;
        }
        $abs = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
        if (!is_file($abs)) {
            continue;
        }
        $size = filesize($abs);
        if ($size === false || $size > 1000000 || isBinaryFile($abs)) {
            continue;
        }
        if ($self !== false && realpath($abs) === $self) {
            continue;
        }

        $raw = file_get_contents($abs);
        if ($raw === false) {
            continue;
        }
        $scanned++;
        if ($kind === 'php') {
            $findings = array_merge($findings, scanPhp($rel, $raw));
        } elseif ($kind === 'env') {
            $findings = array_merge($findings, scanEnv($rel, $raw));
        } elseif ($kind === 'composer') {
            $findings = array_merge($findings, scanComposer($rel, $raw));
        } else {
            $findings = array_merge($findings, scanSecretsInText($rel, $raw));
        }
    }

    $findings = array_merge($findings, committedEnvFindings($tracked, $untracked));
    usort($findings, static function (array $a, array $b): int {
        $sa = $a['severity'] === 'block' ? 0 : 1;
        $sb = $b['severity'] === 'block' ? 0 : 1;
        return [$sa, $a['file'], $a['line'], $a['rule']] <=> [$sb, $b['file'], $b['line'], $b['rule']];
    });

    return ['files' => $scanned, 'findings' => $findings];
}

/**
 * @param array<int, string>|null $tracked
 * @param array<int, string>|null $untracked
 * @return array<int, array<string, mixed>>
 */
function committedEnvFindings(?array $tracked, ?array $untracked): array
{
    if ($tracked === null) {
        return [];
    }
    $findings = [];
    $seen = [];
    foreach ($tracked as $rel) {
        $rel = ltrim(str_replace('\\', '/', $rel), '/');
        if (!isRiskyEnv($rel) || isset($seen[$rel])) {
            continue;
        }
        $seen[$rel] = true;
        $findings[] = makeFinding(
            'block',
            'committed-env',
            $rel,
            1,
            'Env file is tracked by git. Remove it from the index and add it to .gitignore.',
            basename($rel)
        );
    }
    foreach ($untracked ?? [] as $rel) {
        $rel = ltrim(str_replace('\\', '/', $rel), '/');
        if (!isRiskyEnv($rel) || isset($seen[$rel])) {
            continue;
        }
        $seen[$rel] = true;
        $findings[] = makeFinding(
            'block',
            'committed-env',
            $rel,
            1,
            'Env file is not gitignored and can be committed by accident.',
            basename($rel)
        );
    }
    return $findings;
}

function isRiskyEnv(string $rel): bool
{
    $base = basename($rel);
    if (!str_starts_with($base, '.env')) {
        return false;
    }
    if (preg_match('/\.(?:example|sample|dist|template|testing|ci)$/', $base)) {
        return false;
    }
    return true;
}

function gitPaths(string $root, string $flags): ?array
{
    if (!canShell()) {
        return null;
    }
    $git = trim((string) shell_exec('command -v git 2>/dev/null'));
    if ($git === '') {
        return null;
    }
    $base = 'git -c safe.directory=* -C ' . escapeshellarg($root) . ' ';
    $inside = shell_exec($base . 'rev-parse --is-inside-work-tree 2>/dev/null');
    if (trim((string) $inside) !== 'true') {
        return null;
    }
    $raw = shell_exec($base . 'ls-files -z ' . $flags . ' 2>/dev/null');
    if ($raw === null || $raw === '') {
        return [];
    }
    $out = [];
    foreach (explode("\0", $raw) as $part) {
        if ($part !== '') {
            $out[] = $part;
        }
    }
    return $out;
}

function canShell(): bool
{
    if (!function_exists('shell_exec')) {
        return false;
    }
    $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
    return !in_array('shell_exec', $disabled, true);
}

/**
 * @return array<int, string>
 */
function walkFiles(string $root): array
{
    $root = rtrim($root, DIRECTORY_SEPARATOR);
    $heavy = [
        'vendor' => true,
        'node_modules' => true,
        '.git' => true,
        'storage' => true,
        'coverage' => true,
        '.phpunit.cache' => true,
        '.idea' => true,
        '.vscode' => true,
    ];
    $dirIt = new RecursiveDirectoryIterator(
        $root,
        FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
    );
    $filter = new RecursiveCallbackFilterIterator(
        $dirIt,
        static function ($current) use ($heavy): bool {
            if ($current->isDir() && isset($heavy[$current->getFilename()])) {
                return false;
            }
            return true;
        }
    );
    $files = [];
    $it = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY);
    foreach ($it as $file) {
        if (!$file->isFile()) {
            continue;
        }
        $rel = substr($file->getPathname(), strlen($root) + 1);
        $files[] = str_replace('\\', '/', $rel);
    }
    return $files;
}

function skippedPath(string $rel, bool $includeTests): bool
{
    $parts = explode('/', $rel);
    array_pop($parts);
    $skip = [
        'vendor' => true,
        'node_modules' => true,
        '.git' => true,
        'storage' => true,
        'coverage' => true,
        '.phpunit.cache' => true,
        '.idea' => true,
        '.vscode' => true,
    ];
    if (!$includeTests) {
        foreach (['tests', 'Tests', 'test', '__tests__'] as $name) {
            $skip[$name] = true;
        }
    }
    foreach ($parts as $i => $dir) {
        if (isset($skip[$dir])) {
            return true;
        }
        if ($dir === 'cache' && $i > 0 && $parts[$i - 1] === 'bootstrap') {
            return true;
        }
        if (($dir === 'build' || $dir === 'hot') && $i > 0 && $parts[$i - 1] === 'public') {
            return true;
        }
    }
    return false;
}

/**
 * @return array<int, string>
 */
function loadIgnore(string $root): array
{
    $path = $root . DIRECTORY_SEPARATOR . '.shipcheckignore';
    if (!is_file($path)) {
        return [];
    }
    $lines = file($path, FILE_IGNORE_NEW_LINES);
    if ($lines === false) {
        return [];
    }
    $out = [];
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            continue;
        }
        $out[] = str_replace('\\', '/', $line);
    }
    return $out;
}

/**
 * @param array<int, string> $patterns
 */
function isIgnoredRel(string $rel, array $patterns): bool
{
    foreach ($patterns as $pattern) {
        if (str_contains($pattern, '*')) {
            if (fnmatch($pattern, $rel)) {
                return true;
            }
            continue;
        }
        if (str_ends_with($pattern, '/')) {
            if (str_starts_with($rel, $pattern)) {
                return true;
            }
            continue;
        }
        if ($rel === $pattern || str_starts_with($rel, $pattern . '/')) {
            return true;
        }
    }
    return false;
}

function fileKind(string $rel): string
{
    $base = basename($rel);
    if ($base === 'composer.json') {
        return 'composer';
    }
    if (str_starts_with($base, '.env') || strtolower(pathinfo($base, PATHINFO_EXTENSION)) === 'env') {
        return 'env';
    }
    $ext = strtolower(pathinfo($base, PATHINFO_EXTENSION));
    if (in_array($ext, ['php', 'phtml', 'inc'], true) || str_ends_with(strtolower($base), '.blade.php')) {
        return 'php';
    }
    if (in_array($ext, ['yml', 'yaml', 'ini', 'conf', 'toml'], true)) {
        return 'text';
    }
    return 'skip';
}

function isBinaryFile(string $path): bool
{
    $handle = fopen($path, 'rb');
    if ($handle === false) {
        return true;
    }
    $chunk = fread($handle, 8192);
    fclose($handle);
    return $chunk !== false && str_contains($chunk, "\0");
}

/**
 * @return array<int, array<string, mixed>>
 */
function scanPhp(string $rel, string $raw): array
{
    $lines = preg_split("/\r\n|\n|\r/", $raw) ?: [];
    $inBlockCode = false;
    $inBlockAll = false;
    $findings = [];
    $blockNames = blockCallNames();
    $warnNames = warnCallNames();

    foreach ($lines as $i => $line) {
        $lineNo = $i + 1;
        $ignored = str_contains($line, 'shipcheck-ignore');
        $code = maskNonCode($line, $inBlockCode, true);
        $withComments = maskNonCode($line, $inBlockAll, false);
        if ($ignored) {
            continue;
        }

        $liveBlock = array_values(array_filter(
            matchOffsets(callPattern($blockNames), $code),
            static function (int $offset) use ($code): bool {
                return !isFunctionDeclaration($code, $offset);
            }
        ));
        $anyBlock = array_values(array_filter(
            matchOffsets(callPattern($blockNames), $withComments),
            static function (int $offset) use ($withComments): bool {
                return !isFunctionDeclaration($withComments, $offset);
            }
        ));

        if ($liveBlock !== []) {
            $findings[] = makeFinding(
                'block',
                'debug-leftover',
                $rel,
                $lineNo,
                'Debug call left in executable code. Remove it before deploy.',
                excerpt($line)
            );
        } elseif (array_diff($anyBlock, $liveBlock) !== []) {
            $findings[] = makeFinding(
                'warn',
                'debug-comment',
                $rel,
                $lineNo,
                'Commented-out debug call. Delete it so it cannot come back.',
                excerpt($line)
            );
        }

        $liveWarn = array_values(array_filter(
            matchOffsets(callPattern($warnNames), $code),
            static function (int $offset) use ($code): bool {
                return !isFunctionDeclaration($code, $offset);
            }
        ));
        $anyWarn = array_values(array_filter(
            matchOffsets(callPattern($warnNames), $withComments),
            static function (int $offset) use ($withComments): bool {
                return !isFunctionDeclaration($withComments, $offset);
            }
        ));
        $warned = false;
        foreach ($liveWarn as $offset) {
            $name = callNameAt($warnNames, $code, $offset);
            if ($name === null) {
                continue;
            }
            if (in_array($name, ['print_r', 'var_export'], true) && isStringifyDump($code, $offset, $name)) {
                continue;
            }
            $rule = $name === 'print_r' ? 'debug-print' : ($name === 'var_export' ? 'debug-export' : 'debug-ds');
            $findings[] = makeFinding(
                'warn',
                $rule,
                $rel,
                $lineNo,
                $name . '() looks like a debug leftover.',
                excerpt($line)
            );
            $warned = true;
            break;
        }
        if (!$warned && $liveWarn === [] && array_diff($anyWarn, $liveWarn) !== []) {
            $findings[] = makeFinding(
                'warn',
                'debug-comment',
                $rel,
                $lineNo,
                'Commented-out debug call. Delete it so it cannot come back.',
                excerpt($line)
            );
        }

        if (stripos($code, 'ini_set') !== false && displayErrorsOn($line)) {
            $findings[] = makeFinding(
                'warn',
                'debug-ini',
                $rel,
                $lineNo,
                'display_errors is forced on. Do not do this in production.',
                excerpt($line)
            );
        }

        $findings = array_merge($findings, secretsOnLine($rel, $lineNo, $line));
    }

    return $findings;
}

/**
 * @return array<int, string>
 */
function blockCallNames(): array
{
    return [
        'var_' . 'dump',
        'd' . 'dd',
        'd' . 'd',
        'du' . 'mp',
        'r' . 'ay',
    ];
}

/**
 * @return array<int, string>
 */
function warnCallNames(): array
{
    return [
        'print_' . 'r',
        'var_' . 'export',
        'd' . 's',
    ];
}

/**
 * @param array<int, string> $names
 */
function callPattern(array $names): string
{
    $body = implode('|', array_map(static function (string $name): string {
        return preg_quote($name, '/');
    }, $names));
    return '/(?<![\w>])(?<!::)(?:' . $body . ')\s*\(/';
}

/**
 * @return array<int, int>
 */
function matchOffsets(string $pattern, string $text): array
{
    if (!preg_match_all($pattern, $text, $matches, PREG_OFFSET_CAPTURE)) {
        return [];
    }
    $offsets = [];
    foreach ($matches[0] as $match) {
        $offsets[] = (int) $match[1];
    }
    return $offsets;
}

/**
 * @param array<int, string> $names
 */
function callNameAt(array $names, string $text, int $offset): ?string
{
    $slice = substr($text, $offset);
    foreach ($names as $name) {
        if (strncmp($slice, $name, strlen($name)) === 0) {
            return $name;
        }
    }
    return null;
}

function isFunctionDeclaration(string $masked, int $offset): bool
{
    $from = max(0, $offset - 24);
    $before = substr($masked, $from, $offset - $from);
    return (bool) preg_match('/\bfunction\s+$/', $before);
}

function isStringifyDump(string $masked, int $offset, string $name): bool
{
    $slice = substr($masked, $offset, 180);
    $quoted = preg_quote($name, '/');
    return (bool) preg_match('/^' . $quoted . '\s*\([^;\n]*,\s*true\b/i', $slice);
}

function displayErrorsOn(string $line): bool
{
    return (bool) preg_match(
        '/ini_set\s*\(\s*([\'"])display_errors\1\s*,\s*(?:1|true|([\'"])(?:1|On|true)\2)/i',
        $line
    );
}

/**
 * @return array<int, array<string, mixed>>
 */
function scanEnv(string $rel, string $raw): array
{
    $lines = preg_split("/\r\n|\n|\r/", $raw) ?: [];
    $findings = [];
    $production = isProductionEnv(basename($rel));
    foreach ($lines as $i => $line) {
        if (str_contains($line, 'shipcheck-ignore')) {
            continue;
        }
        $parsed = parseEnvLine($line);
        if ($production && $parsed !== null) {
            [$key, $value] = $parsed;
            if ($key === 'APP_DEBUG' && isTruthy($value)) {
                $findings[] = makeFinding(
                    'block',
                    'debug-config',
                    $rel,
                    $i + 1,
                    'APP_DEBUG is on in a production env file.',
                    excerpt($line)
                );
            }
            if ($key === 'APP_ENV' && strtolower($value) === 'local') {
                $findings[] = makeFinding(
                    'block',
                    'debug-config',
                    $rel,
                    $i + 1,
                    'APP_ENV=local in a production env file.',
                    excerpt($line)
                );
            }
        }
        $findings = array_merge($findings, secretsOnLine($rel, $i + 1, $line));
    }
    return $findings;
}

function isProductionEnv(string $base): bool
{
    return (bool) preg_match('/^\.env\.(?:prod|production|staging)(?:\.local)?$/', $base);
}

/**
 * @return array{0:string,1:string}|null
 */
function parseEnvLine(string $line): ?array
{
    $trim = trim($line);
    if ($trim === '' || str_starts_with($trim, '#')) {
        return null;
    }
    if (!preg_match('/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/', $trim, $matches)) {
        return null;
    }
    $value = trim($matches[2]);
    if ($value !== '' && ($value[0] === '"' || $value[0] === "'") && str_ends_with($value, $value[0]) && strlen($value) >= 2) {
        $value = substr($value, 1, -1);
    }
    return [$matches[1], $value];
}

function isTruthy(string $value): bool
{
    return in_array(strtolower($value), ['1', 'true', 'on', 'yes'], true);
}

/**
 * @return array<int, array<string, mixed>>
 */
function scanComposer(string $rel, string $raw): array
{
    $findings = [];
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        $findings[] = makeFinding('warn', 'composer-invalid', $rel, 1, 'composer.json is not valid JSON.', 'composer.json');
        return $findings;
    }
    $require = isset($data['require']) && is_array($data['require']) ? $data['require'] : [];
    $lines = preg_split("/\r\n|\n|\r/", $raw) ?: [];
    foreach (debugPackages() as $package => $meta) {
        if (!array_key_exists($package, $require)) {
            continue;
        }
        $lineNo = 1;
        foreach ($lines as $i => $line) {
            if (str_contains($line, $package)) {
                $lineNo = $i + 1;
                break;
            }
        }
        $findings[] = makeFinding($meta[0], 'debug-package', $rel, $lineNo, $meta[1], $package);
    }
    $findings = array_merge($findings, scanSecretsInText($rel, $raw));
    return $findings;
}

/**
 * @return array<string, array{0:string,1:string}>
 */
function debugPackages(): array
{
    return [
        'barryvdh/laravel-debugbar' => ['block', 'Debugbar is in require. Move it to require-dev so production cannot boot it.'],
        'itsgoingd/clockwork' => ['block', 'Clockwork is in require. Move it to require-dev.'],
        'beyondcode/laravel-dump-server' => ['block', 'laravel-dump-server is in require. Move it to require-dev.'],
        'spatie/laravel-ray' => ['warn', 'spatie/laravel-ray is in require. Prefer require-dev.'],
        'laravel/telescope' => ['warn', 'Telescope is in require. Gate it so it cannot run in production.'],
    ];
}

/**
 * @return array<int, array<string, mixed>>
 */
function scanSecretsInText(string $rel, string $raw): array
{
    $lines = preg_split("/\r\n|\n|\r/", $raw) ?: [];
    $findings = [];
    foreach ($lines as $i => $line) {
        if (str_contains($line, 'shipcheck-ignore')) {
            continue;
        }
        $findings = array_merge($findings, secretsOnLine($rel, $i + 1, $line));
    }
    return $findings;
}

/**
 * @return array<int, array<string, mixed>>
 */
function secretsOnLine(string $rel, int $lineNo, string $line): array
{
    $findings = [];
    foreach (secretRules() as $rule) {
        if (!preg_match_all($rule['pattern'], $line, $matches)) {
            continue;
        }
        foreach ($matches[0] as $value) {
            if (looksFake($value, $line)) {
                continue;
            }
            $findings[] = makeFinding(
                'block',
                'leaked-secret',
                $rel,
                $lineNo,
                $rule['message'],
                excerpt($line)
            );
        }
    }
    return $findings;
}

/**
 * High-confidence patterns only. Prefixes are concatenated so this file
 * does not contain a literal secret that hosting scanners would reject.
 *
 * @return array<int, array{id:string,pattern:string,message:string}>
 */
function secretRules(): array
{
    static $rules = null;
    if ($rules !== null) {
        return $rules;
    }

    $aws = 'AK' . 'IA';
    $gh = '(?:' . 'gh' . 'p_|' . 'gh' . 'o_|' . 'gh' . 'u_|' . 'gh' . 's_|' . 'gh' . 'r_)';
    $pat = 'github' . '_pat_';
    $stripe = '(?:' . 'sk' . '_live_|' . 'rk' . '_live_)';
    $slack = 'xo' . 'x';
    $google = 'AI' . 'za';
    $openai = 'sk' . '-';
    $gitlab = 'gl' . 'pat-';
    $npm = 'np' . 'm_';
    $pemBegin = '-----' . 'BEGIN ';
    $pemCore = 'PRIVATE' . ' KEY';
    $pemEnd = '-----';

    $rules = [
        [
            'id' => 'aws-access-key',
            'pattern' => '/\b' . $aws . '[0-9A-Z]{16}\b/',
            'message' => 'AWS access key ID',
        ],
        [
            'id' => 'github-token',
            'pattern' => '/\b' . $gh . '[A-Za-z0-9]{36,}\b/',
            'message' => 'GitHub token',
        ],
        [
            'id' => 'github-pat',
            'pattern' => '/\b' . $pat . '[A-Za-z0-9_]{20,}\b/',
            'message' => 'GitHub fine-grained personal access token',
        ],
        [
            'id' => 'stripe-live',
            'pattern' => '/\b' . $stripe . '[A-Za-z0-9]{16,}\b/',
            'message' => 'Stripe live secret key',
        ],
        [
            'id' => 'slack-token',
            'pattern' => '/\b' . $slack . '[baprs]-[A-Za-z0-9-]{10,}/',
            'message' => 'Slack token',
        ],
        [
            'id' => 'google-api',
            'pattern' => '/\b' . $google . '[0-9A-Za-z\-_]{35}\b/',
            'message' => 'Google API key',
        ],
        [
            'id' => 'openai-key',
            'pattern' => '/\b' . $openai . '(?:proj-)?[A-Za-z0-9][A-Za-z0-9_\-]{31,}(?![A-Za-z0-9_\-])/',
            'message' => 'OpenAI-style API key',
        ],
        [
            'id' => 'gitlab-pat',
            'pattern' => '/\b' . $gitlab . '[A-Za-z0-9\-_]{20,}(?![A-Za-z0-9\-_])/',
            'message' => 'GitLab personal access token',
        ],
        [
            'id' => 'npm-token',
            'pattern' => '/\b' . $npm . '[A-Za-z0-9]{36}\b/',
            'message' => 'npm token',
        ],
        [
            'id' => 'private-key',
            'pattern' => '/' . preg_quote($pemBegin, '/') . '(?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?' . preg_quote($pemCore, '/') . preg_quote($pemEnd, '/') . '/',
            'message' => 'Private key',
        ],
        [
            'id' => 'url-credential',
            'pattern' => '/[a-z][a-z0-9+\-.]*:\/\/[^\/\s:@]+:[^\/\s:@]{8,}@/i',
            'message' => 'URL with an embedded password',
        ],
    ];

    return $rules;
}

function looksFake(string $value, string $line): bool
{
    $hay = $value . "\n" . $line;
    if (preg_match('/example|placeholder|changeme|your[_-]?(?:key|token|secret)|redacted|dummy|sample|not[-_ ]?real|\*{4,}|<[^>\n]+>|\$\{[A-Z0-9_]+\}/i', $hay)) {
        return true;
    }
    if (preg_match('/^(.)\1{15,}$/', $value)) {
        return true;
    }
    return false;
}

function redactLine(string $line): string
{
    foreach (secretRules() as $rule) {
        $replaced = preg_replace_callback($rule['pattern'], static function (array $match): string {
            $secret = $match[0];
            $len = strlen($secret);
            if ($len <= 8) {
                return str_repeat('*', $len);
            }
            return substr($secret, 0, 4) . '…' . substr($secret, -2);
        }, $line);
        if (is_string($replaced)) {
            $line = $replaced;
        }
    }
    return $line;
}

function excerpt(string $line): string
{
    return trim(redactLine($line));
}

/**
 * Blank strings so debug calls inside quotes are ignored.
 * When $maskComments is true, comments are blanked too and offsets stay aligned.
 */
function maskNonCode(string $line, bool &$inBlock, bool $maskComments): string
{
    $out = '';
    $len = strlen($line);
    $i = 0;

    if ($inBlock) {
        $end = strpos($line, '*/');
        if ($end === false) {
            return $maskComments ? str_repeat(' ', $len) : $line;
        }
        $head = $end + 2;
        $out .= $maskComments ? str_repeat(' ', $head) : substr($line, 0, $head);
        $i = $head;
        $inBlock = false;
    }

    $quote = null;
    while ($i < $len) {
        $ch = $line[$i];
        $next = $i + 1 < $len ? $line[$i + 1] : '';

        if ($quote === null && $ch === '/' && $next === '*') {
            $end = strpos($line, '*/', $i + 2);
            if ($end === false) {
                $out .= $maskComments ? str_repeat(' ', $len - $i) : substr($line, $i);
                $inBlock = true;
                break;
            }
            $chunk = $end + 2 - $i;
            $out .= $maskComments ? str_repeat(' ', $chunk) : substr($line, $i, $chunk);
            $i += $chunk;
            continue;
        }

        if ($quote === null && $ch === '/' && $next === '/') {
            $out .= $maskComments ? str_repeat(' ', $len - $i) : substr($line, $i);
            break;
        }

        if ($quote === null && $ch === '#') {
            $out .= $maskComments ? str_repeat(' ', $len - $i) : substr($line, $i);
            break;
        }

        if ($quote === null && $ch === '{' && substr($line, $i, 4) === '{{--') {
            $end = strpos($line, '--}}', $i + 4);
            if ($end === false) {
                $out .= $maskComments ? str_repeat(' ', $len - $i) : substr($line, $i);
                break;
            }
            $chunk = $end + 4 - $i;
            $out .= $maskComments ? str_repeat(' ', $chunk) : substr($line, $i, $chunk);
            $i += $chunk;
            continue;
        }

        if ($quote === null && ($ch === '"' || $ch === "'")) {
            $quote = $ch;
            $out .= ' ';
            $i++;
            continue;
        }

        if ($quote !== null) {
            if ($ch === '\\' && $i + 1 < $len) {
                $out .= '  ';
                $i += 2;
                continue;
            }
            if ($ch === $quote) {
                $quote = null;
            }
            $out .= ' ';
            $i++;
            continue;
        }

        $out .= $ch;
        $i++;
    }

    if (strlen($out) < $len) {
        $out .= str_repeat(' ', $len - strlen($out));
    } elseif (strlen($out) > $len) {
        $out = substr($out, 0, $len);
    }
    return $out;
}

/**
 * @return array{severity:string,rule:string,file:string,line:int,message:string,excerpt:string}
 */
function makeFinding(string $severity, string $rule, string $file, int $line, string $message, string $excerptText): array
{
    return [
        'severity' => $severity,
        'rule' => $rule,
        'file' => $file,
        'line' => $line,
        'message' => $message,
        'excerpt' => $excerptText,
    ];
}

/**
 * @param array{files:int,findings:array<int,array<string,mixed>>,ms?:int} $result
 */
function renderText(array $result, int $blocks, int $warns, bool $strict, bool $color): void
{
    $bad = $blocks > 0 || ($strict && $warns > 0);
    $verdict = $bad ? 'do not deploy' : 'clear to ship';
    $title = 'shipcheck ' . SHIPCHECK_VERSION
        . '  ·  ' . $blocks . ' blocker' . ($blocks === 1 ? '' : 's')
        . ', ' . $warns . ' warning' . ($warns === 1 ? '' : 's')
        . '  ·  ' . $verdict;
    fwrite(STDOUT, paint($title, $bad ? '1;31' : '1;32', $color) . "\n");

    if ($result['findings'] === []) {
        fwrite(STDOUT, "\nNo debug leftovers, leaked secrets, or debug packages.\n");
    } else {
        fwrite(STDOUT, "\n");
        foreach ($result['findings'] as $finding) {
            $label = $finding['severity'] === 'block' ? 'BLOCK' : 'WARN ';
            $painted = $finding['severity'] === 'block'
                ? paint($label, '1;31', $color)
                : paint($label, '1;33', $color);
            $where = $finding['file'] . ':' . $finding['line'];
            fwrite(STDOUT, '  ' . $painted . '  ' . str_pad((string) $finding['rule'], 16) . '  ' . $where . "\n");
            fwrite(STDOUT, '         ' . $finding['message'] . "\n");
            if ((string) $finding['excerpt'] !== '') {
                fwrite(STDOUT, '         ' . $finding['excerpt'] . "\n");
            }
            fwrite(STDOUT, "\n");
        }
    }

    $ms = (int) ($result['ms'] ?? 0);
    fwrite(STDOUT, $result['files'] . ' files · ' . $ms . " ms\n");
}

function paint(string $text, string $code, bool $on): string
{
    if (!$on) {
        return $text;
    }
    return "\033[" . $code . 'm' . $text . "\033[0m";
}
