<?php
declare(strict_types=1);

require dirname(__DIR__) . '/shipcheck.php';

$failures = 0;
$checks = 0;

function check(bool $ok, string $message): void
{
    global $failures, $checks;
    $checks++;
    if ($ok) {
        return;
    }
    $failures++;
    fwrite(STDERR, "FAIL  {$message}\n");
}

function tally(array $findings): array
{
    $out = [];
    foreach ($findings as $finding) {
        $key = $finding['severity'] . ' ' . $finding['rule'];
        $out[$key] = ($out[$key] ?? 0) + 1;
    }
    ksort($out);
    return $out;
}

function ruleFiles(array $findings): array
{
    $out = [];
    foreach ($findings as $finding) {
        $out[$finding['rule']][] = $finding['file'];
    }
    return $out;
}

function removeTree(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if ($items === false) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $path = $dir . '/' . $item;
        if (is_dir($path)) {
            removeTree($path);
        } else {
            unlink($path);
        }
    }
    rmdir($dir);
}

$root = dirname(__DIR__);
$app = $root . '/tests/fixtures/app';
$clean = $root . '/tests/fixtures/clean';
$warnings = $root . '/tests/fixtures/warnings';

$lint = 0;
passthru(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($root . '/shipcheck.php'), $lint);
check($lint === 0, 'php -l shipcheck.php');

$appResult = scan($app, ['no_git' => true]);
$expected = [
    'block debug-config' => 2,
    'block debug-leftover' => 4,
    'block debug-package' => 1,
    'warn debug-comment' => 2,
    'warn debug-ini' => 1,
    'warn debug-package' => 1,
    'warn debug-print' => 1,
];
$got = tally($appResult['findings']);
check($got === $expected, "dirty fixture tally\n expected " . json_encode($expected) . "\n got      " . json_encode($got) . "\n" . json_encode($appResult['findings'], JSON_PRETTY_PRINT));

$byRule = ruleFiles($appResult['findings']);
$allFiles = [];
foreach ($byRule as $files) {
    foreach ($files as $file) {
        $allFiles[$file] = true;
    }
}
check(in_array('app/Http/Controllers/OrderController.php', $byRule['debug-leftover'] ?? [], true), 'order controller flagged');
check(in_array('app/Services/Checkout.php', $byRule['debug-leftover'] ?? [], true), 'ray flagged');
check(in_array('resources/views/orders/show.blade.php', $byRule['debug-leftover'] ?? [], true), 'blade flagged');
check(!isset($allFiles['app/Support/Address.php']), 'address traps stayed clean');
check(!isset($allFiles['app/Http/Controllers/LegacyController.php']), 'shipcheck-ignore worked');
check(!isset($allFiles['.env.example']), 'env example stayed clean');

$cleanResult = scan($clean, ['no_git' => true]);
check($cleanResult['findings'] === [], 'clean fixture has findings: ' . json_encode($cleanResult['findings']));

$warnResult = scan($warnings, ['no_git' => true]);
check(tally($warnResult['findings']) === ['warn debug-print' => 1], 'warnings fixture: ' . json_encode(tally($warnResult['findings'])));

$self = scan($root, ['no_git' => true]);
check($self['findings'] === [], 'repo scan is not clean: ' . json_encode($self['findings'], JSON_PRETTY_PRINT));

$withTests = scan($root, ['no_git' => true, 'include_tests' => true]);
check(tally($withTests['findings']) === [
    'block debug-config' => 2,
    'block debug-leftover' => 4,
    'block debug-package' => 1,
    'warn debug-comment' => 2,
    'warn debug-ini' => 1,
    'warn debug-package' => 1,
    'warn debug-print' => 2,
], 'include-tests tally: ' . json_encode(tally($withTests['findings'])));

$samples = [
    '    dd($order);',
    '    // dd($order);',
    '    /* var_dump($order); */',
    '    $note = "never call dd() here";',
    "    \$also = 'var_dump(\$x)';",
    '    return $report->dump();',
    '    return print_r($rows, true);',
    '    @dd($order)',
    '    public function dump(): string',
];
foreach ($samples as $sample) {
    $inCode = false;
    $inAll = false;
    $maskedCode = maskNonCode($sample, $inCode, true);
    $maskedAll = maskNonCode($sample, $inAll, false);
    check(strlen($maskedCode) === strlen($sample), 'mask length code: ' . $sample);
    check(strlen($maskedAll) === strlen($sample), 'mask length all: ' . $sample);
}

$blockIn = false;
$commentIn = false;
$codeMask = maskNonCode('    // dd($order);', $blockIn, true);
$allMask = maskNonCode('    // dd($order);', $commentIn, false);
check(matchOffsets(callPattern(blockCallNames()), $codeMask) === [], 'line comment is not executable');
check(matchOffsets(callPattern(blockCallNames()), $allMask) !== [], 'line comment is still visible to the comment pass');
check(isFunctionDeclaration('    public function dump(): string', 20), 'dump() declaration is recognized');

$aws = 'AK' . 'IA' . '1234567890ABCDEF';
$awsExample = 'AK' . 'IA' . 'IOSFODNN7EXAMPLE';
$stripe = 'sk' . '_live_' . '51H7kRealishValue0001';
$stripeTest = 'sk' . '_test_' . '51H7kRealishValue0001';
$github = 'gh' . 'p_' . str_repeat('a', 36);
$pem = '-----' . 'BEGIN ' . 'RSA ' . 'PRIVATE' . ' KEY' . '-----';
$publicPem = '-----' . 'BEGIN ' . 'PUBLIC' . ' KEY' . '-----';
$password = 'super' . 'secretpass';
$url = 'postgres://app:' . $password . '@db.internal/app';
$shortUrl = 'postgres://app:short@db.internal/app';
$openai = 'sk' . '-' . str_repeat('b', 32);

$secretDir = sys_get_temp_dir() . '/shipcheck-secrets-' . bin2hex(random_bytes(4));
mkdir($secretDir);
file_put_contents($secretDir . '/config.php', "<?php\nreturn ['key' => '{$aws}', 'stripe' => '{$stripe}', 'gh' => '{$github}'];\n");
file_put_contents($secretDir . '/example.php', "<?php\nreturn ['key' => '{$awsExample}'];\n");
file_put_contents($secretDir . '/keys.php', "<?php\n\$pem = \"{$pem}\\n\";\n\$pub = \"{$publicPem}\\n\";\n");
file_put_contents($secretDir . '/.env.production', "DATABASE_URL={$url}\nSAFE_URL={$shortUrl}\nOPENAI={$openai}\nSTRIPE_TEST={$stripeTest}\n");

try {
    $secretScan = scan($secretDir, ['no_git' => true]);
    $messages = array_column($secretScan['findings'], 'message');
    sort($messages);
    $want = [
        'AWS access key ID',
        'GitHub token',
        'OpenAI-style API key',
        'Private key',
        'Stripe live secret key',
        'URL with an embedded password',
    ];
    sort($want);
    check($messages === $want, 'secret messages: ' . json_encode($messages));

    $blob = json_encode($secretScan['findings']);
    foreach ([$aws, $stripe, $github, $pem, $password, $openai] as $forbidden) {
        check(!str_contains((string) $blob, $forbidden), 'redaction leaked a secret into findings');
    }
    check(
        str_contains((string) $blob, 'AKIA\\u2026EF') || str_contains((string) $blob, 'AKIA…EF'),
        'aws excerpt keeps only a short prefix: ' . $blob
    );
} finally {
    removeTree($secretDir);
}

$gitDir = sys_get_temp_dir() . '/shipcheck-git-' . bin2hex(random_bytes(4));
mkdir($gitDir);
file_put_contents($gitDir . '/ok.php', "<?php\necho \"ok\";\n");
file_put_contents($gitDir . '/new.php', "<?php\nray(\$cart);\n");
file_put_contents($gitDir . '/secret.php', "<?php\ndd(\$x);\n");
file_put_contents($gitDir . '/.gitignore', "secret.php\n");
file_put_contents($gitDir . '/.env', "APP_KEY=base64:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nAPP_DEBUG=true\n");
file_put_contents($gitDir . '/.env.example', "APP_DEBUG=true\nAPP_KEY=\n");
$git = 'git -c safe.directory=* -C ' . escapeshellarg($gitDir) . ' ';
shell_exec($git . 'init -q 2>/dev/null');
shell_exec($git . 'add ok.php .gitignore .env.example 2>/dev/null');

try {
    $gitScan = scan($gitDir);
    check(tally($gitScan['findings']) === [
        'block committed-env' => 1,
        'block debug-leftover' => 1,
    ], 'git scan tally: ' . json_encode(tally($gitScan['findings'])) . ' ' . json_encode($gitScan['findings']));
    $envFinding = null;
    foreach ($gitScan['findings'] as $finding) {
        if ($finding['rule'] === 'committed-env') {
            $envFinding = $finding;
        }
    }
    check($envFinding !== null && str_contains((string) $envFinding['message'], 'gitignore'), 'untracked env mentions gitignore');
    check($envFinding !== null && $envFinding['file'] === '.env', 'untracked env path');

    $forced = scan($gitDir, ['no_git' => true]);
    check(tally($forced['findings']) === ['block debug-leftover' => 2], 'no-git sees ignored file and skips committed-env: ' . json_encode(tally($forced['findings'])));
} finally {
    removeTree($gitDir);
}

$ignoreDir = sys_get_temp_dir() . '/shipcheck-ignore-' . bin2hex(random_bytes(4));
mkdir($ignoreDir);
file_put_contents($ignoreDir . '/skip-me.php', "<?php\ndd(\$x);\n");
file_put_contents($ignoreDir . '/keep.php', "<?php\necho 1;\n");
file_put_contents($ignoreDir . '/.shipcheckignore', "skip-me.php\n# comment\n");
$commentDir = $ignoreDir . '/block';
mkdir($commentDir);
file_put_contents($commentDir . '/note.php', "<?php\n/*\ndd(\$x);\n*/\necho 1;\n");
try {
    $ignored = scan($ignoreDir, ['no_git' => true]);
    check(tally($ignored['findings']) === ['warn debug-comment' => 1], 'ignore file + block comment: ' . json_encode(tally($ignored['findings'])) . json_encode($ignored['findings']));
} finally {
    removeTree($ignoreDir);
}

function runCli(string $script, array $args): array
{
    $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script);
    foreach ($args as $arg) {
        $cmd .= ' ' . escapeshellarg($arg);
    }
    exec($cmd . ' 2>&1', $out, $code);
    return [$code, implode("\n", $out)];
}

$script = $root . '/shipcheck.php';
[$code, $out] = runCli($script, ['--version']);
check($code === 0 && str_contains($out, SHIPCHECK_VERSION), 'version command');
[$code, $out] = runCli($script, ['--help']);
check($code === 0 && str_contains($out, 'Exit codes'), 'help command');
[$code, $out] = runCli($script, ['--not-a-flag']);
check($code === 2, 'unknown flag exits 2, got ' . $code);
[$code, $out] = runCli($script, [$app, '--no-git', '--no-color']);
check($code === 1 && str_contains($out, 'do not deploy') && str_contains($out, 'debug-leftover'), 'cli blocks the demo app: ' . $out);
[$code, $out] = runCli($script, [$clean, '--no-git', '--no-color']);
check($code === 0 && str_contains($out, 'clear to ship'), 'cli accepts the clean tree: ' . $out);
[$code, $out] = runCli($script, [$warnings, '--no-git', '--no-color']);
check($code === 0 && str_contains($out, 'warning'), 'warnings do not fail the build');
[$code, $out] = runCli($script, [$warnings, '--no-git', '--strict', '--no-color']);
check($code === 1, 'strict mode fails on warnings, got ' . $code);
[$code, $out] = runCli($script, [$root, '--no-git', '--no-color']);
check($code === 0, 'cli repo scan exits 0, got ' . $code . ' ' . $out);
[$code, $out] = runCli($script, ['/no/such/directory']);
check($code === 2, 'missing directory exits 2');

if ($failures > 0) {
    fwrite(STDERR, "\n{$failures} failed, {$checks} checks\n");
    exit(1);
}

fwrite(STDOUT, "ok  {$checks} checks\n");
exit(0);
