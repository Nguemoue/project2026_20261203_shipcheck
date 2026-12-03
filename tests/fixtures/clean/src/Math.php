<?php

declare(strict_types=1);

function address(array $user): string
{
    return $user['city'] . ' additional';
}

function dumpName(): string
{
    return 'ok';
}

class Reporter
{
    public function dump(): string
    {
        return 'report';
    }
}

function run(Reporter $report): string
{
    $note = "never call dd() here";
    $also = 'var_dump($x)';
    $added = 1;

    return $report->dump() . print_r(['rows' => $added], true) . address(['city' => 'Yaounde']) . $note . $also;
}
