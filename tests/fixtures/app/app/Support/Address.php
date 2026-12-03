<?php

namespace App\Support;

function address(array $user): string
{
    $note = "never call dd() here";
    $also = 'var_dump($x)';
    $added = 1;

    return $user['city'] . $added . $note . $also;
}

function rows(array $rows): string
{
    return print_r($rows, true);
}
