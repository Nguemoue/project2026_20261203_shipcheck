<?php

namespace App\Services;

class Checkout
{
    public function charge(array $cart): bool
    {
        ray($cart);

        return true;
    }

    public function dumpName(): string
    {
        return 'ok';
    }

    public function export(object $report): string
    {
        return $report->dump();
    }
}
