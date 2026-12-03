<?php

namespace App\Http\Controllers;

class OrderController
{
    public function show(int $id): array
    {
        $order = ['id' => $id];
        dd($order);

        return $order;
    }

    public function trace(array $payload): void
    {
        var_dump($payload);
    }
}
