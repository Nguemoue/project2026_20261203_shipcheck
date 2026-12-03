<?php

namespace App\Http\Controllers;

class CommentedController
{
    public function show(array $order): array
    {
        // dd($order);
        /* var_dump($order); */

        return $order;
    }
}
