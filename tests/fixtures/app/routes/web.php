<?php

use Illuminate\Support\Facades\Route;

Route::get('/health', function () {
    print_r(['ok' => true]);

    return 'ok';
});
