<?php

namespace App\Http\Controllers;

class LegacyController
{
    public function old(): string
    {
        dd('kept'); // shipcheck-ignore

        return 'ok';
    }
}
