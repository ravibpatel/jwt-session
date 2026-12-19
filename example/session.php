<?php
require_once __DIR__ . "/../vendor/autoload.php";

// Generate the key once with `bin2hex(random_bytes(32))` and keep it out of the code.
$JWTSession = new ravibpatel\JWTSession\JWTSession(20, getenv("JWT_SESSION_KEY"));
$JWTSession->setSessionHandler();
