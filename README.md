# JWT-SESSION

Easily replace your existing session based authentication with JWT token-based authentication.

# Installation

Use composer to manage your dependencies and download JWT-SESSION:

```bash
composer require ravibpatel/jwt-session
```

## How to use

Just create the "session.php" file with the following content.

```php
require_once __DIR__ . "/vendor/autoload.php";

$JWTSession = new ravibpatel\JWTSession\JWTSession(20, getenv("JWT_SESSION_KEY"));
$JWTSession->setSessionHandler();
```

Now just include "session.php" file instead of using session_start() as shown below. 

~~session_start();~~

```php
require_once __DIR__ . "/session.php";
```

## Parameters accepted by JWTSession constructor

Pass the optional parameters by name to set only the ones you need:

```php
$JWTSession = new ravibpatel\JWTSession\JWTSession(20, getenv("JWT_SESSION_KEY"), secure: true, maxLifetime: 2880);
```

### 1. `$timeout` : int

Session timeout in minutes. Each request starts the timeout again.

### 2. `$secretKey` : string

This will be used to sign your session cookie. It must be at least 64 bytes long. Generate one with `bin2hex(random_bytes(32))` and keep it out of your code, for example in an environment variable.

### 3. `$expireOnClose` : bool

Set it to true if you want the session to expire when the user closes the browser otherwise set it to false. By default, it is set to false.

### 4. `$name` : string

If you are running multiple websites using this library on same domain then it is a good idea to set this to something else to avoid session collision. By default, it is set to "AUTH_BEARER".

### 5. `$domain` : string

By default, it is empty, so the session cookie is sent only to the host that set it. Set it to your domain, for example "example.com", to share the session with its subdomains.

### 6. `$sameSite` : string

The SameSite attribute of the session cookie: "Lax", "Strict" or "None". By default, it is set to "Lax". Browsers accept "None" only when `$secure` is true.

### 7. `$secure` : bool

Set it to true if your website runs on HTTPS, so the session cookie is never sent over plain HTTP. By default, it is set to false.

### 8. `$maxLifetime` : int

Minutes after which the session ends, even if the user stays active. It must be at least 2. By default, it is set to 1440 (one day).

`session_regenerate_id(true)`, for example at login, starts a new session, so the maximum lifetime starts over. `session_regenerate_id()` without `true` keeps the session's start time.

If your app regenerates the session ID on a timer, call `session_regenerate_id()` without `true`, or the maximum lifetime never ends the session. Leaving out `true` loses no protection, because an old token stays valid until it expires either way.

## Upgrading from 1.x

Version 2.0 can't read sessions saved by 1.x, so every user is logged out once after the upgrade. Check these changes before you upgrade:

* **PHP 8.3 or later is required.**
* **The secret key must be at least 64 bytes long.** A shorter key throws an `InvalidArgumentException` on every request. Generate a new key with `bin2hex(random_bytes(32))`.
* **firebase/php-jwt 7 replaces version 6.** If another package in your app only allows php-jwt 6 or older, update that package first. Your own code that uses php-jwt with keys shorter than the algorithm needs also fails under version 7.
* **Sessions end after one day, even for active users.** Pass a larger `$maxLifetime` to keep users logged in longer.
* **The session cookie is HttpOnly.** JavaScript can no longer read it, for example to send it to an API as a bearer token.
* **The token payload changed.** `data` is now base64-encoded, and `nbf` holds the time the session started. Update any other service that decodes the token.
* **Output is buffered from the moment `setSessionHandler()` runs, also with `false`.** Output is held until the request ends, because the session cookie has to be sent before any output. This applies even to a request that never starts a session. A page that sends a file should call `session_write_close()` and then `ob_end_flush()` before `readfile()`. A page that streams output should call `session_write_close()` first, then `ob_flush()` and `flush()` after each part.
* **`setSessionHandler()` returns `void`.** A subclass that overrides it must declare `: void` too.
* **The `$samesite` parameter is now `$sameSite`.** Code that passes it by name as `samesite:` must use `sameSite:` instead.

## Note

The JWT Token can't be tampered with, but it is readable. This library stores the JWT token into a cookie so it is recommended that you don't save sensitive data like passwords in it. Also, the cookie can store only 4093 bytes of data so you should not store lots of information in your session. The session data is base64-encoded inside the token, so it takes about a third more room than its raw size. A session that grows past the limit isn't saved, and PHP shows a "Failed to write session data" warning.

## Motivation

* [JSON Web Tokens (JWT) vs Sessions](https://float-middle.com/json-web-tokens-jwt-vs-sessions/)
* [byjg/jwt-session](https://github.com/byjg/jwt-session)