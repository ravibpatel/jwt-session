<?php

namespace ravibpatel\JWTSession;

use Exception;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use SensitiveParameter;
use SessionHandlerInterface;

class JWTSession implements SessionHandlerInterface
{
    const string ALGORITHM = 'HS512';

    private ?int $startedAt = null;

    /**
     * JWTSession constructor.
     *
     * @param  int  $maxLifetime  Minutes after which the session ends, even for an active user.
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        private readonly int $timeout,
        #[SensitiveParameter] private readonly string $secretKey,
        private readonly bool $expireOnClose = false,
        private readonly string $name = 'AUTH_BEARER',
        private readonly string $domain = '',
        private readonly string $sameSite = 'Lax',
        private readonly bool $secure = false,
        private readonly int $maxLifetime = 1440
    ) {
        // php-jwt rejects HS512 keys shorter than 64 bytes, so fail early with a clear message.
        if (strlen($secretKey) < 64) {
            throw new InvalidArgumentException('The secret key must be at least 64 bytes long.');
        }

        // A new session starts a minute in the past, so a shorter lifetime would expire every token at once.
        if ($maxLifetime < 2) {
            throw new InvalidArgumentException('The maximum lifetime must be at least 2 minutes.');
        }
    }

    /**
     * Set this object as the session save handler.
     * @link http://php.net/manual/en/function.session-set-save-handler.php
     *
     * @param  bool  $startSession
     *
     * @throws Exception
     */
    public function setSessionHandler(bool $startSession = true): void
    {
        if (session_status() != PHP_SESSION_NONE) {
            throw new Exception('Session already started!');
        }

        session_set_save_handler($this, true);
        // The session cookie is sent when the session closes, so output stays buffered from here on.
        ob_start();

        if ($startSession) {
            session_start();
        }
    }

    /**
     * Close the session
     *
     * Closes the current session. This function is automatically executed when
     * closing the session, or explicitly via session_write_close().
     *
     * @link https://php.net/manual/en/sessionhandlerinterface.close.php
     *
     * @return bool The return value (usually true on success, false on failure).
     * Note this value is returned internally to PHP for processing.
     */
    public function close(): bool
    {
        return true;
    }

    /**
     * Destroy a session
     *
     * Destroys a session. Called by session_regenerate_id() (with $destroy = true),
     * session_destroy() and when session_decode() fails.
     *
     * @link https://php.net/manual/en/sessionhandlerinterface.destroy.php
     *
     * @param  string  $id  The session ID being destroyed.
     *
     * @return bool The return value (usually true on success, false on failure).
     * Note this value is returned internally to PHP for processing.
     */
    public function destroy(string $id): bool
    {
        return $this->setCookie('', time() - 3600);
    }

    /**
     * Send a cookie
     *
     * @param  string  $value  The value of the cookie.
     * @param  int  $expires  The time the cookie expires. This is a Unix timestamp so is in number of seconds since the epoch.
     *
     * @return bool If output exists prior to calling this function, it will fail and return false.
     * If it successfully runs, it will return true. This does not indicate whether the user accepted the cookie.
     */
    private function setCookie(string $value, int $expires): bool
    {
        $sent = setcookie($this->name, $value, [
            'expires' => $expires,
            'path' => '/',
            'domain' => $this->domain,
            'samesite' => $this->sameSite,
            'secure' => $this->secure,
            'httponly' => true,
        ]);

        if ($sent) {
            // A session reopened later in this request must read the new token, not the one the request arrived with.
            $_COOKIE[$this->name] = $value;
        }

        return $sent;
    }

    /**
     * Cleanup old sessions
     *
     * Cleans up expired sessions. Called by session_start(), based on session.gc_divisor,
     * session.gc_probability and session.gc_maxlifetime settings.
     *
     * @link https://php.net/manual/en/sessionhandlerinterface.gc.php
     *
     * @param  int  $max_lifetime  Sessions that have not updated for the last max_lifetime seconds will be removed.
     *
     * @return int|false Returns the number of deleted sessions on success, or false on failure.
     * Note this value is returned internally to PHP for processing.
     */
    public function gc(int $max_lifetime): int|false
    {
        return 0;
    }

    /**
     * Initialize session
     *
     * Re-initialize existing session, or creates a new one. Called when a session starts or when
     * session_start() is invoked.
     *
     * @link https://php.net/manual/en/sessionhandlerinterface.open.php
     *
     * @param  string  $path  The path where to store/retrieve the session.
     * @param  string  $name  The session name.
     *
     * @return bool The return value (usually true on success, false on failure).
     * Note this value is returned internally to PHP for processing.
     */
    public function open(string $path, string $name): bool
    {
        return true;
    }

    /**
     * Read session data
     *
     * Reads the session data from the session storage, and returns the results.
     * Called right after the session starts or when session_start() is called.
     * Please note that before this method is called SessionHandlerInterface::open() is invoked.
     *
     * @link https://php.net/manual/en/sessionhandlerinterface.read.php
     *
     * @param  string  $id  The session id.
     *
     * @return string|false Returns an encoded string of the read data, or an empty string if no data is stored
     * for the session ID. Returning false reports a failure: session_start() then emits an E_WARNING and
     * returns false. Note this value is returned internally to PHP for processing.
     */
    public function read(string $id): string|false
    {
        $this->startedAt = null;
        $cookie = $_COOKIE[$this->name] ?? null;
        if (! is_string($cookie)) {
            // A cookie sent as an array, such as AUTH_BEARER[x], would make JWT::decode() throw a TypeError.
            return '';
        }

        try {
            $token = JWT::decode($cookie, new Key($this->secretKey, self::ALGORITHM));
            $this->startedAt = $token->nbf ?? null;

            return base64_decode($token->data ?? '', true) ?: '';
        } catch (Exception) {
            // An expired, tampered or malformed cookie means the session starts empty.
            return '';
        }
    }

    /**
     * Write session data
     *
     * Writes the session data to the session storage. Called by session_write_close(),
     * when session_register_shutdown() fails, or during a normal shutdown.
     * Note: SessionHandlerInterface::close() is called immediately after this function.
     *
     * @link https://php.net/manual/en/sessionhandlerinterface.write.php
     *
     * @param  string  $id  The session id.
     * @param  string  $data  The encoded session data. This data is the result of the PHP internally encoding
     * the $_SESSION superglobal to a serialized string and passing it as this parameter.
     * Please note sessions use an alternative serialization method.
     *
     * @return bool The return value (usually true on success, false on failure).
     * Note this value is returned internally to PHP for processing.
     */
    public function write(string $id, string $data): bool
    {
        $now = time();
        $tokenId = $id;
        // Backdated so that servers whose clock runs slightly behind still accept the token.
        $issuedAt = $now - 60;
        // A new session starts at the backdated issue time, so its nbf claim also passes on a slow clock.
        $notBefore = $this->startedAt ?? $issuedAt;
        // The session ends after the idle timeout or the maximum lifetime, whichever comes first.
        $expire = min($now + $this->timeout * 60, $notBefore + $this->maxLifetime * 60);
        $serverName = $this->domain;
        $token = [
            // Issued At: Time at which the JWT was issued
            'iat' => $issuedAt,
            // JWT ID: A unique identifier for the JWT
            'jti' => $tokenId,
            // Issuer: Server that issued the JWT
            'iss' => $serverName,
            // Not Before: The session's start, kept across rewrites so the maximum lifetime can end the session
            'nbf' => $notBefore,
            // Expiration Time: The expiration time on or after which the JWT MUST NOT be accepted for processing
            'exp' => $expire,
            // Session data, base64-encoded so binary values stay valid inside the token's JSON
            'data' => base64_encode($data),
        ];
        $jwt = JWT::encode($token, $this->secretKey, self::ALGORITHM);
        // Browsers drop a cookie over 4096 bytes, so fail loudly instead of losing the session without a trace.
        if (strlen("$this->name=$jwt") > 4096) {
            return false;
        }

        $time = strtotime('+2 years');
        if ($this->expireOnClose) {
            $time = 0;
        }
        return $this->setCookie($jwt, $time);
    }
}