<?php

declare(strict_types=1);

/**
 * Copyright 2026 Horde LLC (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */

namespace Horde\Sasl\Credentials;

use InvalidArgumentException;

/**
 * The RFC 5802 §3 SCRAM database record for one user and hash algorithm.
 *
 * Per RFC 5802 §3, a compliant server never stores the salted password or the
 * plaintext — only `StoredKey` (`H(ClientKey)`) and `ServerKey`
 * (`HMAC(SaltedPassword, "Server Key")`), alongside the salt and iteration
 * count used to derive them. Verifying a client proof or producing the server
 * signature only needs these four values, never the password itself.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ScramCredential
{
    /**
     * @param string $salt      Raw (not base64-encoded) salt bytes.
     * @param int    $iterations PBKDF2 iteration count used to derive the keys.
     * @param string $storedKey Raw `H(ClientKey)` bytes.
     * @param string $serverKey Raw `HMAC(SaltedPassword, "Server Key")` bytes.
     */
    public function __construct(
        private readonly string $salt,
        private readonly int $iterations,
        private readonly string $storedKey,
        private readonly string $serverKey,
    ) {}

    /**
     * Derive a record from a plaintext password.
     *
     * Convenience for migrating existing plaintext-password stores or for
     * tests; a production credential store should compute and persist
     * `storedKey`/`serverKey` once at password-set time and never touch the
     * plaintext again.
     *
     * @param string $password   The plaintext password (already SASLprep'd by
     *                           the caller if needed).
     * @param string $salt       Raw salt bytes.
     * @param int    $iterations PBKDF2 iteration count.
     * @param string $hashAlgo   The PHP hash algorithm, e.g. 'sha1', 'sha256'.
     *
     * @throws InvalidArgumentException If $hashAlgo is empty or $iterations
     *                                   is not a positive integer.
     */
    public static function fromPassword(
        string $password,
        string $salt,
        int $iterations,
        string $hashAlgo,
    ): self {
        if ($hashAlgo === '' || $hashAlgo === '0') {
            throw new InvalidArgumentException('The hash algorithm must not be empty.');
        }

        if ($iterations < 1) {
            throw new InvalidArgumentException('The PBKDF2 iteration count must be a positive integer.');
        }

        $saltedPassword = hash_pbkdf2($hashAlgo, $password, $salt, $iterations, 0, true);
        $clientKey = hash_hmac($hashAlgo, 'Client Key', $saltedPassword, true);
        $storedKey = hash($hashAlgo, $clientKey, true);
        $serverKey = hash_hmac($hashAlgo, 'Server Key', $saltedPassword, true);

        return new self($salt, $iterations, $storedKey, $serverKey);
    }

    public function salt(): string
    {
        return $this->salt;
    }

    public function iterations(): int
    {
        return $this->iterations;
    }

    public function storedKey(): string
    {
        return $this->storedKey;
    }

    public function serverKey(): string
    {
        return $this->serverKey;
    }
}
