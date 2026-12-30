<?php


/**
 * Copyright 2026 The Horde Project (https://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL-2.1-only). If you
 * did not receive this file, see https://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @license  https://www.horde.org/licenses/lgpl21 LGPL-2.1-only
 */

declare(strict_types=1);

namespace Horde\Sasl\Test\Stub;

use Horde\Sasl\Credentials\ScramCredential;
use Horde\Sasl\Credentials\ScramCredentialLookup;
use Horde\Sasl\Exception\AuthenticationFailedException;

/**
 * An in-memory {@see ScramCredentialLookup} for tests.
 *
 * Derives records from plaintext passwords via
 * {@see ScramCredential::fromPassword()} for test convenience; a real
 * implementation would persist pre-derived records instead.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
final class InMemoryScramCredentialLookup implements ScramCredentialLookup
{
    /**
     * @param array<string, array{password: string, salt: string, iterations: int}> $users
     *        Map of authcid to plaintext password + raw salt + iteration count.
     */
    public function __construct(
        private readonly array $users,
    ) {}

    public function lookup(string $authcid, string $hashAlgo): ScramCredential
    {
        if (!isset($this->users[$authcid])) {
            throw new AuthenticationFailedException('Unknown user.');
        }

        $user = $this->users[$authcid];

        return ScramCredential::fromPassword(
            $user['password'],
            $user['salt'],
            $user['iterations'],
            $hashAlgo,
        );
    }
}
