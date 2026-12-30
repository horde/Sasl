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

use Horde\Sasl\Credentials\PasswordLookup;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Credentials\Secret;
use Horde\Sasl\Exception\AuthenticationFailedException;

/**
 * An in-memory {@see PasswordLookup} for tests.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
final class InMemoryPasswordLookup implements PasswordLookup
{
    /** @var array<string, string> */
    private array $passwords;

    /**
     * @param array<string, string> $passwords Map of authcid to plaintext
     *                                        password.
     */
    public function __construct(array $passwords)
    {
        $this->passwords = $passwords;
    }

    public function password(string $authcid): Secret
    {
        if (!isset($this->passwords[$authcid])) {
            throw new AuthenticationFailedException('Unknown user.');
        }

        return new PlainSecret($this->passwords[$authcid]);
    }
}
