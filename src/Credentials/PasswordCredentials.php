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

namespace Horde\Sasl\Credentials;

/**
 * Username-and-password credentials.
 *
 * Drives the password mechanisms: PLAIN, LOGIN, CRAM-MD5, DIGEST-MD5, and the
 * SCRAM family.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class PasswordCredentials implements Credentials
{
    public function __construct(
        private readonly string $authcid,
        private readonly Secret $password,
        private readonly ?string $authzid = null,
    ) {}

    public function authcid(): string
    {
        return $this->authcid;
    }

    public function authzid(): ?string
    {
        return $this->authzid;
    }

    /**
     * The password secret, revealed at the point of use by the mechanism.
     */
    public function password(): Secret
    {
        return $this->password;
    }
}
