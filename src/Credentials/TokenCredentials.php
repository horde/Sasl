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

/**
 * Bearer-token credentials.
 *
 * Drives the token mechanisms: OAUTHBEARER (RFC 7628) and XOAUTH2. The token is
 * the full bearer token; the mechanism wraps it in the mechanism-specific
 * framing.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class TokenCredentials implements Credentials
{
    public function __construct(
        private readonly string $authcid,
        private readonly Secret $token,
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
     * The bearer token, revealed at the point of use by the mechanism.
     */
    public function token(): Secret
    {
        return $this->token;
    }
}
