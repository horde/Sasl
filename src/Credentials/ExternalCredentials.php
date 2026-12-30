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
 * EXTERNAL credentials (RFC 4422 §4).
 *
 * The identity comes from the channel — a client TLS certificate or IPsec — so
 * there is no secret and no authentication identity to send. Only an optional
 * authorization identity may be supplied, to request acting as a different user.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ExternalCredentials implements Credentials
{
    public function __construct(
        private readonly ?string $authzid = null,
    ) {}

    /**
     * Always empty — the channel, not this credential, supplies the identity.
     */
    public function authcid(): string
    {
        return '';
    }

    public function authzid(): ?string
    {
        return $this->authzid;
    }
}
