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
 * A credential the caller hands to a mechanism at authentication time.
 *
 * Credentials carry the identity; concrete types carry the secret (a password, a
 * token, or nothing for EXTERNAL). The library never persists a credential — the
 * caller constructs it from wherever it holds the secret, at the point of use.
 * Storage and at-rest encryption are the caller's concern.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface Credentials
{
    /**
     * The authentication identity (the login user).
     */
    public function authcid(): string;

    /**
     * The authorization identity to act as, or null to default to authcid.
     */
    public function authzid(): ?string;
}
