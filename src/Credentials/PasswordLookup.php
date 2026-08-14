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

use Horde\Sasl\Exception\AuthenticationFailedException;

/**
 * The server's credential-store seam for plaintext-password mechanisms.
 *
 * PLAIN and LOGIN verify by comparison; CRAM-MD5 (and DIGEST-MD5) must
 * recompute a keyed hash over the raw password, so both need the actual
 * secret rather than a one-way derivative. Implementations look the secret up
 * from wherever the server keeps it (a user database, an external auth
 * service, ...) — this interface only defines the shape the mechanisms need.
 *
 * This is the client-side {@see Secret} wrapper's mirror image: a `Secret` is
 * revealed by the *holder* of a credential to authenticate; a `PasswordLookup`
 * is consulted by the *verifier* to check one.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface PasswordLookup
{
    /**
     * The stored plaintext secret for an authentication identity.
     *
     * @param string $authcid The authentication identity to look up.
     *
     * @throws AuthenticationFailedException If the identity is unknown. Do not
     *                                       distinguish "unknown user" from
     *                                       "wrong password" in the exception
     *                                       message — that distinction is a
     *                                       user-enumeration side channel.
     */
    public function password(string $authcid): Secret;
}
