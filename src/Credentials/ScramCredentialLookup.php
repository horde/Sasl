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
 * The server's credential-store seam for the SCRAM family.
 *
 * Separate from {@see PasswordLookup} because SCRAM must never need the
 * plaintext password to verify a client (see {@see ScramCredential}), and
 * because the record is keyed by hash algorithm — a server offering both
 * SCRAM-SHA-1 and SCRAM-SHA-256 stores (or derives) a distinct salt/iteration
 * count/key pair per algorithm.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface ScramCredentialLookup
{
    /**
     * The stored SCRAM record for an authentication identity.
     *
     * @param string $authcid  The authentication identity to look up.
     * @param string $hashAlgo The PHP hash algorithm the negotiated mechanism
     *                         uses, e.g. 'sha1', 'sha256'.
     *
     * @throws AuthenticationFailedException If the identity (or a record for
     *                                       the requested hash algorithm) is
     *                                       unknown. Do not distinguish
     *                                       "unknown user" from "wrong
     *                                       password" — that is a
     *                                       user-enumeration side channel.
     */
    public function lookup(string $authcid, string $hashAlgo): ScramCredential;
}
