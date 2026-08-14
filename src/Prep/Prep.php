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

namespace Horde\Sasl\Prep;

use Horde\Sasl\Exception\StringPrepException;
use Horde\Stringprep\PrecisException;
use Horde\Stringprep\ProfileInterface;
use Horde\Stringprep\SaslPrepException;
use Horde\Stringprep\SaslPrepProfile;
use Horde\Stringprep\UsernameCaseMappedProfile;

/**
 * String preparation seam for the SASL mechanisms.
 *
 * Centralizes the horde/stringprep calls so mechanisms do not scatter profile
 * construction, and translates the library's SaslPrepException into the SASL
 * exception hierarchy. Passwords use SASLprep (RFC 4013); SCRAM usernames use the
 * PRECIS UsernameCaseMapped profile (RFC 8265).
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class Prep
{
    /**
     * Prepare a password/passphrase with SASLprep (RFC 4013).
     *
     * @throws StringPrepException If the input contains a prohibited codepoint.
     */
    public static function password(string $password): string
    {
        try {
            return (new SaslPrepProfile())->apply($password, ProfileInterface::MODE_STORE);
        } catch (SaslPrepException $e) {
            throw new StringPrepException(
                'Password failed SASLprep preparation: ' . $e->getMessage(),
                0,
                $e,
            );
        }
    }

    /**
     * Prepare a SCRAM username with the PRECIS UsernameCaseMapped profile
     * (RFC 8265).
     *
     * @throws StringPrepException If the input contains a prohibited codepoint.
     */
    public static function username(string $username): string
    {
        try {
            return (new UsernameCaseMappedProfile())->apply($username, ProfileInterface::MODE_STORE);
        } catch (PrecisException $e) {
            throw new StringPrepException(
                'Username failed PRECIS preparation: ' . $e->getMessage(),
                0,
                $e,
            );
        }
    }
}
