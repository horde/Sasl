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

namespace Horde\Sasl;

use Horde\Sasl\Exception\MechanismException;

/**
 * Base64 codec for the text SASL profiles, with the "=" empty-payload convention.
 *
 * This is the single codec concern the four line-oriented protocols (IMAP, POP3,
 * SMTP, ManageSieve) share. Per RFC 4959/4954 an empty SASL payload is encoded as
 * a bare "=" so the wire can distinguish "present but empty" from "absent". This
 * helper does not know framing (continuation markers, literals) — that stays in
 * each adapter.
 *
 * Binary (LDAP) and XML (XMPP) profiles do not use this helper at all.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class Base64
{
    /** The RFC 4959/4954 encoding of a present-but-empty payload. */
    public const EMPTY_PAYLOAD = '=';

    /**
     * Encode raw octets to a base64 line token.
     *
     * @param string $octets Raw octets. An empty string yields the "=" token,
     *                        per the empty-payload convention.
     */
    public static function encode(string $octets): string
    {
        return $octets === '' ? self::EMPTY_PAYLOAD : base64_encode($octets);
    }

    /**
     * Decode a base64 line token to raw octets.
     *
     * @param string $token The wire token. The "=" token decodes to an empty
     *                       string.
     *
     * @throws MechanismException If the token is not valid base64.
     */
    public static function decode(string $token): string
    {
        if ($token === self::EMPTY_PAYLOAD || $token === '') {
            return '';
        }

        $decoded = base64_decode($token, true);
        if ($decoded === false) {
            throw new MechanismException('Malformed base64 in SASL exchange.');
        }

        return $decoded;
    }
}
