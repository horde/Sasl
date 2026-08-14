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

use InvalidArgumentException;

/**
 * ANONYMOUS credentials (RFC 4505).
 *
 * There is no secret and nothing is verified — the server accepts the request
 * unconditionally. The only payload is an optional "trace information" token
 * (RFC 4505 §3): either an email address the user is willing to be reached at,
 * or an opaque string with no operational meaning, intended purely for the
 * server's logs. It stands in for {@see Credentials::authcid()} on the wire
 * since ANONYMOUS has no true authentication identity; {@see authzid()} is
 * always null — RFC 4505 has no authorization-identity concept.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class AnonymousCredentials implements Credentials
{
    /**
     * @param string $trace Optional trace information (RFC 4505 §3): an email
     *                      address or opaque string, no more than 255 octets,
     *                      and containing no CR or LF (the wire is one line).
     *
     * @throws InvalidArgumentException If the trace information is malformed.
     */
    public function __construct(
        private readonly string $trace = '',
    ) {
        if (str_contains($trace, "\r") || str_contains($trace, "\n")) {
            throw new InvalidArgumentException(
                'ANONYMOUS trace information must not contain CR or LF.'
            );
        }

        if (strlen($trace) > 255) {
            throw new InvalidArgumentException(
                'ANONYMOUS trace information must not exceed 255 octets (RFC 4505 §3).'
            );
        }
    }

    /**
     * The trace information, or '' if none was supplied.
     */
    public function authcid(): string
    {
        return $this->trace;
    }

    /**
     * Always null — RFC 4505 has no authorization-identity concept.
     */
    public function authzid(): ?string
    {
        return null;
    }
}
