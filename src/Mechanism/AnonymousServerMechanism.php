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

namespace Horde\Sasl\Mechanism;

use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\ServerMechanism;

/**
 * The ANONYMOUS server mechanism (RFC 4505).
 *
 * Client-first and single-shot: the server accepts the client's response
 * unconditionally — there is no credential to verify. The response, if any, is
 * RFC 4505 §3 "trace information" (an email address or opaque token) intended
 * only for the server's logs; {@see authorizationId()} surfaces it verbatim, or
 * the literal string `'anonymous'` when the client sent none, so a caller
 * always has a non-empty identity to log.
 *
 * The only validation applied is the RFC 4505 §3 wire constraint (no CR/LF, at
 * most 255 octets) — rejecting a malformed trace token is a protocol error,
 * not a rejected identity, since ANONYMOUS has no identity to reject.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class AnonymousServerMechanism implements ServerMechanism
{
    private bool $complete = false;

    private string $trace = '';

    public function name(): MechanismName
    {
        return MechanismName::Anonymous;
    }

    public function role(): Role
    {
        return Role::Server;
    }

    public function isComplete(): bool
    {
        return $this->complete;
    }

    public function usesChannelBinding(): bool
    {
        return false;
    }

    public function initialChallenge(): Challenge
    {
        // ANONYMOUS is client-first; the server waits for the client's response.
        return Challenge::none();
    }

    public function step(Response $response): Challenge
    {
        if ($this->complete) {
            throw new MechanismException(
                'ANONYMOUS exchange has already completed.'
            );
        }

        $trace = $response->octets();

        if (str_contains($trace, "\r") || str_contains($trace, "\n")) {
            throw new MechanismException(
                'ANONYMOUS trace information must not contain CR or LF.'
            );
        }

        if (strlen($trace) > 255) {
            throw new MechanismException(
                'ANONYMOUS trace information must not exceed 255 octets (RFC 4505 §3).'
            );
        }

        $this->trace = $trace;
        $this->complete = true;

        return Challenge::none();
    }

    public function additionalData(): AdditionalData
    {
        // ANONYMOUS carries no server additional data.
        return AdditionalData::none();
    }

    public function authorizationId(): string
    {
        if (!$this->complete) {
            throw new MechanismException(
                'The authorization identity is not available until the exchange completes.'
            );
        }

        return $this->trace === '' ? 'anonymous' : $this->trace;
    }
}
