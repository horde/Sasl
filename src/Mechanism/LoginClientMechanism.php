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

use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The LOGIN client mechanism (non-standard, legacy-compat only).
 *
 * LOGIN has no IANA registration or RFC; it is a de-facto convention from early
 * SMTP/POP3/IMAP AUTH implementations. It is server-first and two-step: the
 * server sends two challenges (conventionally "Username:" and "Password:", but
 * the client does not inspect their content — only the sequence matters) and the
 * client replies with the username, then the password, in the clear.
 *
 * Never preferred by {@see \Horde\Sasl\Negotiation\SaslPolicy::secureDefaults()};
 * only usable over TLS and only for servers that offer nothing better.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class LoginClientMechanism implements ClientMechanism
{
    private int $step = 0;

    private bool $complete = false;

    public function __construct(
        private readonly PasswordCredentials $credentials,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::Login;
    }

    public function role(): Role
    {
        return Role::Client;
    }

    public function isComplete(): bool
    {
        return $this->complete;
    }

    public function usesChannelBinding(): bool
    {
        return false;
    }

    public function initialResponse(): InitialResponse
    {
        // LOGIN is server-first; per RFC 4422 §5 the client MUST NOT send an
        // initial response.
        return InitialResponse::none();
    }

    public function step(Challenge $challenge): Response
    {
        return match (++$this->step) {
            1 => Response::bytes($this->credentials->authcid()),
            2 => $this->finalResponse(),
            default => throw new MechanismException(
                'LOGIN exchange has already completed.'
            ),
        };
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // LOGIN carries no server additional data. Nothing to verify.
    }

    private function finalResponse(): Response
    {
        // The password is the last thing the client sends; the next server
        // message is the success/failure outcome.
        $this->complete = true;

        return Response::bytes($this->credentials->password()->reveal());
    }
}
