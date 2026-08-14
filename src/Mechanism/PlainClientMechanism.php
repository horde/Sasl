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
use Horde\Sasl\Prep\Prep;
use Horde\Sasl\Role;

/**
 * The PLAIN client mechanism (RFC 4616).
 *
 * Client-first and single-shot: the entire credential is sent as the initial
 * response `[authzid] NUL authcid NUL passwd`, with authcid and passwd (and
 * authzid, if present) prepared via SASLprep. The server replies only with
 * success or failure — there is no challenge, so step() must never be called.
 *
 * PLAIN sends the password in the clear; it is only safe over TLS, which the
 * SaslPolicy enforces at negotiation time.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class PlainClientMechanism implements ClientMechanism
{
    private bool $complete = false;

    public function __construct(
        private readonly PasswordCredentials $credentials,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::Plain;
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
        $authzid = $this->credentials->authzid();
        $message = ($authzid === null ? '' : Prep::password($authzid))
            . "\0" . Prep::password($this->credentials->authcid())
            . "\0" . Prep::password($this->credentials->password()->reveal());

        // The mechanism has delivered everything; the next server message is the
        // success/failure outcome, which the adapter maps to isComplete().
        $this->complete = true;

        return InitialResponse::bytes($message);
    }

    public function step(Challenge $challenge): Response
    {
        throw new MechanismException(
            'PLAIN is single-shot; the server does not issue a challenge.'
        );
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // PLAIN carries no server additional data. Nothing to verify.
    }
}
