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
use Horde\Sasl\Credentials\ExternalCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The EXTERNAL client mechanism (RFC 4422 §4).
 *
 * The identity comes from the channel — a client TLS certificate or IPsec —
 * so there is nothing to prove. Client-first and single-shot: the initial
 * response carries only the optional authorization identity (empty when the
 * caller wants to act as whatever identity the channel already established).
 * There is no challenge; the server replies only with success or failure.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ExternalClientMechanism implements ClientMechanism
{
    private bool $complete = false;

    public function __construct(
        private readonly ExternalCredentials $credentials,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::External;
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
        // The next server message is the success/failure outcome.
        $this->complete = true;

        $authzid = $this->credentials->authzid();

        return $authzid === null ? InitialResponse::empty() : InitialResponse::bytes($authzid);
    }

    public function step(Challenge $challenge): Response
    {
        throw new MechanismException(
            'EXTERNAL is single-shot; the server does not issue a challenge.'
        );
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // EXTERNAL carries no server additional data. Nothing to verify.
    }
}
