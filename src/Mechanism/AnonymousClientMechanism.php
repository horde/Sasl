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

namespace Horde\Sasl\Mechanism;

use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Credentials\AnonymousCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The ANONYMOUS client mechanism (RFC 4505).
 *
 * Client-first and single-shot: the initial response is the optional trace
 * information (an email address or opaque logging token), or a genuine
 * zero-length response when the caller supplies none. Nothing is verified;
 * the next server message is the success/failure outcome.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class AnonymousClientMechanism implements ClientMechanism
{
    private bool $complete = false;

    public function __construct(
        private readonly AnonymousCredentials $credentials,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::Anonymous;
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

        $trace = $this->credentials->authcid();

        return $trace === '' ? InitialResponse::empty() : InitialResponse::bytes($trace);
    }

    public function step(Challenge $challenge): Response
    {
        throw new MechanismException(
            'ANONYMOUS is single-shot; the server does not issue a challenge.'
        );
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // ANONYMOUS carries no server additional data. Nothing to verify.
    }
}
