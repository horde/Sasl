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

use Horde\Sasl\Credentials\PasswordLookup;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\ServerMechanism;

/**
 * The LOGIN server mechanism (non-standard, legacy-compat only).
 *
 * Server-first and two-step, mirroring {@see LoginClientMechanism}:
 * the server sends a "Username:" challenge, the client replies with the
 * authcid; the server sends a "Password:" challenge, the client replies with
 * the password, which is verified via {@see PasswordLookup}.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class LoginServerMechanism implements ServerMechanism
{
    private int $step = 0;

    private bool $complete = false;

    private string $authcid = '';

    public function __construct(
        private readonly PasswordLookup $passwordLookup,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::Login;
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
        return Challenge::bytes('Username:');
    }

    public function step(Response $response): Challenge
    {
        return match (++$this->step) {
            1 => $this->rememberUsername($response),
            2 => $this->verifyPassword($response),
            default => throw new MechanismException(
                'LOGIN exchange has already completed.'
            ),
        };
    }

    public function additionalData(): AdditionalData
    {
        // LOGIN carries no server additional data.
        return AdditionalData::none();
    }

    public function authorizationId(): string
    {
        if (!$this->complete) {
            throw new MechanismException(
                'The authorization identity is not available until the exchange completes.'
            );
        }

        return $this->authcid;
    }

    private function rememberUsername(Response $response): Challenge
    {
        $this->authcid = $response->octets();

        return Challenge::bytes('Password:');
    }

    private function verifyPassword(Response $response): Challenge
    {
        $secret = $this->passwordLookup->password($this->authcid);
        if (!hash_equals($secret->reveal(), $response->octets())) {
            throw new AuthenticationFailedException('LOGIN authentication failed.');
        }

        $this->complete = true;

        return Challenge::none();
    }
}
