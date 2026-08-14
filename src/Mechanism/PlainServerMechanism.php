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
 * The PLAIN server mechanism (RFC 4616).
 *
 * Client-first and single-shot: the client's only response is
 * `[authzid] NUL authcid NUL passwd`. The server looks up the stored secret via
 * {@see PasswordLookup} and compares in constant time; there is no further
 * challenge either way.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class PlainServerMechanism implements ServerMechanism
{
    private bool $complete = false;

    private string $authcid = '';

    private ?string $authzid = null;

    public function __construct(
        private readonly PasswordLookup $passwordLookup,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::Plain;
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
        // PLAIN is client-first; the server waits for the client's response.
        return Challenge::none();
    }

    public function step(Response $response): Challenge
    {
        if ($this->complete) {
            throw new MechanismException(
                'PLAIN exchange has already completed.'
            );
        }

        $parts = explode("\0", $response->octets());
        if (count($parts) !== 3) {
            throw new MechanismException(
                'PLAIN response is not [authzid] NUL authcid NUL passwd.'
            );
        }

        [$authzid, $authcid, $password] = $parts;

        $secret = $this->passwordLookup->password($authcid);
        if (!hash_equals($secret->reveal(), $password)) {
            throw new AuthenticationFailedException('PLAIN authentication failed.');
        }

        $this->authcid = $authcid;
        $this->authzid = $authzid === '' ? null : $authzid;
        $this->complete = true;

        return Challenge::none();
    }

    public function additionalData(): AdditionalData
    {
        // PLAIN carries no server additional data.
        return AdditionalData::none();
    }

    public function authorizationId(): string
    {
        if (!$this->complete) {
            throw new MechanismException(
                'The authorization identity is not available until the exchange completes.'
            );
        }

        return $this->authzid ?? $this->authcid;
    }
}
