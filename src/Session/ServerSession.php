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

namespace Horde\Sasl\Session;

use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\ServerMechanism;

/**
 * A thin convenience wrapper driving a server SASL exchange to completion.
 *
 * Mirrors {@see ClientSession}: the {@see ServerMechanism} contract is already
 * enough to drive an exchange directly, this just gives an adapter one object
 * to hold instead of threading the mechanism instance through its own state
 * machine. Owns no framing.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ServerSession
{
    public function __construct(
        private readonly ServerMechanism $mechanism,
    ) {}

    public function mechanismName(): MechanismName
    {
        return $this->mechanism->name();
    }

    public function role(): Role
    {
        return $this->mechanism->role();
    }

    public function usesChannelBinding(): bool
    {
        return $this->mechanism->usesChannelBinding();
    }

    /**
     * Has the exchange finished (success path)?
     */
    public function isComplete(): bool
    {
        return $this->mechanism->isComplete();
    }

    /**
     * The first challenge to send. Call once, before step().
     */
    public function initialChallenge(): Challenge
    {
        return $this->mechanism->initialChallenge();
    }

    /**
     * Consume a client response, produce the next challenge.
     *
     * @throws MechanismException             If the response is malformed.
     * @throws AuthenticationFailedException  If the credentials are rejected.
     */
    public function step(Response $response): Challenge
    {
        return $this->mechanism->step($response);
    }

    /**
     * The additional data to deliver with the success outcome, if any.
     */
    public function additionalData(): AdditionalData
    {
        return $this->mechanism->additionalData();
    }

    /**
     * The verified authorization identity, available after isComplete().
     */
    public function authorizationId(): string
    {
        return $this->mechanism->authorizationId();
    }
}
