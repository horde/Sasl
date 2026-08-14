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

use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * A thin convenience wrapper driving a client SASL exchange to completion.
 *
 * The {@see ClientMechanism} contract is already enough for an adapter to drive
 * an exchange directly; this class exists only for adapters that would rather
 * hold "the mechanism for this connection" as one object instead of threading
 * the mechanism instance through their own state machine. It owns no framing —
 * the adapter still base64-encodes/decodes and speaks its protocol's wire
 * syntax; this only forwards to the wrapped mechanism.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ClientSession
{
    public function __construct(
        private readonly ClientMechanism $mechanism,
    ) {}

    /**
     * The mechanism name driving this session.
     */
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
     * The client-first response. Call once, before step().
     */
    public function initialResponse(): InitialResponse
    {
        return $this->mechanism->initialResponse();
    }

    /**
     * Consume a server challenge, produce the next client response.
     *
     * @throws MechanismException             If the challenge is malformed or
     *                                        arrives out of sequence.
     * @throws AuthenticationFailedException  If the challenge indicates the
     *                                        server rejected the exchange.
     */
    public function step(Challenge $challenge): Response
    {
        return $this->mechanism->step($challenge);
    }

    /**
     * Verify the server's additional data delivered with success.
     *
     * @throws AuthenticationFailedException If the server proof is invalid.
     */
    public function consumeAdditionalData(AdditionalData $data): void
    {
        $this->mechanism->consumeAdditionalData($data);
    }
}
