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

namespace Horde\Sasl\Negotiation;

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Credentials\Credentials;
use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\MechanismName;

/**
 * Builds client-side mechanism instances.
 *
 * Split from the server factory so a client-only consumer (every Horde mail
 * client) never depends on server-construction code. `supports()` lets the
 * Negotiator skip mechanisms the held credential cannot drive — a bearer token
 * cannot feed SCRAM, a password cannot feed OAUTHBEARER.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface ClientMechanismFactory
{
    /**
     * The client mechanisms this build can construct.
     *
     * @return list<MechanismName>
     */
    public function available(): array;

    /**
     * Whether the mechanism can be driven with the given credential shape.
     */
    public function supports(MechanismName $mechanism, Credentials $credentials): bool;

    /**
     * Construct a client mechanism.
     *
     * @param MechanismName               $mechanism   The mechanism to build.
     * @param Credentials                 $credentials The credential to drive it.
     * @param ChannelBindingProvider|null $binding     Required for the
     *                                                 SCRAM-*-PLUS mechanisms.
     *
     * @throws UnsupportedMechanismException If this build cannot construct the
     *                                       mechanism, or it does not support the
     *                                       credential.
     */
    public function create(
        MechanismName $mechanism,
        Credentials $credentials,
        ?ChannelBindingProvider $binding = null,
    ): ClientMechanism;
}
