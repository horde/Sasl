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

namespace Horde\Sasl;

use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;

/**
 * The server side of a SASL exchange.
 *
 * The mirror image of ClientMechanism: it issues challenges and verifies client
 * responses. No Horde consumer needs the server side today; the interface exists
 * so server mechanisms are additive, not a later redesign.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface ServerMechanism extends Mechanism
{
    /**
     * The first challenge to send. Call once, before step().
     *
     * none()  — client-first mechanism (SCRAM, PLAIN); the server waits for the
     *           client's first response.
     * empty() — a zero-length initial challenge (the client-first wire case,
     *           where the profile still sends a placeholder).
     * bytes() — server-first initial challenge octets (e.g. the CRAM-MD5 nonce).
     */
    public function initialChallenge(): Challenge;

    /**
     * Consume a client response, produce the next challenge.
     *
     * A returned Challenge::none() signals no further challenge follows — the
     * exchange has verified and isComplete() is now true.
     *
     * @param Response $response The client response (raw octets).
     *
     * @return Challenge The next server challenge, or none() when done.
     *
     * @throws MechanismException             If the response is malformed.
     * @throws AuthenticationFailedException  If the credentials are rejected.
     */
    public function step(Response $response): Challenge;

    /**
     * The additional data to deliver with the success outcome, if any.
     *
     * For SCRAM this is the server signature. Mechanisms with none return
     * AdditionalData::none().
     */
    public function additionalData(): AdditionalData;

    /**
     * The verified authorization identity, available after isComplete().
     */
    public function authorizationId(): string;
}
