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
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;

/**
 * The client side of a SASL exchange.
 *
 * The client produces responses. All octets are raw — the adapter has already
 * un-framed and base64-decoded incoming data and will encode outgoing data. The
 * initial response is exposed separately from step() so the adapter can inline it
 * (SMTP, POP3, ManageSieve, IMAP with SASL-IR) or defer it (base IMAP4rev1).
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface ClientMechanism extends Mechanism
{
    /**
     * The client-first response. Call once, before step().
     *
     * none()  — server-first mechanism (e.g. CRAM-MD5); per RFC 4422 §5 the
     *           client MUST NOT send an initial response.
     * empty() — a genuine zero-length initial response is present.
     * bytes() — initial response octets.
     */
    public function initialResponse(): InitialResponse;

    /**
     * Consume a server challenge, produce the next client response.
     *
     * @param Challenge $challenge The server challenge (raw octets).
     *
     * @return Response The next client response (raw octets).
     *
     * @throws MechanismException             If the challenge is malformed or
     *                                        arrives out of sequence.
     * @throws AuthenticationFailedException  If the challenge indicates the
     *                                        server rejected the exchange.
     */
    public function step(Challenge $challenge): Response;

    /**
     * Verify the server's additional data delivered with success.
     *
     * For SCRAM this checks the server signature, detecting a server that does
     * not hold the shared secret. Mechanisms with no additional data accept
     * AdditionalData::none().
     *
     * @param AdditionalData $data The server's additional data (raw octets).
     *
     * @throws AuthenticationFailedException If the server proof is invalid.
     */
    public function consumeAdditionalData(AdditionalData $data): void;
}
