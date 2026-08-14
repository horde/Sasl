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
use Horde\Sasl\Credentials\TokenCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The XOAUTH2 client mechanism (non-standard; Google/Microsoft de-facto).
 *
 * Predates OAUTHBEARER (RFC 7628) but is still required for Gmail/Office 365.
 * Client-first and normally single-shot: the initial response is
 * `user=<authcid>\x01auth=Bearer <token>\x01\x01` — no GS2 header, no
 * channel-binding support.
 *
 * On failure the server returns a base64 JSON error object as a *challenge*
 * rather than a plain rejection; a real client replies with an empty line to
 * get the final failure outcome. As with OAUTHBEARER, this mechanism surfaces
 * that challenge as an {@see AuthenticationFailedException} carrying the
 * server's detail, since there is no further authentication step to complete.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class Xoauth2ClientMechanism implements ClientMechanism
{
    private bool $complete = false;

    public function __construct(
        private readonly TokenCredentials $credentials,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::Xoauth2;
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
        $message = 'user=' . $this->credentials->authcid()
            . "\x01auth=Bearer " . $this->credentials->token()->reveal()
            . "\x01\x01";

        // The next server message is either success or a JSON error challenge.
        $this->complete = true;

        return InitialResponse::bytes($message);
    }

    /**
     * @throws AuthenticationFailedException Always — a challenge here is the
     *                                       server's JSON error object; XOAUTH2
     *                                       never has a real second round.
     */
    public function step(Challenge $challenge): Response
    {
        throw new AuthenticationFailedException(
            'XOAUTH2 authentication failed: ' . $challenge->octets()
        );
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // XOAUTH2 carries no server additional data on success. Nothing to
        // verify.
    }
}
