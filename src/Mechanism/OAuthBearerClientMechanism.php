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
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The OAUTHBEARER client mechanism (RFC 7628).
 *
 * Client-first and normally single-shot: the initial response carries a GS2
 * header (channel-binding is out of scope here — RFC 7628 §3.1 permits `n,`
 * only, since OAUTHBEARER's channel binding, if ever used, is negotiated as a
 * distinct mechanism name) followed by `\x01`-separated `key=value` attributes
 * (`host`, `port`, `auth=Bearer <token>`) and a terminating `\x01\x01`.
 *
 * On failure the server does not simply reject — it returns a JSON error
 * object as a *challenge*, per §3.1, to which a real client would reply with a
 * single `\x01` byte before the server sends the final failure outcome. This
 * mechanism surfaces that as an {@see AuthenticationFailedException} carrying
 * the server's JSON detail, since there is no further authentication step to
 * complete; adapters that must send the required abort byte can catch the
 * exception and write `"\x01"` themselves before closing the exchange.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class OAuthBearerClientMechanism implements ClientMechanism
{
    private bool $complete = false;

    /**
     * @param TokenCredentials $credentials The bearer token credential.
     * @param string|null      $host        The target server hostname, sent as
     *                                       the `host` attribute when given.
     * @param int|null         $port        The target server port, sent as the
     *                                       `port` attribute when given.
     */
    public function __construct(
        private readonly TokenCredentials $credentials,
        private readonly ?string $host = null,
        private readonly ?int $port = null,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::OAuthBearer;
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
        // OAUTHBEARER has no dedicated username field; the token itself proves
        // the identity, but the wire convention (and every real-world server)
        // expects the account name in the GS2 header's "a=" attribute, so we
        // fall back to authcid when no distinct authzid was supplied.
        $authzid = $this->credentials->authzid() ?? $this->credentials->authcid();
        $message = 'n,' . ($authzid === '' ? '' : 'a=' . $authzid) . ',';

        if ($this->host !== null) {
            $message .= "\x01host=" . $this->host;
        }
        if ($this->port !== null) {
            $message .= "\x01port=" . $this->port;
        }
        $message .= "\x01auth=Bearer " . $this->credentials->token()->reveal() . "\x01\x01";

        // The next server message is either success or a JSON error challenge.
        $this->complete = true;

        return InitialResponse::bytes($message);
    }

    /**
     * @throws AuthenticationFailedException Always — a challenge here is the
     *                                       server's JSON error object
     *                                       (RFC 7628 §3.1); OAUTHBEARER never
     *                                       has a real second round.
     */
    public function step(Challenge $challenge): Response
    {
        throw new AuthenticationFailedException(
            'OAUTHBEARER authentication failed: ' . $challenge->octets()
        );
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // OAUTHBEARER carries no server additional data on success. Nothing to
        // verify.
    }
}
