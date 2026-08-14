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
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The CRAM-MD5 client mechanism (RFC 2195).
 *
 * Server-first and single-shot: the server sends a unique challenge string (a
 * timestamp-and-hostname convention, but the client treats it as opaque), and
 * the client replies with `<authcid> <hex HMAC-MD5(challenge, password)>`.
 *
 * Obsoleted by SCRAM; kept for legacy-compat only —
 * {@see \Horde\Sasl\Negotiation\SaslPolicy::secureDefaults()} denies it.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class CramMd5ClientMechanism implements ClientMechanism
{
    private bool $complete = false;

    public function __construct(
        private readonly PasswordCredentials $credentials,
    ) {}

    public function name(): MechanismName
    {
        return MechanismName::CramMd5;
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
        // CRAM-MD5 is server-first; per RFC 4422 §5 the client MUST NOT send an
        // initial response.
        return InitialResponse::none();
    }

    public function step(Challenge $challenge): Response
    {
        if ($this->complete) {
            throw new MechanismException(
                'CRAM-MD5 exchange has already completed.'
            );
        }

        $digest = hash_hmac(
            'md5',
            $challenge->octets(),
            $this->credentials->password()->reveal(),
        );

        // The digest is the client's only response; the next server message is
        // the success/failure outcome.
        $this->complete = true;

        return Response::bytes($this->credentials->authcid() . ' ' . $digest);
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // CRAM-MD5 carries no server additional data. Nothing to verify.
    }
}
