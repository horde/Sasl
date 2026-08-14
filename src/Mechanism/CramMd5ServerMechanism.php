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
 * The CRAM-MD5 server mechanism (RFC 2195).
 *
 * Server-first and single-shot: the server sends a unique challenge string,
 * the client replies `<authcid> <hex HMAC-MD5(challenge, password)>`. Because
 * the server must recompute the same HMAC, this mechanism needs the raw
 * password from {@see PasswordLookup} — it cannot verify from a one-way hash.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class CramMd5ServerMechanism implements ServerMechanism
{
    private bool $complete = false;

    private readonly string $challenge;

    private string $authcid = '';

    /**
     * @param PasswordLookup $passwordLookup The credential store seam.
     * @param string|null    $challenge      The challenge text; generated when
     *                                       null. Inject only for tests.
     */
    public function __construct(
        private readonly PasswordLookup $passwordLookup,
        ?string $challenge = null,
    ) {
        $this->challenge = $challenge ?? self::generateChallenge();
    }

    public function name(): MechanismName
    {
        return MechanismName::CramMd5;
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
        return Challenge::bytes($this->challenge);
    }

    public function step(Response $response): Challenge
    {
        if ($this->complete) {
            throw new MechanismException(
                'CRAM-MD5 exchange has already completed.'
            );
        }

        $space = strrpos($response->octets(), ' ');
        if ($space === false) {
            throw new MechanismException(
                'CRAM-MD5 response is not "authcid digest".'
            );
        }

        $authcid = substr($response->octets(), 0, $space);
        $digest = substr($response->octets(), $space + 1);

        $secret = $this->passwordLookup->password($authcid);
        $expected = hash_hmac('md5', $this->challenge, $secret->reveal());

        if (!hash_equals($expected, $digest)) {
            throw new AuthenticationFailedException('CRAM-MD5 authentication failed.');
        }

        $this->authcid = $authcid;
        $this->complete = true;

        return Challenge::none();
    }

    public function additionalData(): AdditionalData
    {
        // CRAM-MD5 carries no server additional data.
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

    /** A fresh unique challenge (a timestamp-and-hostname convention). */
    private static function generateChallenge(): string
    {
        return '<' . bin2hex(random_bytes(16)) . '.' . time() . '@' . gethostname() . '>';
    }
}
