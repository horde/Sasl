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

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\ChannelBinding\ChannelBindingType;
use Horde\Sasl\Credentials\ScramCredential;
use Horde\Sasl\Credentials\ScramCredentialLookup;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\ServerMechanism;

/**
 * The SCRAM server mechanism (RFC 5802, RFC 7677).
 *
 * The mirror image of {@see ScramClientMechanism}. The exchange is:
 *
 *   1. step(client-first) -> server-first-message (extends the client nonce,
 *      looks up the stored salt/iteration count via
 *      {@see ScramCredentialLookup}).
 *   2. step(client-final) -> verifies the client proof against the stored key,
 *      never touching the plaintext password (RFC 5802 §3), and produces the
 *      server signature, retrieved afterward via {@see AdditionalData()}.
 *
 * Verifying never needs the password, only `StoredKey`/`ServerKey` — see
 * {@see ScramCredential}. When channel binding is used (`-PLUS`), the server
 * independently obtains the binding data from its own
 * {@see ChannelBindingProvider} and compares it byte-for-byte against what the
 * client echoed in `c=`, detecting a stripped-and-replayed GS2 header.
 *
 * This mechanism does not mitigate user-enumeration timing side channels (an
 * unknown authcid fails immediately at lookup rather than continuing with a
 * fabricated salt); adapters with that threat model should add it at the
 * {@see ScramCredentialLookup} implementation.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ScramServerMechanism implements ServerMechanism
{
    private readonly string $hashAlgo;

    private readonly bool $channelBound;

    private bool $firstStepDone = false;

    private bool $complete = false;

    private string $authcid = '';

    private ?string $authzid = null;

    private string $nonce = '';

    private string $clientFirstBare = '';

    private string $serverFirst = '';

    private string $gs2HeaderText = '';

    private string $expectedCbindData = '';

    private ?ScramCredential $credential = null;

    private string $serverSignature = '';

    /**
     * @param MechanismName          $mechanism        One of the SCRAM variants.
     * @param ScramCredentialLookup  $credentialLookup The credential store seam.
     * @param ChannelBindingProvider|null $binding     Required for -PLUS variants.
     * @param string|null            $serverNonce      The server's nonce
     *                                                 extension; generated when
     *                                                 null. Inject only for
     *                                                 tests.
     */
    public function __construct(
        private readonly MechanismName $mechanism,
        private readonly ScramCredentialLookup $credentialLookup,
        private readonly ?ChannelBindingProvider $binding = null,
        private readonly ?string $serverNonce = null,
    ) {
        $this->hashAlgo = ScramSupport::hashAlgoFor($mechanism);
        $this->channelBound = $mechanism->usesChannelBinding();

        if ($this->channelBound && $binding === null) {
            throw new MechanismException(
                $mechanism->value . ' requires a channel-binding provider.'
            );
        }
    }

    public function name(): MechanismName
    {
        return $this->mechanism;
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
        return $this->channelBound;
    }

    public function initialChallenge(): Challenge
    {
        // SCRAM is client-first; the server waits for the client's response.
        return Challenge::none();
    }

    public function step(Response $response): Challenge
    {
        if ($this->complete) {
            throw new MechanismException(
                'SCRAM exchange has already completed.'
            );
        }

        return $this->firstStepDone
            ? $this->handleClientFinal($response->octets())
            : $this->handleClientFirst($response->octets());
    }

    public function additionalData(): AdditionalData
    {
        if (!$this->complete) {
            return AdditionalData::none();
        }

        return AdditionalData::bytes('v=' . base64_encode($this->serverSignature));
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

    /**
     * @throws MechanismException            If the message is malformed or the
     *                                       GS2 header does not match this
     *                                       mechanism's channel-binding mode.
     * @throws AuthenticationFailedException If the authcid is unknown.
     */
    private function handleClientFirst(string $message): Challenge
    {
        // gs2-header = <cb-flag>,[a=<authzid>], ; the rest is the bare message.
        $parts = explode(',', $message, 3);
        if (count($parts) !== 3) {
            throw new MechanismException('SCRAM client-first message is malformed.');
        }

        [$cbFlag, $authzidPart, $bare] = $parts;
        $this->gs2HeaderText = $cbFlag . ',' . $authzidPart . ',';
        $this->expectedCbindData = $this->resolveExpectedCbindData($cbFlag);

        if ($authzidPart !== '') {
            if (!str_starts_with($authzidPart, 'a=')) {
                throw new MechanismException('SCRAM GS2 header has a malformed authzid.');
            }
            $this->authzid = ScramSupport::unescapeUsername(substr($authzidPart, 2));
        }

        $bareParts = explode(',', $bare, 2);
        if (count($bareParts) !== 2 || !str_starts_with($bareParts[0], 'n=') || !str_starts_with($bareParts[1], 'r=')) {
            throw new MechanismException('SCRAM client-first-bare is not "n=<user>,r=<nonce>".');
        }

        $this->authcid = ScramSupport::unescapeUsername(substr($bareParts[0], 2));
        $clientNonce = substr($bareParts[1], 2);

        $this->credential = $this->credentialLookup->lookup($this->authcid, $this->hashAlgo);

        $this->nonce = $clientNonce . ($this->serverNonce ?? self::generateNonce());
        $this->clientFirstBare = $bare;
        $this->serverFirst = 'r=' . $this->nonce
            . ',s=' . base64_encode($this->credential->salt())
            . ',i=' . $this->credential->iterations();
        $this->firstStepDone = true;

        return Challenge::bytes($this->serverFirst);
    }

    /**
     * @throws MechanismException            If the message is malformed.
     * @throws AuthenticationFailedException If the nonce, channel binding, or
     *                                       client proof does not verify.
     */
    private function handleClientFinal(string $message): Challenge
    {
        $parts = explode(',', $message);
        if (
            count($parts) !== 3
            || !str_starts_with($parts[0], 'c=')
            || !str_starts_with($parts[1], 'r=')
            || !str_starts_with($parts[2], 'p=')
        ) {
            throw new MechanismException(
                'SCRAM client-final message is not "c=...,r=...,p=...".'
            );
        }

        $cbind = substr($parts[0], 2);
        $nonce = substr($parts[1], 2);
        $proof = base64_decode(substr($parts[2], 2), true);

        if ($proof === false) {
            throw new MechanismException('SCRAM client proof is not valid base64.');
        }

        if ($nonce !== $this->nonce) {
            throw new AuthenticationFailedException(
                'SCRAM client-final nonce does not match the server-first nonce.'
            );
        }

        $expectedCbind = base64_decode($cbind, true);
        if ($expectedCbind === false || !hash_equals($this->gs2HeaderText . $this->expectedCbindData, $expectedCbind)) {
            throw new AuthenticationFailedException(
                'SCRAM channel-binding data does not match — possible downgrade or MITM.'
            );
        }

        /** @var ScramCredential $credential */
        $credential = $this->credential;

        $finalWithoutProof = 'c=' . $cbind . ',r=' . $nonce;
        $authMessage = $this->clientFirstBare . ',' . $this->serverFirst . ',' . $finalWithoutProof;

        $clientSignature = hash_hmac($this->hashAlgo, $authMessage, $credential->storedKey(), true);
        $clientKey = $proof ^ $clientSignature;
        $computedStoredKey = hash($this->hashAlgo, $clientKey, true);

        if (!hash_equals($credential->storedKey(), $computedStoredKey)) {
            throw new AuthenticationFailedException('SCRAM client proof verification failed.');
        }

        $this->serverSignature = hash_hmac($this->hashAlgo, $authMessage, $credential->serverKey(), true);
        $this->complete = true;

        return Challenge::none();
    }

    /**
     * Validate the GS2 cb-flag against this mechanism's channel-binding mode
     * and return the raw binding data to expect in the client's `c=` value.
     *
     * @throws MechanismException If the flag is inconsistent with the
     *                           negotiated mechanism.
     */
    private function resolveExpectedCbindData(string $cbFlag): string
    {
        if (!$this->channelBound) {
            if (str_starts_with($cbFlag, 'p=')) {
                throw new MechanismException(
                    'Client requested channel binding on a non-PLUS SCRAM mechanism.'
                );
            }

            return '';
        }

        if (!str_starts_with($cbFlag, 'p=')) {
            throw new MechanismException(
                $this->mechanism->value . ' requires channel binding, but the client did not request it.'
            );
        }

        $type = ChannelBindingType::tryFrom(substr($cbFlag, 2));
        if ($type === null) {
            throw new MechanismException('Unknown channel-binding type: ' . substr($cbFlag, 2));
        }

        /** @var ChannelBindingProvider $binding */
        $binding = $this->binding;

        return $binding->bindingData($type);
    }

    /** A fresh printable server nonce extension (no ","). */
    private static function generateNonce(): string
    {
        return base64_encode(random_bytes(24));
    }
}
