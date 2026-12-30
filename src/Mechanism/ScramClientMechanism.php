<?php


/**
 * Copyright 2026 The Horde Project (https://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL-2.1-only). If you
 * did not receive this file, see https://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @license  https://www.horde.org/licenses/lgpl21 LGPL-2.1-only
 */

declare(strict_types=1);

/**
 * Copyright 2026 Horde LLC (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * Ported from Horde_Imap_Client_Auth_Scram (Michael Slusarz, 2015-2017).
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */

namespace Horde\Sasl\Mechanism;

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\ChannelBinding\ChannelBindingType;
use Horde\Sasl\ChannelBinding\Gs2Header;
use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\ChannelBindingException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Prep\Prep;
use Horde\Sasl\Role;

/**
 * The SCRAM client mechanism (RFC 5802, RFC 7677).
 *
 * Implements SCRAM-SHA-1 / SCRAM-SHA-256 and their channel-bound (-PLUS)
 * variants. The exchange is:
 *
 *   1. initialResponse() -> client-first-message  (gs2-header, n=user, r=nonce)
 *   2. step(server-first)  -> client-final-message (c=<cbind>, r=nonce, p=proof)
 *   3. consumeAdditionalData(server-final) -> verify the server signature.
 *
 * The password (and username) are prepared with SASLprep. When a channel-binding
 * provider is supplied for a -PLUS mechanism, the gs2 `p=` flag and the client
 * `c=` attribute carry the TLS binding; otherwise the `n` flag is used.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ScramClientMechanism implements ClientMechanism
{
    /**
     * Highest number of iterations that is accepted from a server, to limit
     * the computing time. OWASP recommends 1,400,000 for PBKDF2 with SHA-1.
     */
    public const MAX_ITERATIONS = 2000000;

    /**
     * The PHP hash algorithm for this variant (e.g. 'sha256').
     *
     * @var non-falsy-string
     */
    private readonly string $hashAlgo;

    private readonly bool $channelBound;

    /** The prepared, comma/equals-escaped username. */
    private readonly string $preppedUser;

    /** The prepared password. */
    private readonly string $password;

    /** The client nonce, extended by the server in the server-first message. */
    private string $nonce;

    /** The GS2 header prepended to the client-first bare message. */
    private readonly Gs2Header $gs2Header;

    /** The channel-binding input to the client-final `c=` attribute. */
    private readonly string $cbindInput;

    /** The accumulating SCRAM AuthMessage. */
    private string $authMessage = '';

    /** The server signature computed in the final step, verified on success. */
    private string $serverSignature = '';

    private bool $complete = false;
    private bool $finalSent = false;

    /**
     * @param MechanismName               $mechanism   One of the SCRAM variants.
     * @param PasswordCredentials         $credentials The user credential.
     * @param ChannelBindingProvider|null $binding     Required for -PLUS variants.
     * @param string|null                 $nonce       Client nonce; generated when
     *                                                 null. Inject only for tests.
     *
     * @throws MechanismException     If the mechanism is not a SCRAM variant, or a
     *                                -PLUS variant is missing its binding provider.
     * @throws ChannelBindingException If the binding data cannot be obtained.
     */
    public function __construct(
        private readonly MechanismName $mechanism,
        PasswordCredentials $credentials,
        ?ChannelBindingProvider $binding = null,
        ?string $nonce = null,
    ) {
        $hashAlgo = ScramSupport::hashAlgoFor($mechanism);
        if ($hashAlgo === '' || $hashAlgo === '0') {
            throw new MechanismException('SCRAM hash algorithm must not be empty.');
        }
        $this->hashAlgo = $hashAlgo;
        $this->channelBound = $mechanism->usesChannelBinding();
        $this->preppedUser = ScramSupport::escapeUsername(Prep::username($credentials->authcid()));
        $this->password = Prep::password($credentials->password()->reveal());
        $this->nonce = $nonce ?? self::generateNonce();

        [$this->gs2Header, $this->cbindInput] = $this->resolveChannelBinding(
            $binding,
            $credentials->authzid(),
        );
    }

    public function name(): MechanismName
    {
        return $this->mechanism;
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
        return $this->channelBound;
    }

    public function initialResponse(): InitialResponse
    {
        // client-first-message-bare = n=<user>,r=<nonce>
        $bare = 'n=' . $this->preppedUser . ',r=' . $this->nonce;
        $this->authMessage = $bare;

        return InitialResponse::bytes((string) $this->gs2Header . $bare);
    }

    public function step(Challenge $challenge): Response
    {
        if ($this->finalSent) {
            throw new MechanismException(
                'SCRAM client-final has already been sent.'
            );
        }

        $server = $this->parseServerFirst($challenge->octets());

        // client-final-message-without-proof = c=<b64 cbind>,r=<nonce>
        $cbind = base64_encode((string) $this->gs2Header . $this->cbindInput);
        $finalBare = 'c=' . $cbind . ',r=' . $this->nonce;

        $saltedPassword = hash_pbkdf2(
            $this->hashAlgo,
            $this->password,
            $server['salt'],
            $server['iterations'],
            0,
            true,
        );

        $clientKey = hash_hmac($this->hashAlgo, 'Client Key', $saltedPassword, true);
        $storedKey = hash($this->hashAlgo, $clientKey, true);

        $this->authMessage .= ',' . $challenge->octets() . ',' . $finalBare;

        $clientSignature = hash_hmac($this->hashAlgo, $this->authMessage, $storedKey, true);
        $clientProof = $clientKey ^ $clientSignature;

        $serverKey = hash_hmac($this->hashAlgo, 'Server Key', $saltedPassword, true);
        $this->serverSignature = hash_hmac($this->hashAlgo, $this->authMessage, $serverKey, true);

        $this->finalSent = true;

        return Response::bytes($finalBare . ',p=' . base64_encode($clientProof));
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        if (!$this->finalSent) {
            throw new MechanismException(
                'SCRAM server-final arrived before the client-final was sent.'
            );
        }

        foreach (explode(',', $data->octets()) as $pair) {
            [$attr, $value] = array_pad(explode('=', $pair, 2), 2, '');
            if ($attr === 'e') {
                throw new AuthenticationFailedException(
                    'SCRAM authentication failed: ' . $value
                );
            }
            if ($attr === 'v') {
                if (!hash_equals($this->serverSignature, base64_decode($value, true) ?: '')) {
                    throw new AuthenticationFailedException(
                        'SCRAM server signature mismatch — the server does not hold the shared secret.'
                    );
                }
                $this->complete = true;

                return;
            }
        }

        throw new MechanismException(
            'SCRAM server-final message carried no verifier.'
        );
    }

    /**
     * Parse the server-first-message into iterations, nonce, and salt.
     *
     * @return array{iterations: int<1, max>, salt: string}
     *
     * @throws MechanismException            If the message is malformed, or the
     *                                       iteration count is out of range.
     * @throws AuthenticationFailedException If the server nonce does not extend
     *                                       the client nonce.
     */
    private function parseServerFirst(string $message): array
    {
        $iterations = null;
        $salt = null;
        $serverNonce = null;

        foreach (explode(',', $message) as $pair) {
            [$attr, $value] = array_pad(explode('=', $pair, 2), 2, '');
            switch ($attr) {
                case 'i':
                    $iterations = (int) $value;
                    break;
                case 'r':
                    $serverNonce = $value;
                    break;
                case 's':
                    $salt = base64_decode($value, true) ?: null;
                    break;
            }
        }

        if ($serverNonce === null || $iterations === null || $salt === null) {
            throw new MechanismException(
                'SCRAM server-first message is missing required attributes.'
            );
        }

        // A malicious or broken server could send i<=0 to make PBKDF2
        // trivially weak; RFC 5802 §5.1 requires a positive iteration count.
        if ($iterations < 1) {
            throw new MechanismException(
                'SCRAM server-first message has a non-positive iteration count.'
            );
        }

        if ($iterations > self::MAX_ITERATIONS) {
            throw new MechanismException(
                'SCRAM server-first message has an iteration count that is too high.'
            );
        }

        // The server nonce MUST begin with the client nonce (RFC 5802 §5.1).
        if (!str_starts_with($serverNonce, $this->nonce)) {
            throw new AuthenticationFailedException(
                'SCRAM server nonce does not extend the client nonce.'
            );
        }

        $this->nonce = $serverNonce;

        return ['iterations' => $iterations, 'salt' => $salt];
    }

    /**
     * Build the GS2 header and channel-binding input.
     *
     * @return array{0: Gs2Header, 1: string}
     *
     * @throws MechanismException      If a -PLUS variant has no binding provider.
     * @throws ChannelBindingException If the binding data is unavailable.
     */
    private function resolveChannelBinding(
        ?ChannelBindingProvider $binding,
        ?string $authzid,
    ): array {
        if (!$this->channelBound) {
            // Non-PLUS: advertise no channel binding.
            return [Gs2Header::noBinding($authzid), ''];
        }

        if ($binding === null) {
            throw new MechanismException(
                $this->mechanism->value . ' requires a channel-binding provider.'
            );
        }

        $type = $this->preferredBindingType($binding);

        return [Gs2Header::binding($type, $authzid), $binding->bindingData($type)];
    }

    /**
     * Pick the strongest binding type the connection offers.
     *
     * @throws ChannelBindingException If the connection offers none.
     */
    private function preferredBindingType(ChannelBindingProvider $binding): ChannelBindingType
    {
        $available = $binding->available();
        foreach (
            [
                ChannelBindingType::TlsExporter,
                ChannelBindingType::TlsServerEndPoint,
                ChannelBindingType::TlsUnique,
            ] as $preferred
        ) {
            if (in_array($preferred, $available, true)) {
                return $preferred;
            }
        }

        throw new ChannelBindingException(
            'No channel-binding type is available on this connection.'
        );
    }

    /** A fresh printable client nonce (RFC 5802 requires printable, no ","). */
    private static function generateNonce(): string
    {
        // 24 random bytes -> base64; strip "," (base64 never emits it anyway).
        return base64_encode(random_bytes(24));
    }
}
