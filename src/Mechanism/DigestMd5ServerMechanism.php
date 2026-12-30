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
 * Digest computation ported from Horde_Imap_Client_Auth_DigestMD5
 * (Richard Heyes / Michael Slusarz), itself based on PEAR Auth_SASL 0.5.1.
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
 * The DIGEST-MD5 server mechanism (RFC 2831, obsoleted by RFC 6331).
 *
 * The mirror image of {@see DigestMd5ClientMechanism}, and wire-compatible with
 * it (their round trip is exercised directly in
 * `DigestMd5RoundTripTest`). Server-first and three-step, matching the
 * historic IMAP/SASL profile the client mechanism was built against:
 *
 *   1. initialChallenge() sends `realm`, `nonce`, `qop="auth"`,
 *      `algorithm=md5-sess`, `charset=utf-8` (RFC 2831 §2.1.1).
 *   2. step(response-1) parses the client's digest-response directives,
 *      recomputes A1/A2 from the stored secret via {@see PasswordLookup} and
 *      the echoed nonce/cnonce/nc/digest-uri, and rejects on mismatch
 *      (`AuthenticationFailedException`). On success it does NOT yet mark the
 *      exchange complete — RFC 2831 §2.1.3 requires the server to prove it
 *      holds the same shared secret by returning `rspauth=...` as a further
 *      challenge, computed over A2 *without* the "AUTHENTICATE:" prefix.
 *   3. step(response-2) — the client's mandatory empty acknowledgement
 *      (RFC 2831 §2.6 / the generic SASL empty-response convention this
 *      library's DIGEST-MD5 client mechanism follows) — completes the
 *      exchange.
 *
 * The `digest-uri` the client sends (`<service>/<host>[/<server-name>]`) is
 * validated against the service/host this server was constructed for, per
 * RFC 2831 §2.1.2 ("the client MAY use ... which the client SHOULD verify");
 * a mismatch is rejected as a authentication failure rather than silently
 * accepted, since accepting an arbitrary digest-uri would let a client bind
 * its proof to the wrong service.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class DigestMd5ServerMechanism implements ServerMechanism
{
    private readonly string $nonce;

    private int $step = 0;

    private bool $complete = false;

    private string $authcid = '';

    private string $realmUsed = '';

    private string $cnonce = '';

    private string $digestUri = '';

    private string $rspauth = '';

    /**
     * @param PasswordLookup $passwordLookup The credential store seam; needs
     *                                       the raw password to recompute A1.
     * @param string         $serviceName    The protocol service name (e.g.
     *                                       'imap', 'smtp') expected in the
     *                                       client's digest-uri.
     * @param string         $hostname       The target server hostname
     *                                       expected in the client's
     *                                       digest-uri.
     * @param string         $realm          The realm to advertise; '' omits
     *                                       the directive (single-realm
     *                                       deployments).
     * @param string|null    $nonce          The server nonce; generated when
     *                                       null. Inject only for tests.
     */
    public function __construct(
        private readonly PasswordLookup $passwordLookup,
        private readonly string $serviceName,
        private readonly string $hostname,
        private readonly string $realm = '',
        ?string $nonce = null,
    ) {
        $this->nonce = $nonce ?? self::generateNonce();
    }

    public function name(): MechanismName
    {
        return MechanismName::DigestMd5;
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
        $parts = [];
        if ($this->realm !== '') {
            $parts[] = 'realm="' . $this->realm . '"';
        }
        $parts[] = 'nonce="' . $this->nonce . '"';
        $parts[] = 'qop="auth"';
        $parts[] = 'charset=utf-8';
        $parts[] = 'algorithm=md5-sess';

        return Challenge::bytes(implode(',', $parts));
    }

    public function step(Response $response): Challenge
    {
        return match (++$this->step) {
            1 => $this->verifyDigestResponse($response->octets()),
            2 => $this->completeExchange($response),
            default => throw new MechanismException(
                'DIGEST-MD5 exchange has already completed.'
            ),
        };
    }

    public function additionalData(): AdditionalData
    {
        // The server proof is delivered as the rspauth challenge in step 2,
        // not as success-time additional data — see the class docblock.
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

    /**
     * @throws MechanismException            If the response is malformed or
     *                                       the digest-uri does not match this
     *                                       server.
     * @throws AuthenticationFailedException If the digest, nonce, or nonce
     *                                       count do not verify.
     */
    private function verifyDigestResponse(string $message): Challenge
    {
        $directives = self::parseDirectives($message);

        foreach (['username', 'nonce', 'cnonce', 'nc', 'digest-uri', 'response'] as $required) {
            if (!isset($directives[$required])) {
                throw new MechanismException(
                    'DIGEST-MD5 response is missing the required "' . $required . '" directive.'
                );
            }
        }

        if ($directives['nonce'] !== $this->nonce) {
            throw new AuthenticationFailedException(
                'DIGEST-MD5 response echoes the wrong nonce.'
            );
        }

        if ($directives['nc'] !== '00000001') {
            throw new AuthenticationFailedException(
                'DIGEST-MD5 response has an unexpected nonce count.'
            );
        }

        $expectedUri = $this->serviceName . '/' . $this->hostname;
        if ($directives['digest-uri'] !== $expectedUri) {
            throw new MechanismException(
                'DIGEST-MD5 digest-uri "' . $directives['digest-uri']
                . '" does not match the expected "' . $expectedUri . '".'
            );
        }

        $this->authcid = $directives['username'];
        $this->realmUsed = $directives['realm'] ?? '';
        $this->cnonce = $directives['cnonce'];
        $this->digestUri = $directives['digest-uri'];

        $secret = $this->passwordLookup->password($this->authcid);
        $expected = $this->digestResponse($secret->reveal(), 'AUTHENTICATE:' . $this->digestUri);

        if (!hash_equals($expected, $directives['response'])) {
            throw new AuthenticationFailedException('DIGEST-MD5 authentication failed.');
        }

        // RFC 2831 §2.1.3: rspauth uses A2 without the "AUTHENTICATE:" prefix.
        $this->rspauth = $this->digestResponse($secret->reveal(), ':' . $this->digestUri);

        return Challenge::bytes('rspauth=' . $this->rspauth);
    }

    /**
     * @throws MechanismException If the client's acknowledgement carries
     *                           unexpected data.
     */
    private function completeExchange(Response $response): Challenge
    {
        if ($response->octets() !== '') {
            throw new MechanismException(
                'DIGEST-MD5 final client response must be empty.'
            );
        }

        $this->complete = true;

        return Challenge::none();
    }

    /** RFC 2831 §2.1.2 response-value, parameterized on A2 for rspauth reuse. */
    private function digestResponse(string $password, string $a2): string
    {
        $a1 = pack(
            'H32',
            md5($this->authcid . ':' . $this->realmUsed . ':' . $password),
        ) . ':' . $this->nonce . ':' . $this->cnonce;

        return md5(
            md5($a1) . ':' . $this->nonce . ':00000001:' . $this->cnonce . ':auth:' . md5($a2),
        );
    }

    /**
     * @return array<string, string> Response directives, keyed by name.
     */
    private static function parseDirectives(string $response): array
    {
        preg_match_all('/([a-zA-Z0-9-]+)=("[^"]*"|[^,]+)/', $response, $matches, PREG_SET_ORDER);

        $directives = [];
        foreach ($matches as $match) {
            $directives[$match[1]] = trim($match[2], '"');
        }

        return $directives;
    }

    /** A fresh printable server nonce (must not contain ","). */
    private static function generateNonce(): string
    {
        return base64_encode(random_bytes(24));
    }
}
