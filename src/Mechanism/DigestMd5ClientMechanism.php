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

use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\InitialResponse;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;

/**
 * The DIGEST-MD5 client mechanism (RFC 2831, obsoleted by RFC 6331).
 *
 * Server-first and two-step:
 *
 *   1. step(challenge-1) parses the server's realm/nonce/qop directives and
 *      returns the digest response (username, nonce, cnonce, digest-uri,
 *      response=...).
 *   2. step(challenge-2) verifies the server's `rspauth` value — proof that it
 *      holds the shared secret — and returns an empty response, completing the
 *      exchange. The next server message is the success/failure outcome.
 *
 * Unlike PLAIN/SCRAM this mechanism needs the protocol service name and target
 * hostname to build the `digest-uri` (e.g. `imap/mail.example.com`); the caller
 * supplies them because {@see \Horde\Sasl\Credentials\Credentials} has no room
 * for connection context. This is also why DIGEST-MD5 is not wired into
 * {@see \Horde\Sasl\Negotiation\DefaultClientMechanismFactory} — its `create()`
 * has no host/service parameter — callers construct this mechanism directly.
 *
 * Legacy-compat only; obsoleted by SCRAM —
 * {@see \Horde\Sasl\Negotiation\SaslPolicy::secureDefaults()} denies it.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class DigestMd5ClientMechanism implements ClientMechanism
{
    private readonly string $cnonce;

    private bool $responseSent = false;

    private bool $complete = false;

    /** State carried from the first step to verify rspauth in the second. */
    private string $nonce = '';

    private string $realm = '';

    private string $digestUri = '';

    /**
     * @param PasswordCredentials $credentials The user credential.
     * @param string              $serviceName The protocol service name (e.g.
     *                                          'imap', 'smtp').
     * @param string              $hostname    The target server hostname.
     * @param string|null         $cnonce      Client nonce; generated when
     *                                          null. Inject only for tests.
     */
    public function __construct(
        private readonly PasswordCredentials $credentials,
        private readonly string $serviceName,
        private readonly string $hostname,
        ?string $cnonce = null,
    ) {
        $this->cnonce = $cnonce ?? self::generateCnonce();
    }

    public function name(): MechanismName
    {
        return MechanismName::DigestMd5;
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
        // DIGEST-MD5 is server-first; per RFC 4422 §5 the client MUST NOT send
        // an initial response.
        return InitialResponse::none();
    }

    public function step(Challenge $challenge): Response
    {
        if ($this->complete) {
            throw new MechanismException(
                'DIGEST-MD5 exchange has already completed.'
            );
        }

        if (!$this->responseSent) {
            return $this->buildDigestResponse($challenge->octets());
        }

        $this->verifyRspAuth($challenge->octets());
        $this->complete = true;

        return Response::empty();
    }

    public function consumeAdditionalData(AdditionalData $data): void
    {
        // DIGEST-MD5 delivers its server proof (rspauth) as a second challenge,
        // not as success-time additional data. Nothing to verify here.
    }

    private function buildDigestResponse(string $challengeText): Response
    {
        $directives = self::parseDirectives($challengeText);
        if (!isset($directives['nonce'])) {
            throw new MechanismException(
                'DIGEST-MD5 challenge is missing the required nonce.'
            );
        }

        $this->nonce = $directives['nonce'];
        $this->realm = $directives['realm'] ?? '';
        $this->digestUri = $this->serviceName . '/' . $this->hostname;
        $this->responseSent = true;

        $parts = ['username="' . $this->credentials->authcid() . '"'];
        if ($this->realm !== '') {
            $parts[] = 'realm="' . $this->realm . '"';
        }
        $parts[] = 'nonce="' . $this->nonce . '"';
        $parts[] = 'cnonce="' . $this->cnonce . '"';
        $parts[] = 'nc=00000001';
        $parts[] = 'qop=auth';
        $parts[] = 'digest-uri="' . $this->digestUri . '"';
        $parts[] = 'response=' . $this->digestResponse('AUTHENTICATE:' . $this->digestUri);
        $parts[] = 'charset=utf-8';

        return Response::bytes(implode(',', $parts));
    }

    /**
     * @throws MechanismException            If the second challenge carries no
     *                                       rspauth directive.
     * @throws AuthenticationFailedException If the server's proof does not
     *                                       match — it may not hold the shared
     *                                       secret.
     */
    private function verifyRspAuth(string $challengeText): void
    {
        $directives = self::parseDirectives($challengeText);
        if (!isset($directives['rspauth'])) {
            throw new MechanismException(
                'DIGEST-MD5 second challenge is missing rspauth.'
            );
        }

        // RFC 2831 §2.1.3: the server's response-value uses A2 without the
        // "AUTHENTICATE:" prefix.
        $expected = $this->digestResponse(':' . $this->digestUri);

        if (!hash_equals($expected, $directives['rspauth'])) {
            throw new AuthenticationFailedException(
                'DIGEST-MD5 server signature (rspauth) mismatch — the server '
                . 'does not hold the shared secret.'
            );
        }
    }

    /** RFC 2831 §2.1.2 response-value, parameterized on A2 for rspauth reuse. */
    private function digestResponse(string $a2): string
    {
        $a1 = pack(
            'H32',
            md5($this->credentials->authcid() . ':' . $this->realm . ':' . $this->credentials->password()->reveal()),
        ) . ':' . $this->nonce . ':' . $this->cnonce;

        return md5(
            md5($a1) . ':' . $this->nonce . ':00000001:' . $this->cnonce . ':auth:' . md5($a2),
        );
    }

    /**
     * @return array<string, string> Challenge directives, keyed by name.
     */
    private static function parseDirectives(string $challenge): array
    {
        preg_match_all('/([a-zA-Z0-9-]+)=("[^"]*"|[^,]+)/', $challenge, $matches, PREG_SET_ORDER);

        $directives = [];
        foreach ($matches as $match) {
            $directives[$match[1]] = trim($match[2], '"');
        }

        return $directives;
    }

    /** A fresh printable client nonce (must not contain ","). */
    private static function generateCnonce(): string
    {
        return base64_encode(random_bytes(24));
    }
}
