<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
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

/**
 * SASL mechanism names backed by the exact token used on the wire.
 *
 * The backing value is the IANA-registered mechanism name unless it's an unregistered draft.
 * For XOAUTH it is the de facto provider token. Adapters compare these against the server's
 * advertised capability list.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
enum MechanismName: string
{
    /** RFC 4505. No credential at all. An optional trace token only. Treat as public/insecure. */
    case Anonymous = 'ANONYMOUS';

    /** RFC 4616. TLS gated plaintext. Mandatory to implement for IMAP4rev2. */
    case Plain = 'PLAIN';

    /** Non-standard (Microsoft/legacy). Two step base64 of user then password. */
    case Login = 'LOGIN';

    /** RFC 2195. Server-first HMAC-MD5 challenge/response. Legacy. */
    case CramMd5 = 'CRAM-MD5';

    /** RFC 2831, obsoleted by RFC 6331. Legacy compatibility only. Never preferred. */
    case DigestMd5 = 'DIGEST-MD5';

    /** RFC 5802. SCRAM with SHA-1. */
    case ScramSha1 = 'SCRAM-SHA-1';

    /** RFC 5802 + channel binding (RFC 5929/9266). */
    case ScramSha1Plus = 'SCRAM-SHA-1-PLUS';

    /** RFC 7677. SCRAM with SHA-256. Recommended by IMAP4rev2 (RFC 9051). */
    case ScramSha256 = 'SCRAM-SHA-256';

    /** RFC 7677 + channel binding. */
    case ScramSha256Plus = 'SCRAM-SHA-256-PLUS';

    /** Draft SCRAM-SHA-512 mechanism. */
    case ScramSha512 = 'SCRAM-SHA-512';

    /** Draft SCRAM-SHA-512 mechanism + channel binding. */
    case ScramSha512Plus = 'SCRAM-SHA-512-PLUS';

    /** Currently unregistered SCRAM mechanism using SHA-224. */
    case ScramSha224 = 'SCRAM-SHA-224';

    /** Currently unregistered SCRAM mechanism using SHA-224 + channel binding. */
    case ScramSha224Plus = 'SCRAM-SHA-224-PLUS';

    /** Currently unregistered SCRAM mechanism using SHA-384. */
    case ScramSha384 = 'SCRAM-SHA-384';

    /** Currently unregistered SCRAM mechanism using SHA-384 + channel binding. */
    case ScramSha384Plus = 'SCRAM-SHA-384-PLUS';

    /** Draft SCRAM mechanism using SHA3-512. */
    case ScramSha3_512 = 'SCRAM-SHA3-512';

    /** Draft SCRAM mechanism using SHA3-512 + channel binding. */
    case ScramSha3_512Plus = 'SCRAM-SHA3-512-PLUS';

    /** RFC 7628. OAuth 2.0 bearer token over SASL. */
    case OAuthBearer = 'OAUTHBEARER';

    /** Non-standard (Google). Predates OAUTHBEARER. Still required for Gmail/O365. */
    case Xoauth2 = 'XOAUTH2';

    /** RFC 4422 §4. External credentials (client certificate / IPsec). */
    case External = 'EXTERNAL';

    /**
     * Does this mechanism use channel binding? The -PLUS SCRAM variants do.
     */
    public function usesChannelBinding(): bool
    {
        return match ($this) {
            self::ScramSha1Plus,
            self::ScramSha256Plus,
            self::ScramSha512Plus,
            self::ScramSha224Plus,
            self::ScramSha384Plus,
            self::ScramSha3_512Plus => true,
            default => false,
        };
    }

    /**
     * The relative security strength for policy and negotiation ranking.
     */
    public function strength(): MechanismStrength
    {
        return match ($this) {
            self::Anonymous => MechanismStrength::Anonymous,
            self::Plain, self::Login => MechanismStrength::Plaintext,
            self::CramMd5, self::DigestMd5 => MechanismStrength::Hashed,
            self::OAuthBearer, self::Xoauth2 => MechanismStrength::Token,
            self::External => MechanismStrength::External,
            self::ScramSha1, self::ScramSha1Plus,
            self::ScramSha256, self::ScramSha256Plus,
            self::ScramSha512, self::ScramSha512Plus,
            self::ScramSha224, self::ScramSha224Plus,
            self::ScramSha384, self::ScramSha384Plus,
            self::ScramSha3_512, self::ScramSha3_512Plus => MechanismStrength::Scram,
        };
    }
}
