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

/**
 * SASL mechanism names, backed by the exact token used on the wire.
 *
 * The backing value is the IANA-registered mechanism name (or, for XOAUTH2, the
 * de-facto provider token). Adapters compare these against the server's
 * advertised capability list.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
enum MechanismName: string
{
    /** RFC 4505. No credential at all; an optional trace token only. */
    case Anonymous = 'ANONYMOUS';

    /** RFC 4616. TLS-gated plaintext. Mandatory-to-implement for IMAP4rev2. */
    case Plain = 'PLAIN';

    /** Non-standard (Microsoft/legacy). Two-step base64 of user then password. */
    case Login = 'LOGIN';

    /** RFC 2195. Server-first HMAC-MD5 challenge/response. Legacy. */
    case CramMd5 = 'CRAM-MD5';

    /** RFC 2831, obsoleted by RFC 6331. Legacy-compat only; never preferred. */
    case DigestMd5 = 'DIGEST-MD5';

    /** RFC 5802. SCRAM with SHA-1. */
    case ScramSha1 = 'SCRAM-SHA-1';

    /** RFC 5802 + channel binding (RFC 5929/9266). */
    case ScramSha1Plus = 'SCRAM-SHA-1-PLUS';

    /** RFC 7677. SCRAM with SHA-256. Recommended by IMAP4rev2 (RFC 9051). */
    case ScramSha256 = 'SCRAM-SHA-256';

    /** RFC 7677 + channel binding. */
    case ScramSha256Plus = 'SCRAM-SHA-256-PLUS';

    /** SCRAM with SHA-512, for deployments requiring a stronger hash. */
    case ScramSha512 = 'SCRAM-SHA-512';

    /** SCRAM-SHA-512 + channel binding. */
    case ScramSha512Plus = 'SCRAM-SHA-512-PLUS';

    /** RFC 7628. OAuth 2.0 bearer token over SASL. */
    case OAuthBearer = 'OAUTHBEARER';

    /** Non-standard (Google). Predates OAUTHBEARER; still required for Gmail/O365. */
    case Xoauth2 = 'XOAUTH2';

    /** RFC 4422 §4. External credentials (client certificate / IPsec). */
    case External = 'EXTERNAL';

    /**
     * Whether this mechanism uses channel binding (the -PLUS SCRAM variants).
     */
    public function usesChannelBinding(): bool
    {
        return match ($this) {
            self::ScramSha1Plus, self::ScramSha256Plus, self::ScramSha512Plus => true,
            default => false,
        };
    }

    /**
     * The relative security strength, used by policy and negotiation ranking.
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
            self::ScramSha512, self::ScramSha512Plus => MechanismStrength::Scram,
        };
    }
}
