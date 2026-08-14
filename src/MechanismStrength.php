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
 * Relative strength of a SASL mechanism, for policy gating and negotiation.
 *
 * Higher ordinal is stronger. A SaslPolicy can require a minimum strength;
 * the Negotiator prefers the strongest offered mechanism the credential and
 * policy allow.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
enum MechanismStrength: int
{
    /** ANONYMOUS — no identity is verified at all; weaker than plaintext auth. */
    case Anonymous = -1;

    /** PLAIN, LOGIN — credentials in the clear; only safe under TLS. */
    case Plaintext = 0;

    /** CRAM-MD5, DIGEST-MD5 — MD5-based challenge/response. Legacy. */
    case Hashed = 1;

    /** OAUTHBEARER, XOAUTH2 — bearer token; requires TLS. */
    case Token = 2;

    /** EXTERNAL — identity from the channel (mTLS). */
    case External = 3;

    /** SCRAM-SHA-* — salted challenge/response, optional channel binding. */
    case Scram = 4;
}
