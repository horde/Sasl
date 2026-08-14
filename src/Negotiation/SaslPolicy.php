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

namespace Horde\Sasl\Negotiation;

use Horde\Sasl\MechanismName;
use Horde\Sasl\MechanismStrength;

/**
 * Security policy gating which mechanisms may be selected.
 *
 * The policy is consulted by the Negotiator. It enforces a minimum mechanism
 * strength, a TLS requirement for plaintext and token mechanisms, an explicit
 * deny list, and an optional channel-binding requirement.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class SaslPolicy
{
    /**
     * @param list<MechanismName> $denied
     */
    public function __construct(
        private readonly MechanismStrength $minimumStrength,
        private readonly bool $requireTlsForPlaintext,
        private readonly bool $requireChannelBinding,
        private readonly array $denied,
    ) {}

    /**
     * The recommended default policy.
     *
     * Rejects the obsolete MD5 mechanisms, forbids plaintext and token
     * mechanisms outside TLS, and sets no hard channel-binding requirement
     * (SCRAM-*-PLUS is preferred when offered, not mandated).
     */
    public static function secureDefaults(): self
    {
        return new self(
            minimumStrength: MechanismStrength::Token,
            requireTlsForPlaintext: true,
            requireChannelBinding: false,
            denied: [MechanismName::DigestMd5, MechanismName::CramMd5],
        );
    }

    /**
     * A permissive policy allowing every mechanism, TLS or not.
     *
     * For legacy servers that offer only weak mechanisms. Use deliberately.
     */
    public static function legacyCompatible(): self
    {
        return new self(
            minimumStrength: MechanismStrength::Plaintext,
            requireTlsForPlaintext: false,
            requireChannelBinding: false,
            denied: [],
        );
    }

    /**
     * Whether the mechanism is permitted at the current TLS state.
     *
     * @param MechanismName $mechanism The candidate mechanism.
     * @param bool          $tlsActive Whether the transport has an active TLS
     *                                 session.
     */
    public function allows(MechanismName $mechanism, bool $tlsActive): bool
    {
        if (in_array($mechanism, $this->denied, true)) {
            return false;
        }

        $strength = $mechanism->strength();
        if ($strength->value < $this->minimumStrength->value) {
            return false;
        }

        if ($this->requireTlsForPlaintext && !$tlsActive) {
            if (
                $strength === MechanismStrength::Plaintext
                || $strength === MechanismStrength::Token
            ) {
                return false;
            }
        }

        if ($this->requireChannelBinding && !$mechanism->usesChannelBinding()) {
            return false;
        }

        return true;
    }

    public function minimumStrength(): MechanismStrength
    {
        return $this->minimumStrength;
    }

    public function requiresChannelBinding(): bool
    {
        return $this->requireChannelBinding;
    }
}
