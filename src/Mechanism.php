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
 * Role-neutral base for a SASL mechanism instance.
 *
 * A mechanism drives one side of one authentication exchange over raw octets.
 * The client and server specializations (ClientMechanism, ServerMechanism) add
 * the directional methods. Everything declared here is answerable without
 * knowing which side you are.
 *
 * Instances are single-use and stateful: they carry the exchange state (nonces,
 * step counters) and must not be reused across authentications.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface Mechanism
{
    /**
     * The IANA-registered mechanism name.
     */
    public function name(): MechanismName;

    /**
     * Which side of the exchange this instance drives.
     */
    public function role(): Role;

    /**
     * Whether the exchange has finished on the success path.
     *
     * Answers only "is the SASL mechanism done" — not "is login complete". Any
     * further protocol-level tasks (SASL2 <continue/>, 2FA) live above the
     * mechanism, in the negotiation layer.
     */
    public function isComplete(): bool;

    /**
     * Whether this mechanism uses channel binding (the SCRAM-*-PLUS family).
     *
     * When true, a ChannelBindingProvider must be supplied so the mechanism can
     * bind the exchange to the TLS channel.
     */
    public function usesChannelBinding(): bool;
}
