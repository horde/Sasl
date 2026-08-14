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

use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\ServerMechanism;

/**
 * Builds server-side mechanism instances.
 *
 * The server path needs a credential-store seam (how the server looks up the
 * expected secret, salt, and iteration count for a user) that the client path
 * has no use for. Kept separate so that seam never leaks into client builds.
 *
 * No Horde consumer implements this yet; it exists so a future SASL server is
 * additive.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface ServerMechanismFactory
{
    /**
     * The server mechanisms this build can construct.
     *
     * @return list<MechanismName>
     */
    public function available(): array;

    /**
     * Construct a server mechanism.
     *
     * @param MechanismName $mechanism The mechanism to build.
     *
     * @throws UnsupportedMechanismException If this build cannot construct it.
     */
    public function create(MechanismName $mechanism): ServerMechanism;
}
