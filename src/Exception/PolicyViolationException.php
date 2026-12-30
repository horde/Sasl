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

namespace Horde\Sasl\Exception;

/**
 * The only mechanisms available were forbidden by policy.
 *
 * A mechanism the server offered would work, but the active SaslPolicy refused it
 * — for example a plaintext mechanism without TLS, or an MD5 mechanism below the
 * configured minimum strength. Distinct from UnsupportedMechanismException, where
 * nothing was usable at all.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
class PolicyViolationException extends SaslException {}
