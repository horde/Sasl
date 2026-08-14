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

namespace Horde\Sasl\Exception;

/**
 * The server's live advertised mechanism list is weaker than one it is known
 * to have offered before.
 *
 * Thrown by {@see \Horde\Sasl\Negotiation\Negotiator::select()} when the
 * caller supplies a pinned set of previously-seen mechanism names (a
 * trust-on-first-use record the adapter persists per server) and the mechanism
 * the live negotiation would select is weaker than the strongest pinned one
 * still usable with this build. This is the signature of an active
 * downgrade attack — a MITM stripping strong/`-PLUS` entries from the
 * pre-TLS capability response to force a weaker mechanism.
 *
 * Distinct from {@see PolicyViolationException}: a plain policy violation
 * means "this mechanism is not allowed under the current policy/TLS state" —
 * expected, configuration-driven behavior. A downgrade detection means "this
 * server used to offer something stronger and no longer does" — an anomaly
 * the caller should treat as a suspected attack, not a routine fallback.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
class DowngradeDetectedException extends PolicyViolationException {}
