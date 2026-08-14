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

namespace Horde\Sasl\Mechanism;

use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\MechanismName;

/**
 * Small pieces of RFC 5802 wire logic shared by the SCRAM client and server
 * mechanisms, so the two sides cannot silently drift apart.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class ScramSupport
{
    private function __construct()
    {
        // Static-only.
    }

    /**
     * The PHP hash algorithm for a SCRAM variant.
     *
     * @throws MechanismException If the mechanism is not a SCRAM variant.
     */
    public static function hashAlgoFor(MechanismName $mechanism): string
    {
        return match ($mechanism) {
            MechanismName::ScramSha1, MechanismName::ScramSha1Plus => 'sha1',
            MechanismName::ScramSha256, MechanismName::ScramSha256Plus => 'sha256',
            MechanismName::ScramSha512, MechanismName::ScramSha512Plus => 'sha512',
            default => throw new MechanismException(
                $mechanism->value . ' is not a SCRAM mechanism.'
            ),
        };
    }

    /** Escape "," and "=" in the username per RFC 5802 §5.1. */
    public static function escapeUsername(string $user): string
    {
        return str_replace([',', '='], ['=2C', '=3D'], $user);
    }

    /** Reverse {@see escapeUsername()}. */
    public static function unescapeUsername(string $user): string
    {
        return str_replace(['=2C', '=3D'], [',', '='], $user);
    }
}
