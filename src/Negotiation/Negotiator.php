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

use Horde\Sasl\Credentials\Credentials;
use Horde\Sasl\Exception\DowngradeDetectedException;
use Horde\Sasl\Exception\PolicyViolationException;
use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\MechanismName;

/**
 * Selects the mechanism to use for a client authentication.
 *
 * Given the mechanism names a server advertised (already parsed out of the
 * capability response by the adapter), the client factory, the held credential,
 * the policy, and the TLS state, the Negotiator picks the strongest mechanism
 * that is simultaneously:
 *
 *   - offered  — the server advertised it and this build can construct it,
 *   - usable   — the factory's supports() accepts the credential shape,
 *   - allowed  — the policy permits it at the current TLS state.
 *
 * Channel-binding preference: a SCRAM-*-PLUS mechanism outranks its plain
 * variant purely by falling later in the enum's strength ordering being equal —
 * so the -PLUS variant is preferred when both are offered by listing it ahead on
 * ties (see selection ordering below).
 *
 * Optional downgrade-attack detection: a caller may supply $pinnedMechanisms —
 * a trust-on-first-use record of mechanism names this server has offered
 * before, persisted by the adapter (this class never stores it). If the
 * mechanism this call would otherwise select is weaker than the strongest
 * pinned mechanism this build can still construct, select() throws
 * {@see DowngradeDetectedException} instead of silently choosing the weaker
 * one — the signature of a MITM stripping strong/-PLUS entries from a pre-TLS
 * capability response.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class Negotiator
{
    /**
     * Select a mechanism for the exchange.
     *
     * @param list<string>           $offered          Mechanism names the server
     *                                                 advertised.
     * @param ClientMechanismFactory $factory          The client mechanism factory.
     * @param Credentials            $credentials      The held credential.
     * @param SaslPolicy             $policy           The active policy.
     * @param bool                   $tlsActive        Whether TLS is established.
     * @param list<string>|null      $pinnedMechanisms Mechanism names this server
     *                                                 is known to have offered
     *                                                 before (trust-on-first-use;
     *                                                 persisted by the caller). Null
     *                                                 disables downgrade detection.
     *
     * @throws UnsupportedMechanismException If no offered mechanism is known and
     *                                       usable with the credential.
     * @throws PolicyViolationException      If usable mechanisms exist but all are
     *                                       forbidden by policy.
     * @throws DowngradeDetectedException    If $pinnedMechanisms is given and the
     *                                       live advertisement is weaker than a
     *                                       previously-seen mechanism this build
     *                                       can still construct.
     */
    public function select(
        array $offered,
        ClientMechanismFactory $factory,
        Credentials $credentials,
        SaslPolicy $policy,
        bool $tlsActive,
        ?array $pinnedMechanisms = null,
    ): MechanismName {
        $available = $factory->available();

        /** @var list<MechanismName> $usable */
        $usable = [];
        foreach ($offered as $name) {
            $mechanism = MechanismName::tryFrom($name);
            if ($mechanism === null || !in_array($mechanism, $available, true)) {
                continue;
            }
            if (!$factory->supports($mechanism, $credentials)) {
                continue;
            }
            $usable[] = $mechanism;
        }

        if ($usable === []) {
            throw new UnsupportedMechanismException(
                'No offered SASL mechanism is supported with the given credentials.'
            );
        }

        $allowed = array_filter(
            $usable,
            static fn(MechanismName $m): bool => $policy->allows($m, $tlsActive),
        );

        if ($allowed === []) {
            throw new PolicyViolationException(
                'All usable SASL mechanisms are forbidden by the active policy.'
            );
        }

        $selected = self::rank(array_values($allowed))[0];

        if ($pinnedMechanisms !== null) {
            $this->assertNoDowngrade($pinnedMechanisms, $available, $selected);
        }

        return $selected;
    }

    /**
     * Compare the strongest still-constructible pinned mechanism against the
     * one about to be selected, and refuse to proceed if the live
     * advertisement is weaker.
     *
     * @param list<string>         $pinnedMechanisms
     * @param list<MechanismName>  $available
     *
     * @throws DowngradeDetectedException
     */
    private function assertNoDowngrade(
        array $pinnedMechanisms,
        array $available,
        MechanismName $selected,
    ): void {
        /** @var list<MechanismName> $pinnedKnown */
        $pinnedKnown = [];
        foreach ($pinnedMechanisms as $name) {
            $mechanism = MechanismName::tryFrom($name);
            if ($mechanism === null || !in_array($mechanism, $available, true)) {
                continue;
            }
            $pinnedKnown[] = $mechanism;
        }

        if ($pinnedKnown === []) {
            return;
        }

        $pinnedBest = self::rank($pinnedKnown)[0];

        $byStrength = $pinnedBest->strength()->value <=> $selected->strength()->value;
        $isDowngrade = $byStrength > 0
            || ($byStrength === 0 && $pinnedBest->usesChannelBinding() && !$selected->usesChannelBinding());

        if ($isDowngrade) {
            throw new DowngradeDetectedException(
                sprintf(
                    'Possible downgrade attack: this server previously offered %s, but the'
                        . ' live advertisement only allows %s to be selected.',
                    $pinnedBest->value,
                    $selected->value,
                )
            );
        }
    }

    /**
     * Rank mechanisms strongest-first; on equal strength prefer the
     * channel-binding (-PLUS) variant, then keep the input order.
     *
     * @param list<MechanismName> $mechanisms
     *
     * @return list<MechanismName>
     */
    private static function rank(array $mechanisms): array
    {
        usort(
            $mechanisms,
            static function (MechanismName $a, MechanismName $b): int {
                $byStrength = $b->strength()->value <=> $a->strength()->value;
                if ($byStrength !== 0) {
                    return $byStrength;
                }

                return (int) $b->usesChannelBinding() <=> (int) $a->usesChannelBinding();
            },
        );

        return $mechanisms;
    }
}
