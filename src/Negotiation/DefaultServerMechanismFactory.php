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

namespace Horde\Sasl\Negotiation;

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\Credentials\PasswordLookup;
use Horde\Sasl\Credentials\ScramCredentialLookup;
use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\Mechanism\AnonymousServerMechanism;
use Horde\Sasl\Mechanism\CramMd5ServerMechanism;
use Horde\Sasl\Mechanism\LoginServerMechanism;
use Horde\Sasl\Mechanism\PlainServerMechanism;
use Horde\Sasl\Mechanism\ScramServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\ServerMechanism;

/**
 * The stock {@see ServerMechanismFactory} built from the mechanisms this
 * library currently implements server-side.
 *
 * Unlike the client factory, the credential-store seam is fixed per server
 * instance (a server has one user directory, not one per authentication
 * attempt), so the two lookups are constructor dependencies rather than
 * `create()` parameters — `create()` keeps the interface's
 * `(MechanismName): ServerMechanism` shape. PLAIN, LOGIN, and CRAM-MD5 are
 * built from {@see PasswordLookup}; the SCRAM family from
 * {@see ScramCredentialLookup}.
 *
 * DIGEST-MD5 is implemented ({@see \Horde\Sasl\Mechanism\DigestMd5ServerMechanism})
 * but, like {@see \Horde\Sasl\Mechanism\DigestMd5ClientMechanism} on the client
 * side, is not wired into this factory: it needs the protocol service name and
 * target hostname (for `digest-uri` validation) plus an optional realm, and
 * `create()`'s `(MechanismName): ServerMechanism` shape has no room for that
 * connection context. Construct it directly instead.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class DefaultServerMechanismFactory implements ServerMechanismFactory
{
    /**
     * @param PasswordLookup            $passwordLookup       Backs PLAIN, LOGIN,
     *                                                        and CRAM-MD5.
     * @param ScramCredentialLookup     $scramCredentialLookup Backs the SCRAM
     *                                                        family.
     * @param ChannelBindingProvider|null $binding             Required to
     *                                                        construct the
     *                                                        -PLUS variants.
     */
    public function __construct(
        private readonly PasswordLookup $passwordLookup,
        private readonly ScramCredentialLookup $scramCredentialLookup,
        private readonly ?ChannelBindingProvider $binding = null,
        private readonly bool $includeDraftMechanisms = false,
    ) {}

    public function available(): array
    {
        $mechanisms = [
            MechanismName::Anonymous,
            MechanismName::Plain,
            MechanismName::Login,
            MechanismName::CramMd5,
            MechanismName::ScramSha1,
        ];

        if ($this->hasChannelBinding()) {
            $mechanisms[] = MechanismName::ScramSha1Plus;
        }
        $mechanisms[] = MechanismName::ScramSha256;
        if ($this->hasChannelBinding()) {
            $mechanisms[] = MechanismName::ScramSha256Plus;
        }

        if ($this->includeDraftMechanisms) {
            $draft = [
                MechanismName::ScramSha512,
                MechanismName::ScramSha224,
                MechanismName::ScramSha384,
                MechanismName::ScramSha3_512,
            ];
            if ($this->hasChannelBinding()) {
                array_push(
                    $draft,
                    MechanismName::ScramSha512Plus,
                    MechanismName::ScramSha224Plus,
                    MechanismName::ScramSha384Plus,
                    MechanismName::ScramSha3_512Plus,
                );
            }
            array_push($mechanisms, ...$draft);
        }

        return $mechanisms;
    }

    public function create(MechanismName $mechanism): ServerMechanism
    {
        if (!in_array($mechanism, $this->available(), true)) {
            throw new UnsupportedMechanismException(
                $mechanism->value . ' cannot be constructed by this factory.'
            );
        }

        return match ($mechanism) {
            MechanismName::Anonymous => new AnonymousServerMechanism(),
            MechanismName::Plain => new PlainServerMechanism($this->passwordLookup),
            MechanismName::Login => new LoginServerMechanism($this->passwordLookup),
            MechanismName::CramMd5 => new CramMd5ServerMechanism($this->passwordLookup),
            MechanismName::ScramSha1,
            MechanismName::ScramSha1Plus,
            MechanismName::ScramSha256,
            MechanismName::ScramSha256Plus,
            MechanismName::ScramSha512,
            MechanismName::ScramSha512Plus,
            MechanismName::ScramSha224,
            MechanismName::ScramSha224Plus,
            MechanismName::ScramSha384,
            MechanismName::ScramSha384Plus,
            MechanismName::ScramSha3_512,
            MechanismName::ScramSha3_512Plus => new ScramServerMechanism(
                $mechanism,
                $this->scramCredentialLookup,
                $this->binding,
            ),
            default => throw new UnsupportedMechanismException(
                $mechanism->value . ' cannot be constructed by this factory.'
            ),
        };
    }

    private function hasChannelBinding(): bool
    {
        return $this->binding !== null && $this->binding->available() !== [];
    }
}
