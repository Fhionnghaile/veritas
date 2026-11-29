<?php
declare(strict_types=1);
namespace Veritas;

/**
 * In-memory revocation set. In its own file (PSR-4) since 28 Nov 2026, so Composer loads it on
 * demand instead of eagerly at start-up; that is also what lets mutation testing reach it.
 */
final class InMemoryRevocation implements Revocation
{
    /** @var array<string,bool> */
    private array $set = [];
    public function __construct(array $jtis = []) { foreach ($jtis as $j) { $this->set[$j] = true; } }
    public function revoke(string $jti): void { $this->set[$jti] = true; }
    public function isRevoked(string $jti): bool { return isset($this->set[$jti]); }
}
