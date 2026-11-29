<?php
declare(strict_types=1);
namespace Veritas;

/** Revocation by credential/share jti. Offline-checkable: a published, signed list in production. */
interface Revocation { public function isRevoked(string $jti): bool; }

// Scripts that load the library file by file (tests/run.php, public/verify.php, veritas-tla's trace
// validator) get the in-memory implementation with the interface, as before.
require_once __DIR__ . '/InMemoryRevocation.php';
