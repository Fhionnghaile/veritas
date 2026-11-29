<?php
declare(strict_types=1);
namespace Veritas\Tests;
use PHPUnit\Framework\TestCase;
use Veritas\{Credential, Endpoint, Issuer, Verifier, InMemoryRevocation};

/**
 * Tests aimed at what mutation testing (Infection, 28 Nov 2026) showed the suite missed:
 * the exact token encoding, canonical JSON, the endpoint's fail-closed parsing, share-grant
 * structure, and every malformed-token branch of the verifier.
 */
final class HardeningTest extends TestCase
{
    private array $v;
    private Issuer $iss;
    private Verifier $ver;
    private int $now;

    protected function setUp(): void
    {
        $this->v = json_decode(file_get_contents(__DIR__.'/../samples/vectors.json'), true);
        $seed = sodium_base642bin(strtr($this->v['TEST_ONLY_private_seed_b64url'], '-_', '+/'), SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING);
        $this->iss = new Issuer($seed);
        $this->ver = new Verifier($this->v['issuer_public_key_b64url']);
        $this->now = $this->v['verify_at_unix'];
    }

    private function claims(array $extra = []): array
    {
        return $extra + ['iss' => 'i', 'sub' => 's', 'skill' => 'docker', 'iat' => $this->now - 1, 'exp' => $this->now + 100, 'jti' => 'c1'];
    }

    public function testBase64urlIsUnpaddedUrlSafeAndStrict(): void
    {
        $this->assertSame('-_8', Credential::b64urlEncode("\xfb\xff"));          // url-safe alphabet, '=' stripped
        $this->assertSame('YQ', Credential::b64urlEncode('a'));                    // no padding
        $this->assertSame("\xfb\xff", Credential::b64urlDecode('-_8'));
        try { Credential::b64urlDecode('*not base64*'); $this->fail('accepted invalid base64url'); }
        catch (\InvalidArgumentException $e) { $this->assertSame('bad base64url', $e->getMessage()); }
        foreach (explode('.', $this->iss->issue($this->claims())) as $part) {
            $this->assertStringNotContainsString('=', $part);
        }
    }

    public function testCanonicalJsonIsSortedCompactAndUnescaped(): void
    {
        $this->assertSame('{"a":2,"b":1}', Credential::canonical(['b' => 1, 'a' => 2]));
        $this->assertSame('{"n":"é","u":"a/b"}', Credential::canonical(['u' => 'a/b', 'n' => 'é']));
        // claim order must not change the signed bytes
        $this->assertSame($this->iss->issue($this->claims()), $this->iss->issue(array_reverse($this->claims(), true)));
        $this->assertSame('v1.abc', Credential::signingInput('abc'));
    }

    public function testEndpointRevocationListParsingFailsClosed(): void
    {
        $dir = sys_get_temp_dir() . '/vh-' . bin2hex(random_bytes(4)); mkdir($dir);
        $cases = [
            'ok.json' => ['{"revoked":["a","b"]}', true],
            'empty.json' => ['{"revoked":[]}', true],
            'notlist.json' => ['{"revoked":"a"}', false],
            'nokey.json' => ['{"other":[]}', false],
            'list.json' => ['["a"]', false],
            'nonstring.json' => ['{"revoked":["a",1]}', false],
            'garbage.json' => ['{', false],
            'scalar.json' => ['42', false],
        ];
        foreach ($cases as $f => [$json, $ok]) {
            file_put_contents("$dir/$f", $json);
            $r = Endpoint::loadRevocation("$dir/$f");
            $this->assertSame($ok, $r instanceof InMemoryRevocation, $f);
        }
        $this->assertNull(Endpoint::loadRevocation("$dir/missing.json"));
        $this->assertTrue(Endpoint::loadRevocation("$dir/ok.json")->isRevoked('b'));
        $this->assertFalse(Endpoint::loadRevocation("$dir/ok.json")->isRevoked('c'));
        $res = Endpoint::verify($this->v['issuer_public_key_b64url'], "$dir/garbage.json", $this->iss->issue($this->claims()), $this->now);
        $this->assertSame(['valid' => false, 'reason' => 'revocation list unavailable', 'payload' => null], $res);
        array_map('unlink', glob("$dir/*")); rmdir($dir);
    }

    public function testInMemoryRevocation(): void
    {
        $r = new InMemoryRevocation(['x', 'y']);
        $this->assertTrue($r->isRevoked('x'));
        $this->assertTrue($r->isRevoked('y'));
        $this->assertFalse($r->isRevoked('z'));
        $r->revoke('z');
        $this->assertTrue($r->isRevoked('z'));
        $this->assertFalse((new InMemoryRevocation())->isRevoked('x'));
    }

    public function testShareGrantStructure(): void
    {
        $tok = $this->iss->issue($this->claims());
        $share = $this->iss->makeShare($tok, ['k1' => 'skill', 'k2' => 'iss'], 60, $this->now);
        [$pre, $b64] = explode('.', $share);
        $this->assertSame('s1', $pre);
        $grant = json_decode(Credential::b64urlDecode($b64), true);
        $this->assertSame(['skill', 'iss'], $grant['disc']);              // a plain list, keys dropped
        $this->assertSame($this->now + 60, $grant['exp']);
        $this->assertSame($tok, $grant['cred']);
        $this->assertMatchesRegularExpression('/^share_[0-9a-f]{12}$/', $grant['jti']);
        $out = $this->ver->verifyShare($share, $this->now);
        $this->assertSame(['iss' => 'i', 'skill' => 'docker'], $out['payload']);
    }

    public function testShareRejections(): void
    {
        $tok = $this->iss->issue($this->claims());
        $share = $this->iss->makeShare($tok, ['skill'], 60, $this->now);
        $this->assertSame('share expired', $this->ver->verifyShare($share, $this->now + 61)['reason']);
        $this->assertTrue($this->ver->verifyShare($share, $this->now + 60)['valid']);
        $this->assertSame('bad share format', $this->ver->verifyShare('v1.' . explode('.', $share, 2)[1], $this->now)['reason']);
        $this->assertSame('bad share format', $this->ver->verifyShare('s1.abc', $this->now)['reason']);
        [$p, $b, $s] = explode('.', $share);
        $this->assertSame('share signature invalid', $this->ver->verifyShare("$p.$b." . Credential::b64urlEncode(str_repeat("\0", 64)), $this->now)['reason']);
        $this->assertSame('malformed share', $this->ver->verifyShare("$p.$b.*", $this->now)['reason']);
        $jti = json_decode(Credential::b64urlDecode($b), true)['jti'];
        $this->assertSame('share revoked', (new Verifier($this->v['issuer_public_key_b64url'], new InMemoryRevocation([$jti])))->verifyShare($share, $this->now)['reason']);
        $expiredInner = $this->iss->makeShare($this->iss->issue($this->claims(['exp' => $this->now - 5])), ['skill'], 60, $this->now);
        $this->assertSame('expired', $this->ver->verifyShare($expiredInner, $this->now)['reason']);
    }

    public function testEveryMalformedTokenBranch(): void
    {
        $tok = $this->iss->issue($this->claims());
        [$h, $b, $s] = explode('.', $tok);
        foreach (["$h.$b", "$h.$b.$s.x", "v2.$b.$s", '', "v1"] as $bad) {
            $this->assertSame('bad format', $this->ver->verify($bad, $this->now)['reason'], $bad);
        }
        $this->assertSame('malformed', $this->ver->verify("$h.$b.*", $this->now)['reason']);
        $this->assertSame('signature invalid', $this->ver->verify("$h.$b." . Credential::b64urlEncode(str_repeat("\0", 64)), $this->now)['reason']);
        $r = $this->ver->verify($tok, $this->now);
        $this->assertSame(['valid' => true, 'reason' => 'ok'], ['valid' => $r['valid'], 'reason' => $r['reason']]);
        $this->assertSame('c1', $r['payload']['jti']);
        $this->assertTrue($this->ver->verify($this->iss->issue($this->claims(['exp' => $this->now])), $this->now)['valid']);   // exp inclusive
        $this->assertSame('expired', $this->ver->verify($this->iss->issue($this->claims(['exp' => $this->now - 1])), $this->now)['reason']);
    }

    public function testKeyAndSeedLengthsAreChecked(): void
    {
        foreach ([fn() => new Issuer('short'), fn() => new Verifier(Credential::b64urlEncode('short'))] as $make) {
            try { $make(); $this->fail('accepted a wrong-length key'); } catch (\InvalidArgumentException $e) { $this->assertTrue(true); }
        }
    }

    /** Every rejection returns exactly {valid:false, reason, payload} with the documented payload. */
    public function testRejectionResultsAreExactShapes(): void
    {
        $tok = $this->iss->issue($this->claims());
        [$h, $b, $s] = explode('.', $tok);
        $zeroSig = Credential::b64urlEncode(str_repeat("\0", 64));
        $no = fn(string $reason, $payload = null) => ['valid' => false, 'reason' => $reason, 'payload' => $payload];
        $this->assertSame($no('bad format'), $this->ver->verify("$h.$b", $this->now));
        $this->assertSame($no('signature invalid'), $this->ver->verify("$h.$b.$zeroSig", $this->now));
        $this->assertSame($no('malformed'), $this->ver->verify("$h.$b.*", $this->now));
        // signed payloads that are valid JSON but not acceptable credentials
        $sk = sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair(sodium_base642bin(strtr($this->v['TEST_ONLY_private_seed_b64url'], '-_', '+/'), SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING)));
        $sign = function (string $json) use ($sk): string {
            $pb = Credential::b64urlEncode($json);
            return Credential::VERSION . '.' . $pb . '.' . Credential::b64urlEncode(sodium_crypto_sign_detached(Credential::signingInput($pb), $sk));
        };
        $this->assertSame($no('missing exp'), $this->ver->verify($sign('{"jti":"c1"}'), $this->now));
        $this->assertSame($no('missing exp'), $this->ver->verify($sign('{"exp":"soon","jti":"c1"}'), $this->now));
        $this->assertSame($no('missing exp'), $this->ver->verify($sign('"just a string"'), $this->now));
        $this->assertSame($no('missing jti'), $this->ver->verify($sign('{"exp":' . ($this->now + 9) . '}'), $this->now));
        $this->assertSame($no('missing jti'), $this->ver->verify($sign('{"exp":' . ($this->now + 9) . ',"jti":""}'), $this->now));
        $this->assertSame($no('malformed'), $this->ver->verify($sign('{not json'), $this->now));
        $exp = $this->claims(['exp' => $this->now - 1]);
        $r = $this->ver->verify($this->iss->issue($exp), $this->now);
        $this->assertSame([false, 'expired'], [$r['valid'], $r['reason']]);
        ksort($exp); $p = $r['payload']; ksort($p);
        $this->assertSame($exp, $p);
        $rv = (new Verifier($this->v['issuer_public_key_b64url'], new InMemoryRevocation(['c1'])))->verify($tok, $this->now);
        $this->assertSame([false, 'revoked', 'c1'], [$rv['valid'], $rv['reason'], $rv['payload']['jti']]);
        $this->assertSame(['valid', 'reason', 'payload'], array_keys($rv));

        $share = $this->iss->makeShare($tok, ['skill'], 60, $this->now);
        [$sp, $sb, $ss] = explode('.', $share);
        $this->assertSame($no('bad share format'), $this->ver->verifyShare("v1.$sb.$ss", $this->now));
        $this->assertSame($no('share signature invalid'), $this->ver->verifyShare("$sp.$sb.$zeroSig", $this->now));
        $this->assertSame($no('malformed share'), $this->ver->verifyShare("$sp.$sb.*", $this->now));
        $this->assertSame($no('share expired'), $this->ver->verifyShare($share, $this->now + 61));
        $jti = json_decode(Credential::b64urlDecode($sb), true)['jti'];
        $this->assertSame($no('share revoked'), (new Verifier($this->v['issuer_public_key_b64url'], new InMemoryRevocation([$jti])))->verifyShare($share, $this->now));
        $ok = $this->ver->verifyShare($share, $this->now);
        $this->assertSame(['valid' => true, 'reason' => 'ok', 'payload' => ['skill' => 'docker']], $ok);
    }
}
