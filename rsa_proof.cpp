#include <iostream>
#include <cstdlib>
#include <ctime>
#include <cmath>
#include <cstdio>

typedef unsigned long long u64;
typedef long long i64;

u64 mul_mod(u64 a, u64 b, u64 m)
{
    u64 result = 0;
    a %= m;
    while (b > 0)
    {
        if (b & 1)
        {
            if (result >= m - a)
                result -= m - a;
            else
                result += a;
        }
        if (a >= m - a)
            a -= m - a;
        else
            a <<= 1;
        b >>= 1;
    }
    return result;
}

u64 pow_mod(u64 base, u64 exp, u64 mod)
{
    u64 result = 1;
    base %= mod;
    while (exp > 0)
    {
        if (exp & 1)
            result = mul_mod(result, base, mod);
        exp >>= 1;
        base = mul_mod(base, base, mod);
    }
    return result;
}

u64 gcd(u64 a, u64 b)
{
    while (b != 0)
    {
        u64 t = b;
        b = a % b;
        a = t;
    }
    return a;
}

bool is_prime(u64 n)
{
    if (n < 2)
        return false;
    if (n < 4)
        return true;
    if (n % 2 == 0 || n % 3 == 0)
        return false;
    u64 limit = (u64)sqrt((double)n) + 1;
    for (u64 i = 5; i < limit; i += 6)
    {
        if (n % i == 0 || n % (i + 2) == 0)
            return false;
    }
    return true;
}

u64 rand_u64()
{
    u64 result = 0;
    for (int i = 0; i < 8; i++)
    {
        result = (result << 8) | ((u64)rand() & 0xFF);
    }
    return result;
}

u64 generate_prime(int bits)
{
    while (true)
    {
        u64 n = rand_u64();
        n |= (1ULL << (bits - 1)) | 1;
        n &= ((1ULL << bits) - 1);
        if (is_prime(n))
            return n;
    }
}

u64 mod_inverse(u64 a, u64 m)
{
    u64 m0 = m;
    i64 y = 0;
    i64 x = 1;
    if (m == 1)
        return 0;
    while (a > 1)
    {
        u64 q = a / m;
        u64 t = m;
        m = a % m;
        a = t;
        i64 old_y = y;
        y = x - (i64)q * y;
        x = old_y;
    }
    if (x < 0)
        x += (i64)m0;
    return (u64)x;
}

struct RSAKey
{
    u64 p, q, n, e, d;
};

RSAKey generate_rsa_key(int bits)
{
    RSAKey key;
    key.p = generate_prime(bits / 2);
    key.q = generate_prime(bits / 2);
    while (key.p == key.q)
    {
        key.q = generate_prime(bits / 2);
    }
    key.n = key.p * key.q;
    u64 phi = (key.p - 1) * (key.q - 1);
    key.e = 65537;
    while (gcd(key.e, phi) != 1)
    {
        key.e += 2;
    }
    key.d = mod_inverse(key.e, phi);
    return key;
}

u64 encrypt(u64 m, u64 e, u64 n)
{
    return pow_mod(m, e, n);
}

u64 decrypt(u64 c, u64 d, u64 n)
{
    return pow_mod(c, d, n);
}

void factor_rsa(u64 n, u64 *p, u64 *q)
{
    u64 limit = (u64)sqrt((double)n);
    for (u64 d = 2; d <= limit; d++)
    {
        if (n % d == 0)
        {
            *p = d;
            *q = n / d;
            return;
        }
    }
    *p = n;
    *q = 1;
}

int main()
{
    srand(time(0));

    printf("=== RSA Factoring Reduction Proof ===\n\n");

    int bit_size = 32;
    printf("Step 1: Generate RSA-%d key\n", bit_size);
    RSAKey key = generate_rsa_key(bit_size);
    printf("  Public: (e=%llu, n=%llu)\n", key.e, key.n);
    printf("  Private: d=%llu\n\n", key.d);

    u64 m = 42;
    printf("Step 2: Encrypt message m=%llu\n", m);
    u64 c = encrypt(m, key.e, key.n);
    printf("  Ciphertext c=%llu\n\n", c);

    printf("Step 3: Attacker factors n\n");
    u64 p, q;
    factor_rsa(key.n, &p, &q);
    printf("  Found factors: p=%llu, q=%llu\n\n", p, q);

    printf("Step 4: Attacker computes private key\n");
    u64 phi = (p - 1) * (q - 1);
    printf("  phi(n) = %llu\n", phi);
    u64 d_computed = mod_inverse(key.e, phi);
    printf("  Computed d = %llu\n", d_computed);
    printf("  Matches original: %s\n\n", (d_computed == key.d) ? "YES" : "NO");

    printf("Step 5: Attacker decrypts\n");
    u64 m_decrypted = decrypt(c, d_computed, key.n);
    printf("  Decrypted: %llu\n", m_decrypted);
    printf("  Original recovered: %s\n\n", (m_decrypted == m) ? "YES" : "NO");

    printf("=== Conclusion ===\n");
    printf("Private key d is computable from factors p and q.\n");
    printf("Breaking RSA reduces to factoring n = p * q.\n");

    return 0;
}
