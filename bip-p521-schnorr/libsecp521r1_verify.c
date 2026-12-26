#include <stdio.h>
#include <string.h>
#include "secp521r1.h"
#include "secp521r1_schnorrsig.h"
/* Verifies with libsecp521r1 as bip-tapscript-c2 implementations call it:
 * a 66-byte key and a 132-byte signature only. Reads lines of
 * <pubkey hex> <message hex, or - for empty> <signature hex> from stdin
 * and prints 1 or 0 for each. Build: see differential.py. */
static size_t unhex(const char *h, unsigned char *o) {
    size_t n = strlen(h) / 2, i;
    for (i = 0; i < n; i++) { unsigned v = 0; sscanf(h + 2 * i, "%2x", &v); o[i] = (unsigned char)v; }
    return n;
}
int main(void) {
    char a[1000], m[1000], s[1000];
    unsigned char pk[500], msg[500], sig[500];
    secp521r1_selftest(); /* before the static context is used */
    while (scanf("%999s %999s %999s", a, m, s) == 3) {
        size_t pl = unhex(a, pk), ml = strcmp(m, "-") ? unhex(m, msg) : 0, sl = unhex(s, sig);
        secp521r1_pubkey p;
        int ok = pl == 66 && sl == 132 && secp521r1_ec_pubkey_parse(secp521r1_context_static, &p, pk, 66) &&
                 secp521r1_schnorrsig_verify(secp521r1_context_static, sig, msg, ml, &p);
        printf("%d\n", ok);
    }
    return 0;
}
