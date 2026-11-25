"""PQC-Atlas detector rules, v2. One finding per (file, algorithm), with match counts."""
import re, hashlib

I = re.I
# Ordered list: (algorithm, quantum_status, usage, compiled regex)
RULES = [
 ("Hybrid-PQ","hybrid","key_exchange", re.compile(r"X25519_?MLKEM768|X25519_?Kyber768|SecP256r1MLKEM768|SecP384r1MLKEM1024", I)),
 ("ML-KEM","safe","key_exchange", re.compile(r"\bML[-_]?KEM\b|\bmlkem|\bkyber[-_]?(512|768|1024)\b|crystals[-_ ]?kyber|pqcrystals_kyber|OQS_KEM_alg_kyber", I)),
 ("ML-DSA","safe","signing", re.compile(r"\bML[-_]?DSA\b|\bmldsa|\bdilithium[-_]?[2-5]\b|crystals[-_ ]?dilithium|pqcrystals_dilithium|OQS_SIG_alg_dilithium", I)),
 ("SLH-DSA","safe","signing", re.compile(r"\bSLH[-_]?DSA\b|sphincs", I)),
 ("Falcon/FN-DSA","safe","signing", re.compile(r"\bFalcon[-_]?(512|1024)\b|\bFN[-_]?DSA\b", I)),
 ("liboqs","safe","library", re.compile(r"\bliboqs\b|\boqs\.|\bOQS_(KEM|SIG)_")),
 ("RSA","vulnerable","asymmetric", re.compile(r"\bRSA\b|rsa\.GenerateKey|rsa\.generate_private_key|RSA_(new|generate_key(_ex)?|sign|verify|public_encrypt|private_decrypt)\b|EVP_PKEY_RSA|SHA\d+withRSA|\"RSA/|RSASSA|RSA\.generate|generate_rsa|rsa_keygen")),
 ("ECDSA","vulnerable","signing", re.compile(r"\bECDSA\b|ecdsa\.GenerateKey|\"SHA\d*withECDSA\"")),
 ("ECDH","vulnerable","key_exchange", re.compile(r"\bECDH\b|ECDH_compute_key|ec\.ECDH\(\)|ecdh\.P(256|384|521)")),
 ("EC-generic","vulnerable","signing_or_kex", re.compile(r"ec\.generate_private_key|EC_KEY_(new|generate_key)|EVP_PKEY_EC\b|getInstance\(\s*\"EC\"")),
 ("DH","vulnerable","key_exchange", re.compile(r"\bDiffieHellman\b|DH_generate_key|DH_new\(|getInstance\(\s*\"DH\"|dh\.generate_parameters")),
 ("DSA","vulnerable","signing", re.compile(r"\bDSA_generate|getInstance\(\s*\"DSA\"|dsa\.generate_private_key")),
 ("Ed25519","vulnerable","signing", re.compile(r"\bEd25519\b|ed25519[._]", I)),
 ("X25519","vulnerable","key_exchange", re.compile(r"\bX25519\b|x25519[._]|\bCurve25519\b", I)),
 ("AES","symmetric","encryption", re.compile(r"\bAES[-_]?(128|192|256)\b|AES\.new\(|\"AES/")),
]
HYBRID_SUPPRESSES = {"X25519","ECDH","EC-generic","ML-KEM"}

KEYSIZE = re.compile(r"\b(1024|2048|3072|4096|7680|8192)\b")
CURVE = re.compile(r"\b(secp256r1|secp384r1|secp521r1|P-?256|P-?384|P-?521|prime256v1|secp256k1)\b", I)
LIBS = {k: re.compile(v) for k, v in {
 "openssl":r"openssl|EVP_|<openssl/","java-jca":r"java\.security|javax\.crypto",
 "python-cryptography":r"from cryptography|import cryptography","pycryptodome":r"Crypto\.|Cryptodome",
 "go-crypto":r"\"crypto/","nodejs-crypto":r"require\(['\"]crypto['\"]\)|from ['\"]crypto['\"]",
 "bouncycastle":r"bouncycastle","rustls/ring":r"\brustls\b|\bring::","libsodium":r"sodium_|libsodium","liboqs":r"liboqs"}.items()}

VENDORED = re.compile(r"(^|/)(vendor|third[_-]?party|3rdparty|external|extern|deps|node_modules|contrib)(/|$)", I)
CRYPTO_IMPL = re.compile(r"openssl|libressl|boringssl|mbedtls|wolfssl|libsodium|liboqs|pqclean|bouncycastle|botan|gnutls|libgcrypt|cryptopp|pycryptodome|rustcrypto|\bnss\b|tomcrypt|tommath", I)

HASH_COMMENT_LANGS = {"Python"}

def _is_comment(s, lang):
    if lang in HASH_COMMENT_LANGS: return s.startswith("#")
    return s.startswith(("//", "/*", "*"))

def scan_file(text, lang, repo_id, path, file_id):
    libs = ";".join(k for k, r in LIBS.items() if r.search(text)) or "unknown"
    vendored = bool(VENDORED.search(path))
    impl = bool(CRYPTO_IMPL.search(repo_id) or CRYPTO_IMPL.search(path))
    agg = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or _is_comment(s, lang): continue
        hits = [(a, st, u) for a, st, u, rx in RULES if rx.search(line)]
        if any(a == "Hybrid-PQ" for a, _, _ in hits):
            hits = [h for h in hits if h[0] not in HYBRID_SUPPRESSES]
        for a, st, u in hits:
            d = agg.get(a)
            if d is None:
                ks = KEYSIZE.search(line); cv = CURVE.search(line)
                d = agg[a] = dict(repo_id=repo_id, file_id=file_id, file_path_hash=hashlib.sha256(path.encode()).hexdigest()[:16],
                    language=lang, library=libs, algorithm=a, usage=u, quantum_status=st,
                    key_size=int(ks.group(1)) if ks and a == "RSA" else None,
                    curve=cv.group(1) if cv else None, first_line=lineno, n_matches=0,
                    is_vendored=vendored, is_crypto_impl=impl, snippet_audit_only=s[:200])
            d["n_matches"] += 1
    return list(agg.values())
