"""PQC-Atlas detector rules, v3. One finding per (file, algorithm), with evidence classification."""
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
 ("AES","symmetric","encryption", re.compile(r"\bAES[-_]?(128|192|256)\b|AES\.new\(|\"AES/(?!EBU)")),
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

def _string_spans(line):
    spans, i, n = [], 0, len(line)
    while i < n:
        ch = line[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and line[j] != ch:
                j += 2 if line[j] == "\\" else 1
            spans.append((i, min(j, n))); i = j + 1
        else:
            i += 1
    return spans

def _strip_trailing_comment(line, lang):
    spans = _string_spans(line)
    def in_str(p): return any(a <= p <= b for a, b in spans)
    if lang in HASH_COMMENT_LANGS:
        for m in re.finditer(r"#", line):
            if not in_str(m.start()): return line[:m.start()]
    else:
        for m in re.finditer(r"//|/\*", line):
            if not in_str(m.start()) and (m.start() == 0 or line[m.start()-1] != ":"):
                return line[:m.start()]
    return line

PEM = re.compile(r"-----BEGIN")
IMPORT_LINE = re.compile(r"""^\s*((import|from|use|require|#include|extern crate|mod|pub mod|pub use)\b|(import\s+)?([\w.]+\s+)?"[^"\s]+"\s*,?\s*$)""")
TEXT_KW = re.compile(r"""(\bprint\w*|\bfprintf|\bputs|\blog(ger|ging)?\b|\bLOG\w*|\bconsole\.\w+|\becho\b|\bfmt\.\w+|\berrors?\.(New|Wrap\w*)|\braise\b|\bthrow\b|\bpanic\b|\bassert\w*|\bFatal\w*|\bWarn\w*|\bError\w*|\bformat!|\w+!\(|\bbail!|\bdescribe\b|\bit\b|\btest\b|\bBIO_printf|\bCRYPT_INFO|\bSo\b|\bDescription\b|\bShort\b|\bLong\b|\btitle\b|\babout\b|\bhelp\b|\bmessage\b|\bmsg\b|\btest_desc\b|\bbench_function\b|\bflag\.(String|Int|Bool)|\.Name)\s*[(:=!]""", re.I)
DOC_LINE = re.compile(r"^\s*(:param|@param|@return|[-*]\s+[A-Z])")
FUNCTIONAL = re.compile(r"\w*(getInstance|new|init|create|generate|cipher|cmac|algorithm|key_store|alias)\w*\(\s*(\w+\s*,\s*)?[\"']", re.I)
ENUM_LINE = re.compile(r"^\s*([A-Za-z_]*[A-Z0-9_]+)\s*(=\s*\d+|:\s*\d+)\s*,?\s*$|\benum\b")
TABLE_LINE = re.compile(r"^\s*(\{.*\"[^\"]*\".*\}\s*,?|REC\(.*)$")
CODE_PUNCT = re.compile(r"[(){}\[\];=<>]")

def _evidence(line, pos, spans):
    if PEM.search(line): return "pem"
    in_str = any(a <= pos <= b for a, b in spans)
    if not in_str:
        if ENUM_LINE.search(line) or TABLE_LINE.search(line): return "constant"
        if DOC_LINE.search(line): return "text"
        if not CODE_PUNCT.search(line) and len(line.split()) >= 5: return "text"
        return "code"
    if IMPORT_LINE.search(line): return "code"
    if TEXT_KW.search(line): return "text"
    if FUNCTIONAL.search(line): return "code"
    return "constant"

def scan_file(text, lang, repo_id, path, file_id):
    libs = ";".join(k for k, r in LIBS.items() if r.search(text)) or "unknown"
    vendored = bool(VENDORED.search(path))
    impl = bool(CRYPTO_IMPL.search(repo_id) or CRYPTO_IMPL.search(path))
    phash = hashlib.sha256(path.encode()).hexdigest()[:16]
    agg = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        if len(raw) > 2000: continue                      # minified or generated blob
        s = raw.strip()
        if not s: continue
        if (s.startswith("#") if lang in HASH_COMMENT_LANGS else s.startswith(("//", "/*", "*"))): continue
        line = _strip_trailing_comment(s, lang)
        if not line.strip(): continue
        spans = _string_spans(line)
        hits = [(a, st, u, rx.search(line)) for a, st, u, rx in RULES]
        hits = [(a, st, u, m) for a, st, u, m in hits if m]
        if any(a == "Hybrid-PQ" for a, _, _, _ in hits):
            hits = [h for h in hits if h[0] not in HYBRID_SUPPRESSES]
        for a, st, u, m in hits:
            ev = _evidence(line, m.start(), spans)
            d = agg.get(a)
            if d is None:
                ks = KEYSIZE.search(line); cv = CURVE.search(line)
                d = agg[a] = dict(repo_id=repo_id, file_id=file_id, file_path_hash=phash, language=lang, library=libs,
                    algorithm=a, usage=u, quantum_status=st, key_size=None, curve=None, first_line=lineno,
                    n_matches=0, n_code=0, n_text=0, n_constant=0, n_pem=0, evidence="",
                    is_vendored=vendored, is_crypto_impl=impl, snippet_audit_only=s[:200], _has_code=False)
            d["n_matches"] += 1; d["n_" + ev if ev != "code" else "n_code"] += 1
            if ev == "code" and not d["_has_code"]:       # prefer the first code line as the representative
                ks = KEYSIZE.search(line); cv = CURVE.search(line)
                d.update(first_line=lineno, snippet_audit_only=s[:200], _has_code=True)
                if ks and a == "RSA": d["key_size"] = int(ks.group(1))
                if cv: d["curve"] = cv.group(1)
    out = []
    for d in agg.values():
        d.pop("_has_code")
        d["evidence"] = "code" if d["n_code"] else max(("constant","text","pem"), key=lambda k: d["n_"+k])
        out.append(d)
    return out
