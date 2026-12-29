"""PQC-Atlas detector rules, v4.1. One finding per (file, algorithm), with evidence classification."""
import re, hashlib

I = re.I
# Ordered list: (algorithm, quantum_status, usage, compiled regex)
RULES = [
 ("Hybrid-PQ","hybrid","key_exchange", re.compile(r"X25519_?MLKEM768|X25519_?Kyber768|SecP256r1MLKEM768|SecP384r1MLKEM1024", I)),
 ("ML-KEM","safe","key_exchange", re.compile(r"\bML[-_]?KEM\b|mlkem|kyber[-_]?(512|768|1024)\b|crystals[-_ ]?kyber|pqcrystals_kyber|OQS_KEM_alg_kyber", I)),
 ("ML-DSA","safe","signing", re.compile(r"\bML[-_]?DSA\b|mldsa|dilithium[-_]?[2-5]\b|crystals[-_ ]?dilithium|pqcrystals_dilithium|OQS_SIG_alg_dilithium", I)),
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

PEM = re.compile(r"-----(BEGIN|END)|^\s*(DEK-Info|Proc-Type)\b")
IMPORT_LINE = re.compile(r"""^\s*((import|use|#include|extern crate|mod|pub mod|pub use)\b|from\s+\S+\s+import\b|require\s*\(|(const|var|let)\s+\w+\s*=\s*require\s*\(|(import\s+)?([\w.]+\s+)?"[^"\s]*[/.][^"\s]*"\s*$)""")
TEXT_KW = re.compile(r"""(\bprint\w*|\bfprintf|\bputs|\blog(ger|ging)?\b|\bLOG\w*|\bconsole\.\w+|\becho\b|\bfmt\.\w+|\berrors?\.(New|Wrap\w*)|\braise\b|\bthrow\b|\bpanic\b|\bassert\w*|\bFatal\w*|\bWarn\w*|\bError\w*|\bformat!|\w+!\(|\bbail!|\bdescribe\b|\bit\b|\btest\b|\bBIO_printf|\bCRYPT_INFO|\bSo\b|\bDescription\b|\bShort\b|\bLong\b|\btitle\b|\babout\b|\bhelp\b|\bmessage\b|\bmsg\b|\btest_desc\b|\bbench_function\b|\bflag\.(String|Int|Bool)|\.Name|\bOC_DBG|\bDEBUG\w*)\s*[(:=!]""", re.I)
TEST_ASSERT = re.compile(r"\b(assert|require|expect)\w*\s*[.(]", re.I)
DOC_LINE = re.compile(r"^\s*(:param|@param|@return|[-*]\s+[A-Z]|#\[doc\b)")
FUNCTIONAL = re.compile(r"\w*(getInstance|new|init|create|generate|cipher|cmac|algorithm|key_store|alias)\w*\(\s*(\w+\s*,\s*)?[\"']", re.I)
ENUM_LINE = re.compile(r"^\s*([A-Za-z_]*[A-Z0-9_]+)\s*(=\s*\d+|:\s*\d+)\s*,?\s*$|\benum\b")
TABLE_LINE = re.compile(r"^\s*(\{.*\"[^\"]*\".*\}\s*,?|REC\(.*)$")
BARE_IDENT = re.compile(r"^\s*\w+\s*[,;]?\s*$")                       # a lone name: list or enum entry
TUPLE_VARIANT = re.compile(r"^\s*[A-Z]\w*\(\s*[\w:]+\s*\)\s*,?\s*$")      # Enum variant with payload
PATH_STRING = re.compile(r"[\w./@+-]+\.(c|h|cc|cpp|hpp|rs|go|py|java|js|ts|cs)")
CONST_DEF = re.compile(r"^\s*(?:(?:pub|public|private|static|final|const)(?:\([\w:]+\))?\s+)+[A-Z][A-Z0-9_]*\s*(?::[^=]*)?=\s*[\"'\d]")
CJK = re.compile(r"[\u4e00-\u9fff]")
CIPHER_TOKEN = re.compile(r"[A-Z0-9]+(?:[-+:][A-Z0-9!]+){2,}")
CODE_PUNCT = re.compile(r"[(){};=<>]")
_RANK = {"code": 3, "constant": 2, "text": 1, "pem": 0}

def _one(line, m, spans):
    pos = m.start()
    if PEM.search(line): return "pem"
    if any(t.start() <= pos < t.end() for t in CIPHER_TOKEN.finditer(line)): return "constant"
    span = next(((a, b) for a, b in spans if a <= pos <= b), None)
    if span is None:
        if ENUM_LINE.search(line) or TABLE_LINE.search(line) or BARE_IDENT.search(line) or TUPLE_VARIANT.search(line): return "constant"
        decl = re.compile(r"^\s*(?:(?:var|let|const|static|final|pub|public|private)\s+)*" + re.escape(m.group(0)) +
                          r"\s*(?:\w+\s*)?(?::=|=)\s*(?:\"[^\"]*\"|\d+|[\w.]+\s*\{)")
        if decl.search(line): return "constant"
        if CONST_DEF.search(line): return "constant"
        if DOC_LINE.search(line): return "text"
        if not CODE_PUNCT.search(line):
            toks = line.split()
            if CJK.search(line): return "text"
            if len(toks) >= 5 and sum(bool(re.fullmatch(r"[A-Za-z][a-z]+[.,;:]?", t)) for t in toks) / len(toks) >= 0.3: return "text"
        toks = line.split()
        if len(toks) >= 9 and not re.search(r"[{};=]", line) and sum(bool(re.fullmatch(r"[A-Za-z][a-z]+[.,;:]?", t)) for t in toks) / len(toks) >= 0.6: return "text"

        return "code"
    if IMPORT_LINE.search(line): return "code"
    if PATH_STRING.fullmatch(line[span[0]+1:span[1]]): return "code"
    if TEXT_KW.search(line) or TEST_ASSERT.search(line): return "text"
    if FUNCTIONAL.search(line): return "code"
    return "constant"

def _evidence(line, rx, spans):
    best = None
    for m in rx.finditer(line):
        ev = _one(line, m, spans)
        if best is None or _RANK[ev] > _RANK[best]: best = ev
    return best or "constant"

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
        hits = [(a, st, u, rx) for a, st, u, rx in RULES if rx.search(line)]
        if any(a == "Hybrid-PQ" for a, _, _, _ in hits):
            hits = [h for h in hits if h[0] not in HYBRID_SUPPRESSES]
        for a, st, u, rx in hits:
            ev = _evidence(line, rx, spans)
            d = agg.get(a)
            if d is None:
                d = agg[a] = dict(repo_id=repo_id, file_id=file_id, file_path_hash=phash, language=lang, library=libs,
                    algorithm=a, usage=u, quantum_status=st, key_size=None, curve=None, first_line=lineno,
                    n_matches=0, n_code=0, n_text=0, n_constant=0, n_pem=0, evidence="",
                    is_vendored=vendored, is_crypto_impl=impl, snippet_audit_only=s[:200], _has_code=False)
            d["n_matches"] += 1; d["n_" + ev] += 1
            if ev == "code" and not d["_has_code"]:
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
