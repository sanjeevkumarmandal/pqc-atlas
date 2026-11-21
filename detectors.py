import re, hashlib

# (algorithm, quantum_status, usage, regex, languages)
RULES = [
 # Quantum-vulnerable asymmetric
 ("RSA","vulnerable","asymmetric",r"\bRSA\b|rsa\.GenerateKey|rsa\.generate_private_key|RSA_generate_key|KeyPairGenerator\.getInstance\(\s*\"RSA\"|generate_rsa|RSA\.generate|rsa_keygen","*"),
 ("ECDSA","vulnerable","signing",r"\bECDSA\b|ecdsa\.GenerateKey|ec\.generate_private_key|EC_KEY_new|\"SHA\d*withECDSA\"","*"),
 ("ECDH","vulnerable","key_exchange",r"\bECDH\b|ECDH_compute_key|ec\.ECDH\(\)|\"ECDH\"|ecdh\.P256|ecdh\.P384","*"),
 ("DH","vulnerable","key_exchange",r"\bDiffieHellman\b|DH_generate_key|KeyAgreement\.getInstance\(\s*\"DH\"|dh\.generate_parameters|DH_new\(","*"),
 ("Ed25519/X25519","vulnerable","signing_or_kex",r"\bEd25519\b|\bX25519\b|\bCurve25519\b|ed25519\.Generate|x25519","*"),
 ("DSA","vulnerable","signing",r"\bDSA_generate|KeyPairGenerator\.getInstance\(\s*\"DSA\"|dsa\.generate_private_key","*"),
 # Post-quantum
 ("ML-KEM","safe","key_exchange",r"\bML-?KEM\b|\bKyber(512|768|1024)?\b|mlkem|kyber","*"),
 ("ML-DSA","safe","signing",r"\bML-?DSA\b|\bDilithium[2-5]?\b|mldsa|dilithium","*"),
 ("SLH-DSA","safe","signing",r"\bSLH-?DSA\b|\bSPHINCS\+?|sphincs","*"),
 ("Falcon","safe","signing",r"\bFalcon-?(512|1024)\b|\bFN-?DSA\b","*"),
 ("Hybrid-PQ","hybrid","key_exchange",r"X25519MLKEM768|X25519Kyber768|SecP256r1MLKEM768","*"),
 ("liboqs","safe","library",r"\bliboqs\b|\boqs\.|OQS_KEM|OQS_SIG","*"),
 # Symmetric (context only; Grover halves security)
 ("AES","symmetric","encryption",r"\bAES[-_]?(128|192|256)\b|AES\.new\(|\"AES/","*"),
]
COMPILED = [(a,s,u,re.compile(p, re.I if a in("ML-KEM","ML-DSA","SLH-DSA") else 0)) for a,s,u,p,_ in RULES]

KEYSIZE = re.compile(r"\b(1024|2048|3072|4096|7680|8192)\b")
CURVE = re.compile(r"\b(secp256r1|secp384r1|secp521r1|P-?256|P-?384|P-?521|prime256v1|secp256k1)\b", re.I)
LIBS = {
 "openssl":r"openssl|EVP_|<openssl/","java-jca":r"java\.security|javax\.crypto","python-cryptography":r"from cryptography|import cryptography",
 "pycryptodome":r"Crypto\.|Cryptodome","go-crypto":r"\"crypto/","nodejs-crypto":r"require\(['\"]crypto['\"]\)|from ['\"]crypto['\"]","bouncycastle":r"bouncycastle",
 "rustls/ring":r"\brustls\b|\bring::","libsodium":r"sodium_|libsodium","liboqs":r"liboqs|oqs",
}
LIBS = {k:re.compile(v) for k,v in LIBS.items()}
EXT2LANG = {".py":"Python",".java":"Java",".go":"Go",".c":"C",".cc":"C++",".cpp":"C++",".h":"C",".js":"JavaScript",".ts":"TypeScript",".rs":"Rust",".cs":"C#"}

def scan_file(text, lang, repo_id, path):
    findings, libs = [], [k for k,r in LIBS.items() if r.search(text)]
    path_hash = hashlib.sha256(path.encode()).hexdigest()[:16]
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#","//","*","/*")): continue   # skip obvious comments
        for algo, status, usage, rx in COMPILED:
            if rx.search(line):
                ks = KEYSIZE.search(line); cv = CURVE.search(line)
                findings.append(dict(repo_id=repo_id, file_path_hash=path_hash, language=lang,
                    library=";".join(libs) or "unknown", algorithm=algo, usage=usage,
                    key_size=int(ks.group(1)) if ks and algo=="RSA" else None,
                    curve=cv.group(1) if cv else None, quantum_status=status, line_no=lineno))
    return findings
