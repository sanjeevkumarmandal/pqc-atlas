"""Regression tests for PQC-Atlas detectors v4. Run: python test_detectors.py"""
from detectors import scan_file

def ev(line, lang, algo):
    r = [f for f in scan_file(line, lang, "r", "a/b", "h") if f["algorithm"] == algo]
    return r[0]["evidence"] if r else None

CASES = [  # (line, language, algorithm, expected evidence; None = no finding)
 ("priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "Go", "ECDSA", "code"),
 ("use ed25519_dalek::Keypair;", "Rust", "Ed25519", "code"),
 ("Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");", "Java", "AES", "code"),
 ("cipher = AES.new(key, AES.MODE_EAX) # EAX mode", "Python", "AES", "code"),
 ("#include <openssl/rsa.h>\nRSA_new();", "C", "RSA", "code"),
 ("\"golang.org/x/crypto/curve25519\"", "Go", "X25519", "code"),
 ("SecretType::X25519,", "Rust", "X25519", "code"),
 ("testKAT(t, NewDilithium2(false), \"Dilithium2\")", "Go", "ML-DSA", "code"),
 ("prefs := []tls.CurveID{tls.X25519MLKEM768}", "Go", "Hybrid-PQ", "code"),
 ("return nil, fmt.Errorf(\"must contain a RSA private key\")", "Go", "RSA", "text"),
 ("require.Equal(t, \"no valid RSA or ECDSA certificates\", err.Error())", "Go", "ECDSA", "text"),
 ("srcInfo := \"ECDSA signature scheme demo text\"", "Go", "ECDSA", "constant"),
 ("-----END RSA PRIVATE KEY-----", "Go", "RSA", "pem"),
 ("DEK-Info: AES-128-CBC,7C6DBCBC7154D4962B02F3260DAB7263", "Go", "AES", "pem"),
 ("X25519,", "Rust", "X25519", "constant"),
 ("FALCON512,", "Rust", "Falcon/FN-DSA", "constant"),
 ("var RSA = PublicKeyAlgorithmInfo{", "Go", "RSA", "constant"),
 ("pub const SSH_KEYTYPE_ED25519_CERT01: ssh_keytypes_e = 14;", "Rust", "Ed25519", "constant"),
 ("#define kAESName \"AES/EBU\"", "C", "AES", None),
 ("// RSA is mentioned only in a comment", "Go", "RSA", None),
 ("x = 1  # uses RSA here", "Python", "RSA", None),
 ("import \"github.com/KyberNetwork/wallet-cache\"", "Go", "ML-KEM", None),
 ("const dilithium = new CryptoCoin()", "JavaScript", "ML-DSA", None),
]
if __name__ == "__main__":
    bad = 0
    for line, lang, algo, want in CASES:
        got = ev(line, lang, algo)
        if got != want:
            bad += 1; print("FAIL", repr(line[:60]), algo, "expected", want, "got", got)
    print(f"{len(CASES) - bad}/{len(CASES)} passed")
