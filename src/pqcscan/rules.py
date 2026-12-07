# Copyright 2026 kosa8
# SPDX-License-Identifier: Apache-2.0
"""Detection rules.

Each rule names one algorithm use that a quantum computer breaks (or a
post-quantum / hybrid use worth inventorying), the file kinds it applies to,
and a regular expression matched one line at a time. Patterns name concrete
APIs, constants and config keys rather than bare words such as "RSA", which
keeps prose, comments about RSA and variable names from matching.
"""
import re

# Categories
VULNERABLE = "vulnerable"  # broken by a cryptographically relevant quantum computer
HYBRID = "hybrid"          # classical + post-quantum together
PQ = "pq"                  # post-quantum only
UNKNOWN = "unknown"        # a crypto library or setting whose algorithm cannot be told statically

# Severities, highest first. Key exchange and encryption are "high": traffic
# recorded today can be decrypted later ("harvest now, decrypt later").
SEVERITIES = ("high", "medium", "low", "info")

HINT_KEX = ("Move key exchange to a hybrid: X25519MLKEM768 in TLS, mlkem768x25519-sha256 in SSH, "
            "or ML-KEM-768 (FIPS 203) alongside the classical exchange. Fix key exchange first: "
            "recorded traffic can be decrypted later.")
HINT_ENC = ("RSA encryption and key transport are broken by a quantum computer. Wrap keys with "
            "ML-KEM (FIPS 203), ideally in a hybrid with the current scheme.")
HINT_SIG = ("Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or a hybrid/composite signature, "
            "and keep the algorithm configurable. Start with long-lived signatures (releases, firmware, "
            "audit logs, root keys).")
HINT_JWT = ("JOSE has no finished post-quantum algorithm yet (ML-DSA for JOSE/COSE is an IETF draft). "
            "Keep 'alg' configurable, keep tokens short-lived, and track the drafts.")
HINT_SMALL = ("Keys under 2048 bits are weak even against classical attacks. Move to 3072-bit RSA now "
              "and plan the post-quantum migration.")
HINT_PRIVKEY = ("A private key is committed to the repository. Remove it from the tree and the history, "
                "and rotate it.")
HINT_PREPQ = ("Kyber, Dilithium and SPHINCS+ are pre-standard names. Move to the standardized "
              "ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).")
HINT_PQ = "Post-quantum algorithm in use. Keep it in your crypto inventory."
HINT_HYBRID = "Hybrid post-quantum key exchange in use. Keep it in your crypto inventory."
HINT_LIB = ("Crypto library dependency. Check which algorithms your code calls through it; "
            "newer releases may add ML-KEM / ML-DSA.")
HINT_SSH_HOSTKEY = ("Legacy SSH host or user key type. Drop ssh-rsa (SHA-1) and ssh-dss; plan for "
                    "post-quantum signatures as OpenSSH adds them.")

# File kinds
CODE = "code"
CONFIG = "config"
MANIFEST = "manifest"


class Rule:
    __slots__ = ("id", "algorithm", "category", "severity", "kinds", "langs", "rx", "why", "hint")

    def __init__(self, id, algorithm, category, severity, kinds, pattern, why, hint, langs=None, flags=0):
        self.id = id
        self.algorithm = algorithm
        self.category = category
        self.severity = severity
        self.kinds = kinds
        self.langs = langs  # None: any language of that kind
        self.rx = re.compile(pattern, flags)
        self.why = why
        self.hint = hint


def V(id, alg, sev, pattern, why, hint, langs=None, kinds=(CODE,), flags=0):
    return Rule(id, alg, VULNERABLE, sev, kinds, pattern, why, hint, langs, flags)


WHY_KEX = "Classical key exchange: Shor's algorithm recovers the shared secret."
WHY_RSA_ENC = "RSA encryption/key transport: Shor's algorithm recovers the private key."
WHY_SIG = "Classical signature: Shor's algorithm lets an attacker forge signatures."

PY, GO, JS, JAVA, CS, RS, C, RB, PHP, SWIFT = "python", "go", "js", "java", "csharp", "rust", "c", "ruby", "php", "swift"

RULES = [
    # ---------------- Python ----------------
    V("py-rsa-generate", "RSA", "medium", r"\brsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(|\brsa\.newkeys\s*\(", WHY_SIG, HINT_SIG, [PY]),
    V("py-rsa-oaep", "RSA", "high", r"\bpadding\.OAEP\s*\(|\bPKCS1_OAEP\.new\s*\(|\brsa\.encrypt\s*\(", WHY_RSA_ENC, HINT_ENC, [PY]),
    V("py-ecdsa", "ECDSA", "medium", r"\bec\.generate_private_key\s*\(|\bec\.ECDSA\s*\(|\bECC\.generate\s*\(|\becdsa\.SigningKey\.generate\s*\(|\bECDSAKey\b", WHY_SIG, HINT_SIG, [PY]),
    V("py-ecdh", "ECDH", "high", r"\bec\.ECDH\s*\(", WHY_KEX, HINT_KEX, [PY]),
    V("py-x25519", "X25519", "high", r"\bX25519PrivateKey\b|\bX448PrivateKey\b|\bnacl\.public\.(PrivateKey|Box)\b", WHY_KEX, HINT_KEX, [PY]),
    V("py-ed25519", "EdDSA", "medium", r"\bEd25519PrivateKey\b|\bEd448PrivateKey\b|\bnacl\.signing\.SigningKey\b|\bEd25519Key\b", WHY_SIG, HINT_SIG, [PY]),
    V("py-dh", "DH", "high", r"\bdh\.generate_parameters\s*\(|\bDHParameterNumbers\b", WHY_KEX, HINT_KEX, [PY]),
    V("py-dsa", "DSA", "medium", r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(|\bDSSKey\b", WHY_SIG, HINT_SIG, [PY]),
    V("py-rsa-paramiko", "RSA", "medium", r"\bRSAKey\s*[.(]", WHY_SIG, HINT_SIG, [PY]),
    V("py-small-rsa", "RSA-small", "high", r"\bkey_size\s*=\s*(512|768|1024)\b|\bRSA\.generate\s*\(\s*(512|768|1024)\b|\brsa\.newkeys\s*\(\s*(512|768|1024)\b", "RSA key under 2048 bits.", HINT_SMALL, [PY]),

    # ---------------- Go ----------------
    V("go-rsa", "RSA", "medium", r"\brsa\.(GenerateKey|SignPKCS1v15|SignPSS|GenerateMultiPrimeKey)\s*\(", WHY_SIG, HINT_SIG, [GO]),
    V("go-rsa-enc", "RSA", "high", r"\brsa\.(EncryptOAEP|EncryptPKCS1v15)\s*\(", WHY_RSA_ENC, HINT_ENC, [GO]),
    V("go-ecdsa", "ECDSA", "medium", r"\becdsa\.(GenerateKey|Sign|SignASN1)\s*\(", WHY_SIG, HINT_SIG, [GO]),
    V("go-ed25519", "EdDSA", "medium", r"\bed25519\.(GenerateKey|Sign|NewKeyFromSeed)\s*\(", WHY_SIG, HINT_SIG, [GO]),
    V("go-ecdh", "ECDH", "high", r"\becdh\.(P256|P384|P521|X25519)\s*\(\s*\)|\bcurve25519\.(X25519|ScalarMult)\s*\(", WHY_KEX, HINT_KEX, [GO]),
    V("go-tls-curves", "ECDH", "high", r"^(?!.*MLKEM).*\btls\.(CurveP256|CurveP384|CurveP521|X25519)\b(?!MLKEM)", "TLS key exchange group without a post-quantum part.", HINT_KEX, [GO]),
    V("go-small-rsa", "RSA-small", "high", r"\brsa\.GenerateKey\s*\([^,]+,\s*(512|768|1024)\s*\)", "RSA key under 2048 bits.", HINT_SMALL, [GO]),

    # ---------------- JavaScript / TypeScript ----------------
    V("js-keypair-sig", "RSA/ECDSA/EdDSA", "medium", r"\bgenerateKeyPair(Sync)?\s*\(\s*['\"](rsa|rsa-pss|ec|ed25519|ed448|dsa)['\"]", WHY_SIG, HINT_SIG, [JS]),
    V("js-keypair-kex", "X25519/DH", "high", r"\bgenerateKeyPair(Sync)?\s*\(\s*['\"](x25519|x448|dh)['\"]", WHY_KEX, HINT_KEX, [JS]),
    V("js-ecdh", "ECDH", "high", r"\bcreateECDH\s*\(|\bcreateDiffieHellman(Group)?\s*\(|\bgetDiffieHellman\s*\(", WHY_KEX, HINT_KEX, [JS]),
    V("js-rsa-enc", "RSA", "high", r"\bpublicEncrypt\s*\(|\bprivateDecrypt\s*\(", WHY_RSA_ENC, HINT_ENC, [JS]),
    V("js-webcrypto-kex", "ECDH/X25519", "high", r"\bname\s*:\s*['\"](ECDH|X25519|RSA-OAEP)['\"]", WHY_KEX, HINT_KEX, [JS]),
    V("js-webcrypto-sig", "RSA/ECDSA/EdDSA", "medium", r"\bname\s*:\s*['\"](RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519)['\"]", WHY_SIG, HINT_SIG, [JS]),
    V("js-forge-rsa", "RSA", "medium", r"\bpki\.rsa\.generateKeyPair\s*\(|\bnew\s+NodeRSA\s*\(", WHY_SIG, HINT_SIG, [JS]),
    V("js-nacl-box", "X25519", "high", r"\bnacl\.box(\.keyPair)?\s*\(|\bx25519\.(getSharedSecret|scalarMult)\s*\(", WHY_KEX, HINT_KEX, [JS]),
    V("js-small-rsa", "RSA-small", "high", r"\bmodulusLength\s*:\s*(512|768|1024)\b", "RSA key under 2048 bits.", HINT_SMALL, [JS]),

    # ---------------- Java / Kotlin / Scala ----------------
    V("java-keypair-sig", "RSA/ECDSA/EdDSA/DSA", "medium", r"KeyPairGenerator\.getInstance\s*\(\s*\"(RSA|RSASSA-PSS|EC|DSA|Ed25519|Ed448|EdDSA)\"", WHY_SIG, HINT_SIG, [JAVA]),
    V("java-keypair-kex", "DH/XDH", "high", r"KeyPairGenerator\.getInstance\s*\(\s*\"(DH|DiffieHellman|XDH|X25519|X448)\"", WHY_KEX, HINT_KEX, [JAVA]),
    V("java-keyagreement", "ECDH/DH", "high", r"KeyAgreement\.getInstance\s*\(\s*\"(ECDH|DH|DiffieHellman|XDH|X25519|X448)\"", WHY_KEX, HINT_KEX, [JAVA]),
    V("java-signature", "RSA/ECDSA/EdDSA/DSA", "medium", r"Signature\.getInstance\s*\(\s*\"([A-Za-z0-9]*with(RSA|ECDSA|DSA)[A-Za-z0-9/]*|RSASSA-PSS|Ed25519|Ed448|EdDSA)\"", WHY_SIG, HINT_SIG, [JAVA]),
    V("java-rsa-cipher", "RSA", "high", r"Cipher\.getInstance\s*\(\s*\"RSA(/[^\"]*)?\"", WHY_RSA_ENC, HINT_ENC, [JAVA]),
    V("java-small-rsa", "RSA-small", "high", r"\.initialize\s*\(\s*(512|768|1024)\s*[,)]", "Key under 2048 bits.", HINT_SMALL, [JAVA]),

    # ---------------- C# / .NET ----------------
    V("cs-rsa", "RSA", "medium", r"\bRSA\.Create\s*\(|\bnew\s+RSACryptoServiceProvider\s*\(|\bRSACng\b", WHY_SIG, HINT_SIG, [CS]),
    V("cs-ecdsa", "ECDSA", "medium", r"\bECDsa\.Create\s*\(|\bECDsaCng\b", WHY_SIG, HINT_SIG, [CS]),
    V("cs-ecdh", "ECDH", "high", r"\bECDiffieHellman(Cng)?\.Create\s*\(|\bnew\s+ECDiffieHellmanCng\s*\(", WHY_KEX, HINT_KEX, [CS]),
    V("cs-dsa", "DSA", "medium", r"\bDSA\.Create\s*\(|\bDSACryptoServiceProvider\b", WHY_SIG, HINT_SIG, [CS]),
    V("cs-rsa-enc", "RSA", "high", r"\.Encrypt\s*\([^)]*RSAEncryptionPadding\.", WHY_RSA_ENC, HINT_ENC, [CS]),

    # ---------------- Rust ----------------
    V("rs-rsa", "RSA", "medium", r"\bRsaPrivateKey::new\s*\(|\brsa::(RsaPrivateKey|pkcs1v15::SigningKey|pss::SigningKey)\b", WHY_SIG, HINT_SIG, [RS]),
    V("rs-rsa-enc", "RSA", "high", r"\b(Oaep|Pkcs1v15Encrypt)\s*(::|\{|\()", WHY_RSA_ENC, HINT_ENC, [RS]),
    V("rs-ecdsa", "ECDSA", "medium", r"\b(p256|p384|k256)::ecdsa::SigningKey\b|\bECDSA_P(256|384)_SHA(256|384)_(ASN1|FIXED)(_SIGNING)?\b", WHY_SIG, HINT_SIG, [RS]),
    V("rs-ed25519", "EdDSA", "medium", r"\bed25519_dalek::|\bEd25519KeyPair\b|\bsignature::ED25519\b", WHY_SIG, HINT_SIG, [RS]),
    V("rs-x25519", "X25519/ECDH", "high", r"\bx25519_dalek::|\bagreement::(X25519|ECDH_P256|ECDH_P384)\b|\b(p256|p384)::ecdh::", WHY_KEX, HINT_KEX, [RS]),
    V("rs-ring-rsa", "RSA", "medium", r"\bsignature::RSA_(PKCS1|PSS)_[A-Z0-9_]+\b|\bRsaKeyPair\b", WHY_SIG, HINT_SIG, [RS]),

    # ---------------- C / C++ (OpenSSL and friends) ----------------
    V("c-rsa", "RSA", "medium", r"\bRSA_generate_key(_ex)?\s*\(|\bEVP_PKEY_RSA(_PSS)?\b|\bEVP_RSA_gen\s*\(", WHY_SIG, HINT_SIG, [C]),
    V("c-ec", "ECDSA/ECDH", "medium", r"\bEC_KEY_new_by_curve_name\s*\(|\bEVP_PKEY_EC\b|\bECDSA_(do_)?sign\s*\(", WHY_SIG, HINT_SIG, [C]),
    V("c-ecdh", "ECDH/X25519", "high", r"\bECDH_compute_key\s*\(|\bEVP_PKEY_X(25519|448)\b|\bcrypto_box_keypair\s*\(|\bcrypto_kx_keypair\s*\(|\bcrypto_scalarmult(_curve25519)?\s*\(", WHY_KEX, HINT_KEX, [C]),
    V("c-ed25519", "EdDSA", "medium", r"\bEVP_PKEY_ED(25519|448)\b|\bcrypto_sign_keypair\s*\(", WHY_SIG, HINT_SIG, [C]),
    V("c-dh", "DH", "high", r"\bDH_generate_(parameters(_ex)?|key)\s*\(|\bEVP_PKEY_DH\b", WHY_KEX, HINT_KEX, [C]),
    V("c-rsa-enc", "RSA", "high", r"\bRSA_public_encrypt\s*\(|\bRSA_PKCS1_OAEP_PADDING\b", WHY_RSA_ENC, HINT_ENC, [C]),

    # ---------------- Ruby ----------------
    V("rb-rsa", "RSA", "medium", r"OpenSSL::PKey::RSA\.(new|generate)\b", WHY_SIG, HINT_SIG, [RB]),
    V("rb-ec", "ECDSA/ECDH", "medium", r"OpenSSL::PKey::EC\.(generate|new)\b", WHY_SIG, HINT_SIG, [RB]),
    V("rb-dh", "DH", "high", r"OpenSSL::PKey::DH\.(new|generate)\b", WHY_KEX, HINT_KEX, [RB]),
    V("rb-ed25519", "EdDSA/X25519", "medium", r"OpenSSL::PKey\.generate_key\s*\(\s*['\"](ED25519|X25519|ED448|X448)['\"]", WHY_SIG, HINT_SIG, [RB]),

    # ---------------- PHP ----------------
    V("php-pkey", "RSA/EC/DSA/DH", "medium", r"\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b", WHY_SIG, HINT_SIG, [PHP]),
    V("php-sodium-kex", "X25519", "high", r"\bsodium_crypto_(box|kx)_keypair\s*\(", WHY_KEX, HINT_KEX, [PHP]),
    V("php-sodium-sig", "EdDSA", "medium", r"\bsodium_crypto_sign_keypair\s*\(", WHY_SIG, HINT_SIG, [PHP]),
    V("php-rsa-enc", "RSA", "high", r"\bopenssl_public_encrypt\s*\(", WHY_RSA_ENC, HINT_ENC, [PHP]),

    # ---------------- Swift ----------------
    V("swift-kex", "ECDH/X25519", "high", r"\b(P256|P384|P521|Curve25519)\.KeyAgreement\b", WHY_KEX, HINT_KEX, [SWIFT]),
    V("swift-sig", "ECDSA/EdDSA", "medium", r"\b(P256|P384|P521|Curve25519)\.Signing\b", WHY_SIG, HINT_SIG, [SWIFT]),
    V("swift-seckey", "RSA/ECDSA", "medium", r"\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b", WHY_SIG, HINT_SIG, [SWIFT]),

    # ---------------- Any language ----------------
    V("jwt-alg", "JWT RS/PS/ES/EdDSA", "medium",
      r"""(?:alg(?:orithms?)?|signingMethod|SigningMethod)["']?\s*[:=(,\[]\s*[\[(]?\s*["'](RS|PS|ES)(256|384|512)["']|\bjwt\.SigningMethod(RS|PS|ES)(256|384|512)\b|\bSigningMethodEdDSA\b|["']alg["']\s*:\s*["']EdDSA["']""",
      "JWT signed with a classical algorithm.", HINT_JWT),
    Rule("pq-hybrid-name", "Hybrid KEM", HYBRID, "info", (CODE, CONFIG),
         r"\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00|mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?|XWingMLKEM768X25519|X-Wing)\b",
         "Hybrid classical + post-quantum key exchange.", HINT_HYBRID),
    Rule("pq-mlkem", "ML-KEM", PQ, "info", (CODE, CONFIG),
         r"\bML[-_]?KEM[-_]?(512|768|1024)\b|\bcrypto/mlkem\b|\bmlkem\.(GenerateKey|NewDecapsulationKey|NewEncapsulationKey)\w*\b|\bMLKem\b|\bOQS_KEM_new\s*\(",
         "ML-KEM (FIPS 203) post-quantum key encapsulation.", HINT_PQ),
    Rule("pq-mldsa", "ML-DSA", PQ, "info", (CODE, CONFIG),
         r"\bML[-_]?DSA[-_]?(44|65|87)\b|\bMLDsa\b|\bOQS_SIG_new\s*\(",
         "ML-DSA (FIPS 204) post-quantum signature.", HINT_PQ),
    Rule("pq-slhdsa", "SLH-DSA", PQ, "info", (CODE, CONFIG),
         r"\bSLH[-_]?DSA[-_A-Za-z0-9]*\b",
         "SLH-DSA (FIPS 205) stateless hash-based signature.", HINT_PQ),
    Rule("pq-prestandard", "Kyber/Dilithium/SPHINCS+", PQ, "low", (CODE, CONFIG),
         r"\b(Kyber(512|768|1024)|Dilithium[235]|SPHINCS\+?[-_]?\w*)\b",
         "Pre-standard post-quantum algorithm name.", HINT_PREPQ),

    # ---------------- Config ----------------
    V("tls-groups", "TLS groups", "high",
      r"^\s*[-\"']?\s*(ssl_ecdh_curve|ssl_conf_command\s+(Groups|Curves)|SSLOpenSSLConfCmd\s+(Groups|Curves)|ssl-default-(bind|server)-curves|ecdh_curves|ecdhCurve|tls_curves|curve_preferences)\b[\"']?\s*[:=]?\s*(?!.*(MLKEM|mlkem|Kyber|kyber)).*\b(X25519|x25519|X448|prime256v1|secp\d{3}r1|P-?256|P-?384|P-?521|ffdhe\d+)\b",
      "TLS key exchange groups are set without a post-quantum hybrid.", HINT_KEX, kinds=(CONFIG,), flags=re.I),
    V("ssh-kex", "SSH KEX", "high",
      r"^\s*KexAlgorithms\s+(?!.*(mlkem768x25519|sntrup761x25519))\S",
      "SSH key exchange without a post-quantum hybrid (mlkem768x25519-sha256 or sntrup761x25519-sha512).", HINT_KEX, kinds=(CONFIG,)),
    V("ssh-legacy-kex", "SSH DH SHA-1", "high",
      r"\bdiffie-hellman-group(1|14)-sha1\b|\bdiffie-hellman-group-exchange-sha1\b",
      "Legacy SSH Diffie-Hellman with SHA-1.", HINT_KEX, kinds=(CONFIG,)),
    V("ssh-legacy-hostkey", "SSH RSA/DSS", "medium",
      r"^\s*(HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+.*\b(ssh-rsa|ssh-dss)\b",
      "Legacy SSH key type (ssh-rsa uses SHA-1; ssh-dss is DSA).", HINT_SSH_HOSTKEY, kinds=(CONFIG,)),
    V("cfg-jwt-alg", "JWT RS/PS/ES/EdDSA", "medium",
      r"""\b(alg|algorithm|jwt_algorithm|signing_algorithm)["']?\s*[:=]\s*["']?(RS|PS|ES)(256|384|512)\b""",
      "JWT signed with a classical algorithm.", HINT_JWT, kinds=(CONFIG,), flags=re.I),
    V("cfg-kms-spec", "KMS RSA/ECC key", "medium",
      r"""\b(customer_master_key_spec|key_spec|KeySpec|algorithm)["']?\s*[:=]\s*["']?(RSA_(2048|3072|4096)|ECC_NIST_P(256|384|521)|ECC_SECG_P256K1|EC_SIGN_P(256|384)_SHA(256|384)|RSA_SIGN_PSS_\w+|RSA_DECRYPT_OAEP_\w+)\b""",
      "Cloud KMS key with a classical algorithm.", HINT_SIG, kinds=(CONFIG,)),
    V("cfg-small-rsa", "RSA-small", "high",
      r"\brsa:(512|768|1024)\b|\bgenrsa\b[^\n]*\b(512|768|1024)\b",
      "RSA key under 2048 bits.", HINT_SMALL, kinds=(CONFIG, CODE)),
]

# Dependency manifests: crypto libraries. One finding per matching line.
MANIFEST_FILES = {
    "requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile",
    "package.json", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
    "Gemfile", "composer.json", "Package.swift", "packages.config",
}
LIB_CLASSICAL = (
    r"cryptography|pycryptodomex?|pycrypto|rsa|ecdsa|paramiko|pyjwt|python-jose|pynacl|asyncssh|"
    r"node-forge|node-rsa|elliptic|tweetnacl|jsonwebtoken|jose|@noble/curves|@noble/ed25519|"
    r"golang\.org/x/crypto|github\.com/golang-jwt/jwt(/v\d+)?|"
    r"ring|rsa|p256|p384|k256|ed25519-dalek|x25519-dalek|openssl|rustls|"
    r"bcprov-jdk\w+|bcpkix-jdk\w+|jjwt(-api)?|nimbus-jose-jwt|"
    r"rbnacl|ruby-jwt|phpseclib/phpseclib|firebase/php-jwt|lcobucci/jwt|swift-crypto"
)
LIB_PQ = (
    r"liboqs-python|oqs|pqcrypto[-\w]*|kyber-py|dilithium-py|@noble/post-quantum|mlkem|crystals-kyber[-\w]*|"
    r"github\.com/cloudflare/circl|github\.com/open-quantum-safe/liboqs-go|"
    r"ml-kem|ml-dsa|slh-dsa|oqs-sys|libcrux-ml-kem|libcrux-ml-dsa|bcpqc-jdk\w+"
)
# A dependency name at the start of a line, in quotes, or after "/" in a path:
_DEP = r"""(?:^\s*|^\s*require\s+|["'>:]|^\s*(?:gem|implementation|api|compile)\s+["'])(?:%s)(?=["'\s=<>~!^,:\]@;)\[]|$)"""
RX_LIB_PQ = re.compile(_DEP % LIB_PQ)
RX_LIB_CLASSICAL = re.compile(_DEP % LIB_CLASSICAL)

# PEM blocks. Only the header line is ever read back out.
RX_PRIVATE_KEY = re.compile(r"-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")
RX_PEM_PUBLIC = re.compile(r"-----BEGIN (CERTIFICATE|PUBLIC KEY)-----")

# Algorithm OIDs found in SubjectPublicKeyInfo.
OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", VULNERABLE),
    "1.2.840.113549.1.1.10": ("RSA-PSS", VULNERABLE),
    "1.2.840.10045.2.1": ("EC", VULNERABLE),
    "1.2.840.10040.4.1": ("DSA", VULNERABLE),
    "1.3.101.110": ("X25519", VULNERABLE),
    "1.3.101.111": ("X448", VULNERABLE),
    "1.3.101.112": ("Ed25519", VULNERABLE),
    "1.3.101.113": ("Ed448", VULNERABLE),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", PQ),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", PQ),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", PQ),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", PQ),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", PQ),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", PQ),
}
for _i in range(20, 32):
    OIDS["2.16.840.1.101.3.4.3.%d" % _i] = ("SLH-DSA", PQ)
