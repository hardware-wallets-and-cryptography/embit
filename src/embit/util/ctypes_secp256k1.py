import ctypes
import os
import ctypes.util
import platform
import threading

cast = ctypes.cast
byref = ctypes.byref
c_char = ctypes.c_char
c_int = ctypes.c_int
c_uint = ctypes.c_uint
c_char_p = ctypes.c_char_p
c_size_t = ctypes.c_size_t
c_void_p = ctypes.c_void_p
c_uint64 = ctypes.c_uint64
CFUNCTYPE = ctypes.CFUNCTYPE
POINTER = ctypes.POINTER

_lock = threading.Lock()


# @locked decorator
def locked(func):
    def wrapper(*args, **kwargs):
        with _lock:
            return func(*args, **kwargs)

    return wrapper


# Flags to pass to context_create.
CONTEXT_VERIFY = 0b0100000001
CONTEXT_SIGN = 0b1000000001
CONTEXT_NONE = 0b0000000001

# Flags to pass to ec_pubkey_serialize
EC_COMPRESSED = 0b0100000010
EC_UNCOMPRESSED = 0b0000000010


def _copy(a: bytes) -> bytes:
    """Ugly copy that works everywhere incl micropython"""
    if len(a) == 0:
        return b""
    return a[:1] + a[1:]


def _platform_binary_ext():
    system = platform.system().lower()
    if system.startswith("msys") or system.startswith("mingw") or system == "windows":
        return ".dll"
    if system == "darwin":
        return ".dylib"
    return ".so"


def _iter_local_library_paths():
    local_lib_dir = os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "..",
            "..",
            "..",
            "secp256k1",
            "secp256k1-zkp",
            ".libs",
        )
    )
    for libname in (
        "libsecp256k1.dylib",
        "libsecp256k1.0.dylib",
        "libsecp256k1.so",
        "libsecp256k1.so.0",
        "libsecp256k1.dll",
    ):
        yield os.path.join(local_lib_dir, libname)


def _iter_prebuilt_library_paths():
    prebuilt_dir = os.path.join(os.path.dirname(__file__), "prebuilt")
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system.startswith("msys") or system.startswith("mingw"):
        system = "windows"
    ext = _platform_binary_ext()
    for libname in (
        f"libsecp256k1_{system}_{machine}{ext}",
        f"libsecp256k1{ext}",
        "libsecp256k1.0.dylib",
        "libsecp256k1.so.0",
    ):
        yield os.path.join(prebuilt_dir, libname)


def _library_search_order():
    """
    Ordered candidates for auditability:
      1) repo-local secp256k1-zkp/.libs artifacts
      2) system loader query: libsecp256k1
      3) system loader query: secp256k1
      4) in-tree prebuilt artifacts
    """
    for path in _iter_local_library_paths():
        yield ("path", path)
    yield ("system", "libsecp256k1")
    yield ("system", "secp256k1")
    for path in _iter_prebuilt_library_paths():
        yield ("path", path)


def _iter_resolved_library_candidates():
    seen = set()
    for candidate_type, candidate in _library_search_order():
        if candidate_type == "path":
            if not os.path.isfile(candidate):
                continue
            resolved = candidate
        else:
            resolved = ctypes.util.find_library(candidate)
            if not resolved:
                continue
        if resolved in seen:
            continue
        seen.add(resolved)
        yield resolved


@locked
def _init(flags=(CONTEXT_SIGN | CONTEXT_VERIFY)):
    preferred_symbols = (
        "secp256k1_ecdh",
        "secp256k1_xonly_pubkey_from_pubkey",
        "secp256k1_keypair_create",
        "secp256k1_ecdsa_sign_recoverable",
    )

    fallback = None
    secp256k1 = None

    for candidate in _iter_resolved_library_candidates():
        try:
            loaded = ctypes.cdll.LoadLibrary(candidate)
        except OSError:
            continue
        has_preferred = True
        for symbol in preferred_symbols:
            try:
                getattr(loaded, symbol)
            except AttributeError:
                has_preferred = False
                break
        if has_preferred:
            secp256k1 = loaded
            break
        if fallback is None:
            fallback = loaded

    if secp256k1 is None and fallback is not None:
        secp256k1 = fallback

    if secp256k1 is None:
        raise RuntimeError(
            "Can't find libsecp256k1 library. Make sure to compile and install it."
        )

    secp256k1.secp256k1_context_create.argtypes = [c_uint]
    secp256k1.secp256k1_context_create.restype = c_void_p

    secp256k1.secp256k1_context_randomize.argtypes = [c_void_p, c_char_p]
    secp256k1.secp256k1_context_randomize.restype = c_int

    secp256k1.secp256k1_ec_seckey_verify.argtypes = [c_void_p, c_char_p]
    secp256k1.secp256k1_ec_seckey_verify.restype = c_int

    secp256k1.secp256k1_ec_privkey_negate.argtypes = [c_void_p, c_char_p]
    secp256k1.secp256k1_ec_privkey_negate.restype = c_int

    secp256k1.secp256k1_ec_pubkey_negate.argtypes = [c_void_p, c_char_p]
    secp256k1.secp256k1_ec_pubkey_negate.restype = c_int

    secp256k1.secp256k1_ec_privkey_tweak_add.argtypes = [c_void_p, c_char_p, c_char_p]
    secp256k1.secp256k1_ec_privkey_tweak_add.restype = c_int

    secp256k1.secp256k1_ec_privkey_tweak_mul.argtypes = [c_void_p, c_char_p, c_char_p]
    secp256k1.secp256k1_ec_privkey_tweak_mul.restype = c_int

    secp256k1.secp256k1_ec_pubkey_create.argtypes = [c_void_p, c_void_p, c_char_p]
    secp256k1.secp256k1_ec_pubkey_create.restype = c_int

    secp256k1.secp256k1_ec_pubkey_parse.argtypes = [c_void_p, c_char_p, c_char_p, c_int]
    secp256k1.secp256k1_ec_pubkey_parse.restype = c_int

    secp256k1.secp256k1_ec_pubkey_serialize.argtypes = [
        c_void_p,
        c_char_p,
        c_void_p,
        c_char_p,
        c_uint,
    ]
    secp256k1.secp256k1_ec_pubkey_serialize.restype = c_int

    secp256k1.secp256k1_ec_pubkey_tweak_add.argtypes = [c_void_p, c_char_p, c_char_p]
    secp256k1.secp256k1_ec_pubkey_tweak_add.restype = c_int

    secp256k1.secp256k1_ec_pubkey_tweak_mul.argtypes = [c_void_p, c_char_p, c_char_p]
    secp256k1.secp256k1_ec_pubkey_tweak_mul.restype = c_int

    secp256k1.secp256k1_ecdsa_signature_parse_compact.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
    ]
    secp256k1.secp256k1_ecdsa_signature_parse_compact.restype = c_int

    secp256k1.secp256k1_ecdsa_signature_serialize_compact.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
    ]
    secp256k1.secp256k1_ecdsa_signature_serialize_compact.restype = c_int

    secp256k1.secp256k1_ecdsa_signature_normalize.argtypes = [
        c_void_p,  # const secp256k1_context* ctx,
        c_char_p,  # secp256k1_ecdsa_signature *sigout,
        c_char_p,  # const secp256k1_ecdsa_signature *sigin
    ]
    secp256k1.secp256k1_ecdsa_signature_normalize.restype = c_int

    secp256k1.secp256k1_ecdsa_signature_parse_der.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_uint,
    ]
    secp256k1.secp256k1_ecdsa_signature_parse_der.restype = c_int

    secp256k1.secp256k1_ecdsa_signature_serialize_der.argtypes = [
        c_void_p,
        c_char_p,
        c_void_p,
        c_char_p,
    ]
    secp256k1.secp256k1_ecdsa_signature_serialize_der.restype = c_int

    secp256k1.secp256k1_ecdsa_sign.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_char_p,
        c_void_p,
        c_char_p,
    ]
    secp256k1.secp256k1_ecdsa_sign.restype = c_int

    secp256k1.secp256k1_ecdsa_verify.argtypes = [c_void_p, c_char_p, c_char_p, c_char_p]
    secp256k1.secp256k1_ecdsa_verify.restype = c_int

    secp256k1.secp256k1_ec_pubkey_combine.argtypes = [
        c_void_p,
        c_char_p,
        c_void_p,
        c_size_t,
    ]
    secp256k1.secp256k1_ec_pubkey_combine.restype = c_int

    # ecdh
    try:
        secp256k1.secp256k1_ecdh.argtypes = [
            c_void_p,  # ctx
            c_char_p,  # output
            c_char_p,  # point
            c_char_p,  # scalar
            c_void_p,  # hashfp, a function pointer
            c_void_p,  # data
        ]
        secp256k1.secp256k1_ecdh.restype = c_int
    except Exception:  # noqa: S110
        pass

    # schnorr sig
    try:
        secp256k1.secp256k1_xonly_pubkey_from_pubkey.argtypes = [
            c_void_p,  # ctx
            c_char_p,  # xonly pubkey
            POINTER(c_int),  # parity
            c_char_p,  # pubkey
        ]
        secp256k1.secp256k1_xonly_pubkey_from_pubkey.restype = c_int

        secp256k1.secp256k1_schnorrsig_verify.argtypes = [
            c_void_p,  # ctx
            c_char_p,  # sig
            c_char_p,  # msg
            c_char_p,  # pubkey
        ]
        secp256k1.secp256k1_schnorrsig_verify.restype = c_int

        secp256k1.secp256k1_schnorrsig_sign.argtypes = [
            c_void_p,  # ctx
            c_char_p,  # sig
            c_char_p,  # msg
            c_char_p,  # keypair
            c_void_p,  # nonce_function
            c_char_p,  # extra data
        ]
        secp256k1.secp256k1_schnorrsig_sign.restype = c_int

        secp256k1.secp256k1_keypair_create.argtypes = [
            c_void_p,  # ctx
            c_char_p,  # keypair
            c_char_p,  # secret
        ]
        secp256k1.secp256k1_keypair_create.restype = c_int
    except Exception:  # noqa: S110
        pass

    # recoverable module
    try:
        secp256k1.secp256k1_ecdsa_sign_recoverable.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        secp256k1.secp256k1_ecdsa_sign_recoverable.restype = c_int

        secp256k1.secp256k1_ecdsa_recoverable_signature_parse_compact.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_int,
        ]
        secp256k1.secp256k1_ecdsa_recoverable_signature_parse_compact.restype = c_int

        secp256k1.secp256k1_ecdsa_recoverable_signature_serialize_compact.argtypes = [
            c_void_p,
            c_char_p,
            POINTER(c_int),  # int *recid
            c_char_p,
        ]
        secp256k1.secp256k1_ecdsa_recoverable_signature_serialize_compact.restype = (
            c_int
        )

        secp256k1.secp256k1_ecdsa_recoverable_signature_convert.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
        ]
        secp256k1.secp256k1_ecdsa_recoverable_signature_convert.restype = c_int

        secp256k1.secp256k1_ecdsa_recover.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_char_p,
        ]
        secp256k1.secp256k1_ecdsa_recover.restype = c_int
    except Exception:  # noqa: S110
        pass

    secp256k1.ctx = secp256k1.secp256k1_context_create(flags)
    # ctypes library objects take new attributes, but typeshed declares none on CDLL
    secp256k1.ctx = secp256k1.secp256k1_context_create(flags)  # type: ignore[attr-defined]

    secp256k1.secp256k1_context_randomize(secp256k1.ctx, os.urandom(32))

    return secp256k1


_secp = _init()


# bindings equal to ones in micropython
@locked
def context_randomize(seed, context=_secp.ctx):
    if len(seed) != 32:
        raise ValueError("Seed should be 32 bytes long")
    if _secp.secp256k1_context_randomize(context, seed) == 0:
        raise RuntimeError("Failed to randomize context")


@locked
def ec_pubkey_create(secret, context=_secp.ctx):
    if len(secret) != 32:
        raise ValueError("Private key should be 32 bytes long")
    pub = bytes(64)
    r = _secp.secp256k1_ec_pubkey_create(context, pub, secret)
    if r == 0:
        raise ValueError("Invalid private key")
    return pub


@locked
def ec_pubkey_parse(sec, context=_secp.ctx):
    if len(sec) != 33 and len(sec) != 65:
        raise ValueError("Serialized pubkey should be 33 or 65 bytes long")
    if len(sec) == 33:
        if sec[0] != 0x02 and sec[0] != 0x03:
            raise ValueError("Compressed pubkey should start with 0x02 or 0x03")
    else:
        if sec[0] != 0x04:
            raise ValueError("Uncompressed pubkey should start with 0x04")
    pub = bytes(64)
    r = _secp.secp256k1_ec_pubkey_parse(context, pub, sec, len(sec))
    if r == 0:
        raise ValueError("Failed parsing public key")
    return pub


@locked
def ec_pubkey_serialize(pubkey, flag=EC_COMPRESSED, context=_secp.ctx):
    if len(pubkey) != 64:
        raise ValueError("Pubkey should be 64 bytes long")
    if flag not in [EC_COMPRESSED, EC_UNCOMPRESSED]:
        raise ValueError("Invalid flag")
    sec = bytes(33) if (flag == EC_COMPRESSED) else bytes(65)
    sz = c_size_t(len(sec))
    r = _secp.secp256k1_ec_pubkey_serialize(context, sec, byref(sz), pubkey, flag)
    if r == 0:
        raise ValueError("Failed to serialize pubkey")
    return sec


@locked
def ecdsa_signature_parse_compact(compact_sig, context=_secp.ctx):
    if len(compact_sig) != 64:
        raise ValueError("Compact signature should be 64 bytes long")
    sig = bytes(64)
    r = _secp.secp256k1_ecdsa_signature_parse_compact(context, sig, compact_sig)
    if r == 0:
        raise ValueError("Failed parsing compact signature")
    return sig


@locked
def ecdsa_signature_parse_der(der, context=_secp.ctx):
    sig = bytes(64)
    r = _secp.secp256k1_ecdsa_signature_parse_der(context, sig, der, len(der))
    if r == 0:
        raise ValueError("Failed parsing compact signature")
    return sig


@locked
def ecdsa_signature_serialize_der(sig, context=_secp.ctx):
    if len(sig) != 64:
        raise ValueError("Signature should be 64 bytes long")
    der = bytes(78)  # max
    sz = c_size_t(len(der))
    r = _secp.secp256k1_ecdsa_signature_serialize_der(context, der, byref(sz), sig)
    if r == 0:
        raise ValueError("Failed serializing der signature")
    return der[: sz.value]


@locked
def ecdsa_signature_serialize_compact(sig, context=_secp.ctx):
    if len(sig) != 64:
        raise ValueError("Signature should be 64 bytes long")
    ser = bytes(64)
    r = _secp.secp256k1_ecdsa_signature_serialize_compact(context, ser, sig)
    if r == 0:
        raise ValueError("Failed serializing der signature")
    return ser


@locked
def ecdsa_signature_normalize(sig, context=_secp.ctx):
    if len(sig) != 64:
        raise ValueError("Signature should be 64 bytes long")
    sig2 = bytes(64)
    _secp.secp256k1_ecdsa_signature_normalize(context, sig2, sig)
    return sig2


@locked
def ecdsa_verify(sig, msg, pub, context=_secp.ctx):
    if len(sig) != 64:
        raise ValueError("Signature should be 64 bytes long")
    if len(msg) != 32:
        raise ValueError("Message should be 32 bytes long")
    if len(pub) != 64:
        raise ValueError("Public key should be 64 bytes long")
    r = _secp.secp256k1_ecdsa_verify(context, sig, msg, pub)
    return bool(r)


@locked
def ecdsa_sign(msg, secret, nonce_function=None, extra_data=None, context=_secp.ctx):
    if len(msg) != 32:
        raise ValueError("Message should be 32 bytes long")
    if len(secret) != 32:
        raise ValueError("Secret key should be 32 bytes long")
    # libsecp256k1 reads 32 bytes from any extra data pointer, even b""
    if extra_data is not None and len(extra_data) != 32:
        raise ValueError("Extra data should be 32 bytes long")
    sig = bytes(64)
    r = _secp.secp256k1_ecdsa_sign(
        context, sig, msg, secret, nonce_function, extra_data
    )
    if r == 0:
        raise ValueError("Failed to sign")
    return sig


@locked
def ec_seckey_verify(secret, context=_secp.ctx):
    if len(secret) != 32:
        raise ValueError("Secret should be 32 bytes long")
    return bool(_secp.secp256k1_ec_seckey_verify(context, secret))


@locked
def ec_privkey_negate(secret, context=_secp.ctx):
    if len(secret) != 32:
        raise ValueError("Secret should be 32 bytes long")
    b = _copy(secret)
    if _secp.secp256k1_ec_privkey_negate(context, b) == 0:
        raise ValueError("Failed to negate the secret")
    return b


@locked
def ec_pubkey_negate(pubkey, context=_secp.ctx):
    if len(pubkey) != 64:
        raise ValueError("Pubkey should be a 64-byte structure")
    pub = _copy(pubkey)
    r = _secp.secp256k1_ec_pubkey_negate(context, pub)
    if r == 0:
        raise ValueError("Failed to negate pubkey")
    return pub


@locked
def ec_privkey_tweak_add(secret, tweak, context=_secp.ctx):
    if len(secret) != 32 or len(tweak) != 32:
        raise ValueError("Secret and tweak should both be 32 bytes long")
    if _secp.secp256k1_ec_privkey_tweak_add(context, secret, tweak) == 0:
        raise ValueError("Failed to tweak the secret")
    return None


@locked
def ec_pubkey_tweak_add(pub, tweak, context=_secp.ctx):
    if len(pub) != 64:
        raise ValueError("Public key should be 64 bytes long")
    if len(tweak) != 32:
        raise ValueError("Tweak should be 32 bytes long")
    if _secp.secp256k1_ec_pubkey_tweak_add(context, pub, tweak) == 0:
        raise ValueError("Failed to tweak the public key")
    return None


@locked
def ec_privkey_add(secret, tweak, context=_secp.ctx):
    if len(secret) != 32 or len(tweak) != 32:
        raise ValueError("Secret and tweak should both be 32 bytes long")
    # ugly copy that works in mpy and py
    s = _copy(secret)
    t = _copy(tweak)
    if _secp.secp256k1_ec_privkey_tweak_add(context, s, t) == 0:
        raise ValueError("Failed to tweak the secret")
    return s


@locked
def ec_pubkey_add(pub, tweak, context=_secp.ctx):
    if len(pub) != 64:
        raise ValueError("Public key should be 64 bytes long")
    if len(tweak) != 32:
        raise ValueError("Tweak should be 32 bytes long")
    p = _copy(pub)
    if _secp.secp256k1_ec_pubkey_tweak_add(context, p, tweak) == 0:
        raise ValueError("Failed to tweak the public key")
    return p


@locked
def ec_privkey_tweak_mul(secret, tweak, context=_secp.ctx):
    if len(secret) != 32 or len(tweak) != 32:
        raise ValueError("Secret and tweak should both be 32 bytes long")
    if _secp.secp256k1_ec_privkey_tweak_mul(context, secret, tweak) == 0:
        raise ValueError("Failed to tweak the secret")


@locked
def ec_pubkey_tweak_mul(pub, tweak, context=_secp.ctx):
    if len(pub) != 64:
        raise ValueError("Public key should be 64 bytes long")
    if len(tweak) != 32:
        raise ValueError("Tweak should be 32 bytes long")
    if _secp.secp256k1_ec_pubkey_tweak_mul(context, pub, tweak) == 0:
        raise ValueError("Failed to tweak the public key")


@locked
def ec_pubkey_combine(*args, context=_secp.ctx):
    pub = bytes(64)
    pubkeys = (c_char_p * len(args))(*args)
    r = _secp.secp256k1_ec_pubkey_combine(context, pub, pubkeys, len(args))
    if r == 0:
        raise ValueError("Failed to combine pubkeys")
    return pub


# ecdh
@locked
def ecdh(pubkey, scalar, hashfn=None, data=None, context=_secp.ctx):
    if not len(pubkey) == 64:
        raise ValueError("Pubkey should be 64 bytes long")
    if not len(scalar) == 32:
        raise ValueError("Scalar should be 32 bytes long")
    secret = bytes(32)
    if hashfn is None:
        res = _secp.secp256k1_ecdh(context, secret, pubkey, scalar, None, None)
    else:

        def _hashfn(out, x, y):
            x = ctypes.string_at(x, 32)
            y = ctypes.string_at(y, 32)
            try:
                res = hashfn(x, y, data)
            except Exception:
                return 0
            out = cast(out, POINTER(c_char * 32))
            out.contents.value = res
            return 1

        HASHFN = CFUNCTYPE(c_int, c_void_p, c_void_p, c_void_p)
        res = _secp.secp256k1_ecdh(
            context, secret, pubkey, scalar, HASHFN(_hashfn), data
        )
    if res != 1:
        raise RuntimeError("Failed to compute the shared secret")
    return secret


# schnorrsig
@locked
def xonly_pubkey_from_pubkey(pubkey, context=_secp.ctx):
    if len(pubkey) != 64:
        raise ValueError("Pubkey should be 64 bytes long")
    pointer = POINTER(c_int)
    parity = pointer(c_int(0))
    xonly_pub = bytes(64)
    res = _secp.secp256k1_xonly_pubkey_from_pubkey(context, xonly_pub, parity, pubkey)
    if res != 1:
        raise RuntimeError("Failed to convert the pubkey")
    return xonly_pub, bool(parity.contents.value)


@locked
def schnorrsig_verify(sig, msg, pubkey, context=_secp.ctx):
    if len(sig) != 64:
        raise ValueError("Signature should be 64 bytes long")
    if len(msg) != 32:
        raise ValueError("Message should be 32 bytes long")
    if len(pubkey) != 64:
        raise ValueError("Public key should be 64 bytes long")
    res = _secp.secp256k1_schnorrsig_verify(context, sig, msg, pubkey)
    return bool(res)


@locked
def keypair_create(secret, context=_secp.ctx):
    if len(secret) != 32:
        raise ValueError("Secret key should be 32 bytes long")
    keypair = bytes(96)
    r = _secp.secp256k1_keypair_create(context, keypair, secret)
    if r == 0:
        raise ValueError("Failed to create keypair")
    return keypair


# not @locked because it uses keypair_create inside
def schnorrsig_sign(
    msg, keypair, nonce_function=None, extra_data=None, context=_secp.ctx
):
    if len(msg) != 32:
        raise ValueError("Message should be 32 bytes long")
    # BIP340's auxiliary random data: libsecp256k1 reads 32 bytes
    if extra_data is not None and len(extra_data) != 32:
        raise ValueError("Extra data should be 32 bytes long")
    if len(keypair) == 32:
        keypair = keypair_create(keypair, context=context)
    with _lock:
        if len(keypair) != 96:
            raise ValueError("Keypair should be 96 bytes long")
        sig = bytes(64)
        r = _secp.secp256k1_schnorrsig_sign(
            context, sig, msg, keypair, nonce_function, extra_data
        )
        if r == 0:
            raise ValueError("Failed to sign")
        return sig


# recoverable
@locked
def ecdsa_sign_recoverable(msg, secret, context=_secp.ctx):
    if len(msg) != 32:
        raise ValueError("Message should be 32 bytes long")
    if len(secret) != 32:
        raise ValueError("Secret key should be 32 bytes long")
    sig = bytes(65)
    r = _secp.secp256k1_ecdsa_sign_recoverable(context, sig, msg, secret, None, None)
    if r == 0:
        raise ValueError("Failed to sign")
    return sig


@locked
def ecdsa_recoverable_signature_serialize_compact(sig, context=_secp.ctx):
    if len(sig) != 65:
        raise ValueError("Recoverable signature should be 65 bytes long")
    ser = bytes(64)
    recid = c_int()
    r = _secp.secp256k1_ecdsa_recoverable_signature_serialize_compact(
        context, ser, byref(recid), sig
    )
    if r == 0:
        raise ValueError("Failed serializing der signature")
    return ser, recid.value


@locked
def ecdsa_recoverable_signature_parse_compact(compact_sig, recid, context=_secp.ctx):
    if len(compact_sig) != 64:
        raise ValueError("Signature should be 64 bytes long")
    # libsecp256k1's illegal argument callback aborts the process for others
    if not 0 <= recid <= 3:
        raise ValueError("Recovery id should be 0, 1, 2 or 3")
    sig = bytes(65)
    r = _secp.secp256k1_ecdsa_recoverable_signature_parse_compact(
        context, sig, compact_sig, recid
    )
    if r == 0:
        raise ValueError("Failed parsing compact signature")
    return sig


@locked
def ecdsa_recoverable_signature_convert(sigin, context=_secp.ctx):
    if len(sigin) != 65:
        raise ValueError("Recoverable signature should be 65 bytes long")
    sig = bytes(64)
    r = _secp.secp256k1_ecdsa_recoverable_signature_convert(context, sig, sigin)
    if r == 0:
        raise ValueError("Failed converting signature")
    return sig


@locked
def ecdsa_recover(sig, msghash, context=_secp.ctx):
    if len(sig) != 65:
        raise ValueError("Recoverable signature should be 65 bytes long")
    if len(msghash) != 32:
        raise ValueError("Message should be 32 bytes long")
    # libsecp256k1 would use the last two bits of a larger recovery id
    if sig[64] > 3:
        raise ValueError("Recovery id should be 0, 1, 2 or 3")
    pub = bytes(64)
    r = _secp.secp256k1_ecdsa_recover(context, pub, sig, msghash)
    if r == 0:
        raise ValueError("Failed to recover public key")
    return pub
