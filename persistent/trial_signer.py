"""Volatile Ed25519 fixture for the pinned 015 trial target only.

Use the installed OpenSSL provider for one-shot signatures. The independent
verifiers, trusted commands and release path do not import this test helper.
"""
import ctypes as c
from hashlib import sha256
from pathlib import Path
from threading import Lock

LIBRARY = Path("/usr/lib/x86_64-linux-gnu/libcrypto.so.3")
PIN = "aa01e614af634bc7c8b678c9250b5c4f613c61989bacf0a5d6aed6570e7dcabd"
DER = bytes.fromhex("302a300506032b6570032100")


def require(ok):
    if not ok:
        raise ValueError("trial signing unavailable")


def library():
    require(LIBRARY.resolve() == LIBRARY and sha256(LIBRARY.read_bytes()).hexdigest() == PIN)
    api = c.CDLL(str(LIBRARY))
    ptr, size = c.c_void_p, c.c_size_t

    def bind(name, result, *args):
        fn = getattr(api, "EVP_"+name)
        fn.argtypes = args
        fn.restype = result

    bind("PKEY_CTX_new_from_name", ptr, ptr, c.c_char_p, c.c_char_p)
    bind("PKEY_keygen_init", c.c_int, ptr)
    bind("PKEY_keygen", c.c_int, ptr, c.POINTER(ptr))
    bind("PKEY_get_raw_public_key", c.c_int, ptr, ptr, c.POINTER(size))
    bind("PKEY_CTX_free", None, ptr)
    bind("PKEY_free", None, ptr)
    bind("MD_CTX_new", ptr)
    bind("MD_CTX_free", None, ptr)
    bind("DigestSignInit", c.c_int, ptr, ptr, ptr, ptr, ptr)
    bind("DigestSign", c.c_int, ptr, ptr, c.POINTER(size), c.c_char_p, size)
    return api


class TrialSigner:
    """No import, key export or retained signing context. Dispose with the cohort."""

    native_rosters = True

    def __init__(self, stack):
        self._lock = Lock()
        self._key = c.c_void_p()
        self._api = api = library()
        stack.callback(self.close)
        ctx = api.EVP_PKEY_CTX_new_from_name(None, b"ED25519", None)
        require(ctx)
        try:
            require(api.EVP_PKEY_keygen_init(ctx) == 1)
            require(api.EVP_PKEY_keygen(ctx, c.byref(self._key)) == 1 and self._key)
        finally:
            api.EVP_PKEY_CTX_free(ctx)
        buf = c.create_string_buffer(32)
        length = c.c_size_t(len(buf))
        require(api.EVP_PKEY_get_raw_public_key(self._key, buf, c.byref(length)) == 1)
        require(length.value == len(buf) and any(buf.raw))
        self.public = DER+buf.raw

    def sign(self, message):
        require(type(message) is bytes)
        with self._lock:
            require(self._key)
            api = self._api
            ctx = api.EVP_MD_CTX_new()
            require(ctx)
            try:
                require(api.EVP_DigestSignInit(ctx, None, None, None, self._key) == 1)
                buf = c.create_string_buffer(64)
                length = c.c_size_t(len(buf))
                require(api.EVP_DigestSign(ctx, buf, c.byref(length), message, len(message)) == 1)
                require(length.value == len(buf))
                return buf.raw
            finally:
                api.EVP_MD_CTX_free(ctx)

    def close(self):
        with self._lock:
            if self._key:
                self._api.EVP_PKEY_free(self._key)
                self._key = None
