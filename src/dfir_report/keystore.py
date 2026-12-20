"""Per-user VirusTotal key storage."""

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from .virustotal import check_local_file


KEY_VARIABLE = "DFIR_VT_API_KEY"


def valid_key(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def dpapi(data, protect):
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    operation = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    operation.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buffer))
    result = Blob()
    try:
        if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(source.data, 0, source.size)
        if result.data:
            ctypes.memset(result.data, 0, result.size)
            kernel.LocalFree(result.data)


class KeyStore:
    def __init__(self, data, environment_key=None):
        self.path = data / "virustotal-dpapi.key"
        self.environment_key = environment_key

    @property
    def supported(self):
        return os.name == "nt"

    def get(self):
        if self.environment_key is not None:
            return self.environment_key if valid_key(self.environment_key) else None
        if self.supported:
            try:
                with check_local_file(self.path).open("rb") as stream:
                    key = dpapi(stream.read(4096), False).decode("ascii")
                if valid_key(key):
                    return key
            except (OSError, ValueError):
                pass
        return None

    def state(self):
        if self.environment_key is not None:
            return "environment" if valid_key(self.environment_key) else "invalid_environment"
        if not self.supported:
            return "unsupported"
        return "saved" if self.get() else "missing"

    def save(self, key):
        if not self.supported or self.environment_key is not None or not valid_key(key):
            raise ValueError
        destination = check_local_file(self.path)
        encrypted = dpapi(key.encode("ascii"), True)
        with NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(encrypted)
                stream.close()
                temporary.replace(destination)
            finally:
                stream.close()
                temporary.unlink(missing_ok=True)

    def remove(self):
        if not self.supported or self.environment_key is not None:
            raise ValueError
        check_local_file(self.path).unlink(missing_ok=True)
