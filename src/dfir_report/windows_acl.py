"""Windows access control for private reports."""

import ctypes
from ctypes import POINTER, byref, c_void_p, wintypes
import stat


SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 1
DACL_SECURITY_INFORMATION = 4
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
TOKEN_QUERY = 8
TOKEN_USER = 1
SDDL_REVISION_1 = 1
ADMINISTRATORS = "S-1-5-32-544"

advapi = ctypes.WinDLL("advapi32", use_last_error=True)
kernel = ctypes.WinDLL("kernel32", use_last_error=True)

kernel.GetCurrentProcess.argtypes = []
kernel.GetCurrentProcess.restype = wintypes.HANDLE
kernel.CloseHandle.argtypes = [wintypes.HANDLE]
kernel.CloseHandle.restype = wintypes.BOOL
kernel.LocalFree.argtypes = [c_void_p]
kernel.LocalFree.restype = c_void_p
advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, POINTER(wintypes.HANDLE)]
advapi.OpenProcessToken.restype = wintypes.BOOL
advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, c_void_p,
                                        wintypes.DWORD, POINTER(wintypes.DWORD)]
advapi.GetTokenInformation.restype = wintypes.BOOL
advapi.ConvertSidToStringSidW.argtypes = [c_void_p, POINTER(wintypes.LPWSTR)]
advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                        POINTER(c_void_p), POINTER(c_void_p), POINTER(c_void_p),
                                        POINTER(c_void_p), POINTER(c_void_p)]
advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, POINTER(c_void_p), POINTER(wintypes.DWORD)]
advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
advapi.GetSecurityDescriptorDacl.argtypes = [c_void_p, POINTER(wintypes.BOOL),
                                            POINTER(c_void_p), POINTER(wintypes.BOOL)]
advapi.GetSecurityDescriptorDacl.restype = wintypes.BOOL
advapi.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
                                        c_void_p, c_void_p, c_void_p, c_void_p]
advapi.SetNamedSecurityInfoW.restype = wintypes.DWORD


def _sid_string(sid):
    value = wintypes.LPWSTR()
    if not advapi.ConvertSidToStringSidW(sid, byref(value)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return value.value
    finally:
        kernel.LocalFree(value)


def _user_sid():
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), TOKEN_QUERY, byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        advapi.GetTokenInformation(token, TOKEN_USER, None, 0, byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, TOKEN_USER, buffer, size, byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with the SID pointer from SID_AND_ATTRIBUTES.
        return _sid_string(ctypes.cast(buffer, POINTER(c_void_p))[0])
    finally:
        kernel.CloseHandle(token)


def _owner_sid(path):
    owner, descriptor = c_void_p(), c_void_p()
    result = advapi.GetNamedSecurityInfoW(str(path), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                          byref(owner), None, None, None, byref(descriptor))
    try:
        if result:
            raise ctypes.WinError(result)
        return _sid_string(owner)
    finally:
        if descriptor.value:
            kernel.LocalFree(descriptor)


def _set_dacl(path, sddl):
    descriptor = c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        present, dacl, defaulted = wintypes.BOOL(), c_void_p(), wintypes.BOOL()
        if not advapi.GetSecurityDescriptorDacl(descriptor, byref(present), byref(dacl), byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not present.value or not dacl.value:
            raise ValueError("A reports DACL is required.")
        result = advapi.SetNamedSecurityInfoW(str(path), SE_FILE_OBJECT,
                                              DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                              None, None, dacl, None)
        if result:
            raise ctypes.WinError(result)
    finally:
        kernel.LocalFree(descriptor)


def make_private(root):
    user = _user_sid()
    owners = {user, ADMINISTRATORS}
    # Windows can propagate inheritable ACEs during the update. Check the tree
    # first so a junction or hard link cannot send those changes outside it.
    pending = [root]
    paths = []
    while pending:
        path = pending.pop()
        info = path.lstat()
        directory = stat.S_ISDIR(info.st_mode)
        if (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or not (directory or stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                or _owner_sid(path) not in owners):
            raise PermissionError(path)
        paths.append((path, directory))
        if directory:
            pending.extend(path.iterdir())

    # Inheritance alone leaves explicit grants on existing reports in place.
    for path, directory in paths:
        flags = "OICI" if directory else ""
        _set_dacl(path, f"D:P(A;{flags};FA;;;{user})(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)")
