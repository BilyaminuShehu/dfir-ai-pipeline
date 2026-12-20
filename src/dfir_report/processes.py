"""Run child trees with a lifetime tied to the local server."""

import os
import signal
import subprocess
import sys
from threading import Lock


def child_env(**updates):
    env = os.environ.copy()
    env.pop("DFIR_VT_API_KEY", None)
    env.update(updates)
    return env


def keep_awake():
    """Stop idle sleep while the calling thread works. Closing the lid still sleeps."""
    if os.name == "nt":
        kernel.SetThreadExecutionState(0x80000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED


if os.name == "nt":
    import _winapi
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt

    class BasicLimits(c.Structure):
        _fields_ = [("process_time", c.c_int64), ("job_time", c.c_int64), ("flags", w.DWORD),
                    ("min_working_set", c.c_size_t), ("max_working_set", c.c_size_t),
                    ("active_processes", w.DWORD), ("affinity", c.c_size_t),
                    ("priority", w.DWORD), ("scheduling", w.DWORD)]

    class ExtendedLimits(c.Structure):
        _fields_ = [("basic", BasicLimits), ("io", c.c_uint64 * 6), ("memory", c.c_size_t * 4)]

    class StartupInfo(c.Structure):
        _fields_ = [("size", w.DWORD), ("names", c.c_void_p * 3), ("window", w.DWORD * 7), ("flags", w.DWORD),
                    ("show", w.WORD), ("reserved_size", w.WORD), ("reserved", c.c_void_p),
                    ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE)]

    class ExtendedStartupInfo(c.Structure):
        _fields_ = [("startup", StartupInfo), ("attributes", c.c_void_p)]

    class ProcessInfo(c.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.SetThreadExecutionState.argtypes = [w.DWORD]
    kernel.SetThreadExecutionState.restype = w.DWORD
    kernel.CreateJobObjectW.argtypes = [c.c_void_p, w.LPCWSTR]
    kernel.CreateJobObjectW.restype = w.HANDLE
    kernel.SetInformationJobObject.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
    kernel.InitializeProcThreadAttributeList.argtypes = [c.c_void_p, w.DWORD, w.DWORD,
                                                          c.POINTER(c.c_size_t)]
    kernel.UpdateProcThreadAttribute.argtypes = [c.c_void_p, w.DWORD, c.c_size_t, c.c_void_p,
                                                 c.c_size_t, c.c_void_p, c.c_void_p]
    kernel.DeleteProcThreadAttributeList.argtypes = [c.c_void_p]
    kernel.DeleteProcThreadAttributeList.restype = None
    kernel.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p, w.BOOL,
                                      w.DWORD, c.c_void_p, w.LPCWSTR, c.POINTER(ExtendedStartupInfo),
                                      c.POINTER(ProcessInfo)]

    def create_in_job(args, env, job, stdin, stdout):
        size = c.c_size_t()
        kernel.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
        attributes = c.create_string_buffer(size.value)
        if not kernel.InitializeProcThreadAttributeList(attributes, 2, 0, c.byref(size)):
            raise c.WinError(c.get_last_error())
        try:
            handles = (w.HANDLE * 2)(stdin, stdout)
            jobs = (w.HANDLE * 1)(job)
            # Atomically join the job so abrupt app death during launch cannot leave a process behind.
            for identifier, value in ((0x20002, handles), (0x2000D, jobs)):
                if not kernel.UpdateProcThreadAttribute(attributes, 0, identifier, value,
                                                        c.sizeof(value), None, None):
                    raise c.WinError(c.get_last_error())
            start = ExtendedStartupInfo()
            start.startup.size = c.sizeof(start)
            start.startup.flags = _winapi.STARTF_USESTDHANDLES
            start.startup.stdin = stdin
            start.startup.stderr = start.startup.stdout = stdout
            start.attributes = c.addressof(attributes)
            command = c.create_unicode_buffer(subprocess.list2cmdline(args))
            environment = c.create_unicode_buffer("".join(f"{key}={env[key]}\0"
                                                           for key in sorted(env, key=str.upper)) + "\0")
            info = ProcessInfo()
            try:
                if not kernel.CreateProcessW(args[0], command, None, None, True,
                                             0x80400 | _winapi.CREATE_NO_WINDOW, environment, None,
                                             c.byref(start), c.byref(info)):
                    raise c.WinError(c.get_last_error())
            finally:
                c.memset(environment, 0, c.sizeof(environment))
            _winapi.CloseHandle(info.thread)
            return info.process, info.pid
        finally:
            kernel.DeleteProcThreadAttributeList(attributes)

    class ProcessTree:
        def __init__(self, args, env, capture=True):
            self.lock = Lock()
            self.stdout = None
            self.job = kernel.CreateJobObjectW(None, None)
            if not self.job:
                raise c.WinError(c.get_last_error())
            try:
                limits = ExtendedLimits()
                limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                if not kernel.SetInformationJobObject(self.job, 9, c.byref(limits), c.sizeof(limits)):
                    raise c.WinError(c.get_last_error())
                self._spawn(args, env, capture)
            except BaseException:
                self.stop()
                raise

        def _spawn(self, args, env, capture):
            read, write = os.pipe() if capture else (None, os.open(os.devnull, os.O_WRONLY))
            try:
                with open(os.devnull, "rb") as stdin:
                    stdin_handle = msvcrt.get_osfhandle(stdin.fileno())
                    stdout_handle = msvcrt.get_osfhandle(write)
                    for handle in (stdin_handle, stdout_handle):
                        os.set_handle_inheritable(handle, True)
                    self.process, self.pid = create_in_job(args, env, self.job, stdin_handle, stdout_handle)
                if capture:
                    self.stdout = os.fdopen(read, "rb")
                    read = None
            finally:
                os.close(write)
                if read is not None:
                    os.close(read)

        def poll(self):
            if _winapi.WaitForSingleObject(self.process, 0) == _winapi.WAIT_TIMEOUT:
                return None
            return _winapi.GetExitCodeProcess(self.process)

        def wait(self):
            _winapi.WaitForSingleObject(self.process, _winapi.INFINITE)
            return _winapi.GetExitCodeProcess(self.process)

        def stop(self):
            with self.lock:
                if self.job:
                    _winapi.CloseHandle(self.job)
                    self.job = None

        def close(self):
            self.stop()
            self.wait()
            _winapi.CloseHandle(self.process)
            if self.stdout is not None:
                self.stdout.close()

else:
    # The guardian owns the group and sees EOF even if the app receives SIGKILL.
    _GUARD = "import os,signal; os.read(0,1); os.killpg(os.getpgrp(),signal.SIGKILL)"

    class ProcessTree:
        def __init__(self, args, env, capture=True):
            self.lock = Lock()
            self.status = None
            self.stdout = None
            reader, self.guard_pipe = os.pipe()
            try:
                self.guard = os.posix_spawn(sys.executable, [sys.executable, "-I", "-S", "-c", _GUARD],
                                            child_env(), setpgroup=0,
                                            file_actions=[(os.POSIX_SPAWN_DUP2, reader, 0)])
            except BaseException:
                os.close(self.guard_pipe)
                raise
            finally:
                os.close(reader)
            try:
                self._spawn(args, env, capture)
            except BaseException:
                self.stop()
                os.waitpid(self.guard, 0)
                raise

        def _spawn(self, args, env, capture):
            read, write = os.pipe() if capture else (None, os.open(os.devnull, os.O_WRONLY))
            try:
                with open(os.devnull, "rb") as stdin:
                    self.pid = os.posix_spawn(args[0], args, env, setpgroup=self.guard,
                                              setsigdef=(signal.SIGPIPE,),
                                              file_actions=[(os.POSIX_SPAWN_DUP2, stdin.fileno(), 0),
                                                            (os.POSIX_SPAWN_DUP2, write, 1),
                                                            (os.POSIX_SPAWN_DUP2, write, 2)])
                if capture:
                    self.stdout = os.fdopen(read, "rb")
                    read = None
            finally:
                os.close(write)
                if read is not None:
                    os.close(read)

        def poll(self):
            if self.status is None:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                if pid:
                    self.status = os.waitstatus_to_exitcode(status)
            return self.status

        def wait(self):
            if self.status is None:
                self.status = os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])
            return self.status

        def stop(self):
            with self.lock:
                if self.guard_pipe is not None:
                    os.close(self.guard_pipe)
                    self.guard_pipe = None

        def close(self):
            self.stop()
            self.wait()
            os.waitpid(self.guard, 0)
            if self.stdout is not None:
                self.stdout.close()
