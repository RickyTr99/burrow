# Signals: SIGSYS, which Burrow's traps need, never ends up blocked.
import ctypes
import os
import signal
import sys

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


libc = ctypes.CDLL(None, use_errno=True)
SIGSYS_BIT = 1 << (signal.SIGSYS - 1)
SIGUSR2_BIT = 1 << (signal.SIGUSR2 - 1)


class Sigaction(ctypes.Structure):  # glibc's struct sigaction on arm64
    _fields_ = [("handler", ctypes.c_void_p), ("mask", ctypes.c_uint64 * 16), ("flags", ctypes.c_int),
                ("restorer", ctypes.c_void_p)]


HANDLER = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


@HANDLER
def put_in_frame(sig, info, uc):
    # uc_sigmask follows uc_flags, uc_link and uc_stack: what FEX's handler does.
    ctypes.c_uint64.from_address(uc + 40).value |= SIGSYS_BIT | SIGUSR2_BIT


def frame_mask():
    act = Sigaction(ctypes.cast(put_in_frame, ctypes.c_void_p), flags=4)  # SA_SIGINFO
    if libc.sigaction(signal.SIGUSR1, ctypes.byref(act), None) != 0:
        os._exit(2)
    os.kill(os.getpid(), signal.SIGUSR1)
    os.getuid()  # trapped: a blocked SIGSYS would kill
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    os._exit(0 if signal.SIGUSR2 in blocked and signal.SIGSYS not in blocked else 1)


pid = os.fork()
if pid == 0:
    frame_mask()
status = os.waitpid(pid, 0)[1]
ok(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
   "a mask with SIGSYS from a signal frame (FEX's handler) leaves SIGSYS unblocked, the rest blocked")
class Timespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]


def interrupted_wait(name):
    # A wait with every signal but SIGALRM blocked, ended by SIGALRM, whose handler returns
    # through a trapped rt_sigreturn: the wait's mask must not carry SIGSYS.
    signal.signal(signal.SIGALRM, lambda *args: None)
    full = ctypes.create_string_buffer(128)
    libc.sigfillset(full)
    libc.sigdelset(full, signal.SIGALRM)
    long_wait = Timespec(5, 0)
    signal.setitimer(signal.ITIMER_REAL, 0.1)
    if name == "sigsuspend":
        r = libc.sigsuspend(full)
    elif name == "ppoll":
        r = libc.ppoll(None, 0, ctypes.byref(long_wait), full)
    elif name == "pselect":
        r = libc.pselect(0, None, None, None, ctypes.byref(long_wait), full)
    else:
        events = ctypes.create_string_buffer(16)
        r = libc.epoll_pwait(libc.epoll_create1(0), events, 1, 5000, full)
    os._exit(0 if r == -1 and ctypes.get_errno() == 4 else 1)  # EINTR


for name in ("sigsuspend", "ppoll", "pselect", "epoll_pwait"):
    pid = os.fork()
    if pid == 0:
        interrupted_wait(name)
    status = os.waitpid(pid, 0)[1]
    ok(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
       name + " with a mask blocking all but SIGALRM, ended by SIGALRM, does not kill the process")
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGSYS])
ok(signal.SIGSYS not in signal.pthread_sigmask(signal.SIG_BLOCK, []), "sigprocmask does not block SIGSYS")
sys.exit(1 if fails else 0)
