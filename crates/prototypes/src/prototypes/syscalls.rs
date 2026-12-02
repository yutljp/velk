//! The system calls of Linux: their numbers under each convention and how
//! many arguments each takes.

mod mips;

/// How many arguments the Linux system call `name` takes.
pub fn arity(name: &str) -> Option<usize> {
    Some(match name {
        "fork" | "getegid" | "geteuid" | "getgid" | "getpgrp" | "getpid" | "getppid" | "gettid"
        | "getuid" | "inotify_init" | "munlockall" | "pause" | "rt_sigreturn" | "sched_yield"
        | "setsid" | "sigreturn" | "sync" | "vhangup" => 0,
        "acct"
        | "adjtimex"
        | "alarm"
        | "brk"
        | "chdir"
        | "chroot"
        | "close"
        | "dup"
        | "epoll_create"
        | "exit"
        | "exit_group"
        | "fchdir"
        | "fdatasync"
        | "fsync"
        | "getpgid"
        | "getsid"
        | "mlockall"
        | "nice"
        | "personality"
        | "rmdir"
        | "sched_get_priority_max"
        | "sched_get_priority_min"
        | "set_thread_area"
        | "set_tid_address"
        | "setfsgid"
        | "setfsuid"
        | "setgid"
        | "setuid"
        | "stime"
        | "swapoff"
        | "syncfs"
        | "sysinfo"
        | "time"
        | "times"
        | "umask"
        | "uname"
        | "unlink"
        | "unshare" => 1,
        "access"
        | "arch_prctl"
        | "capget"
        | "capset"
        | "chmod"
        | "clock_getres"
        | "clock_gettime"
        | "clock_settime"
        | "creat"
        | "delete_module"
        | "dup2"
        | "fchmod"
        | "flock"
        | "fstat"
        | "fstat64"
        | "fstatfs"
        | "ftruncate"
        | "getcwd"
        | "getgroups"
        | "getitimer"
        | "getpriority"
        | "getrlimit"
        | "getrusage"
        | "gettimeofday"
        | "kill"
        | "link"
        | "listen"
        | "lstat"
        | "lstat64"
        | "mkdir"
        | "mlock"
        | "munlock"
        | "munmap"
        | "nanosleep"
        | "pipe2"
        | "pivot_root"
        | "rename"
        | "rt_sigpending"
        | "sched_getparam"
        | "sched_rr_get_interval"
        | "sched_setparam"
        | "setdomainname"
        | "setgroups"
        | "sethostname"
        | "setns"
        | "setpgid"
        | "setregid"
        | "setreuid"
        | "setrlimit"
        | "settimeofday"
        | "shutdown"
        | "sigaltstack"
        | "stat"
        | "stat64"
        | "statfs"
        | "swapon"
        | "symlink"
        | "tkill"
        | "truncate"
        | "umount2"
        | "utime"
        | "utimes" => 2,
        "accept" | "bind" | "chown" | "connect" | "dup3" | "execve" | "faccessat" | "fchmodat"
        | "fchown" | "fcntl" | "fcntl64" | "fstatfs64" | "futimesat" | "getdents"
        | "getdents64" | "getpeername" | "getrandom" | "getresgid" | "getresuid"
        | "getsockname" | "init_module" | "ioctl" | "lchown" | "lseek" | "madvise" | "mincore"
        | "mkdirat" | "mknod" | "mprotect" | "msync" | "open" | "poll" | "read" | "readlink"
        | "readv" | "recvmsg" | "sched_getaffinity" | "sched_setaffinity"
        | "sched_setscheduler" | "sendmsg" | "setitimer" | "setpriority" | "setresgid"
        | "setresuid" | "socket" | "statfs64" | "symlinkat" | "syslog" | "tgkill" | "unlinkat"
        | "waitpid" | "write" | "writev" => 3,
        "clock_nanosleep" | "epoll_ctl" | "epoll_wait" | "fstatat64" | "ftruncate64"
        | "mknodat" | "newfstatat" | "openat" | "prlimit64" | "ptrace" | "quotactl"
        | "readlinkat" | "reboot" | "recv" | "renameat" | "rt_sigaction" | "rt_sigprocmask"
        | "rt_sigtimedwait" | "send" | "sendfile" | "sendfile64" | "socketpair" | "truncate64"
        | "utimensat" | "wait4" => 4,
        "_llseek" | "_newselect" | "clone" | "fchownat" | "getsockopt" | "linkat" | "mount"
        | "mremap" | "prctl" | "select" | "setsockopt" => 5,
        "epoll_pwait" | "futex" | "ipc" | "mmap" | "mmap2" | "pselect6" | "recvfrom" | "sendto"
        | "splice" => 6,
        _ => return None,
    })
}

/// The Linux name of a system call number, for the calls programs make
/// most.
pub fn name(convention: velk_types::types::Convention, number: u64) -> Option<&'static str> {
    const X86: &[(u64, &str)] = &[
        (0, "read"),
        (1, "write"),
        (2, "open"),
        (3, "close"),
        (4, "stat"),
        (5, "fstat"),
        (8, "lseek"),
        (9, "mmap"),
        (10, "mprotect"),
        (11, "munmap"),
        (12, "brk"),
        (13, "rt_sigaction"),
        (14, "rt_sigprocmask"),
        (15, "rt_sigreturn"),
        (16, "ioctl"),
        (20, "writev"),
        (24, "sched_yield"),
        (27, "mincore"),
        (28, "madvise"),
        (35, "nanosleep"),
        (39, "getpid"),
        (56, "clone"),
        (57, "fork"),
        (59, "execve"),
        (60, "exit"),
        (61, "wait4"),
        (62, "kill"),
        (63, "uname"),
        (72, "fcntl"),
        (131, "sigaltstack"),
        (158, "arch_prctl"),
        (186, "gettid"),
        (200, "tkill"),
        (202, "futex"),
        (204, "sched_getaffinity"),
        (228, "clock_gettime"),
        (230, "clock_nanosleep"),
        (231, "exit_group"),
        (232, "epoll_wait"),
        (233, "epoll_ctl"),
        (234, "tgkill"),
        (257, "openat"),
        (281, "epoll_pwait"),
        (291, "epoll_create1"),
        (293, "pipe2"),
        (302, "prlimit64"),
        (318, "getrandom"),
    ];
    const ARM: &[(u64, &str)] = &[
        (17, "getcwd"),
        (25, "fcntl"),
        (29, "ioctl"),
        (56, "openat"),
        (57, "close"),
        (62, "lseek"),
        (63, "read"),
        (64, "write"),
        (66, "writev"),
        (93, "exit"),
        (94, "exit_group"),
        (98, "futex"),
        (101, "nanosleep"),
        (113, "clock_gettime"),
        (115, "clock_nanosleep"),
        (122, "sched_getaffinity"),
        (124, "sched_yield"),
        (129, "kill"),
        (130, "tkill"),
        (131, "tgkill"),
        (132, "sigaltstack"),
        (134, "rt_sigaction"),
        (135, "rt_sigprocmask"),
        (139, "rt_sigreturn"),
        (160, "uname"),
        (172, "getpid"),
        (178, "gettid"),
        (214, "brk"),
        (215, "munmap"),
        (220, "clone"),
        (221, "execve"),
        (222, "mmap"),
        (226, "mprotect"),
        (232, "mincore"),
        (233, "madvise"),
        (260, "wait4"),
        (261, "prlimit64"),
        (278, "getrandom"),
    ];
    let table = match convention {
        velk_types::types::Convention::SyscallI386 => {
            &[(1, "exit"), (3, "read"), (4, "write"), (252, "exit_group")]
        }
        velk_types::types::Convention::SyscallX86 => X86,
        // RISC-V Linux numbers its system calls as AArch64 Linux does.
        velk_types::types::Convention::SyscallArm | velk_types::types::Convention::SyscallRiscv => {
            ARM
        }
        velk_types::types::Convention::SyscallMips => mips::O32,
        _ => return None,
    };
    table
        .iter()
        .find(|(known, _)| *known == number)
        .map(|(_, name)| *name)
}
