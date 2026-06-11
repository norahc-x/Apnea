#ifndef APN_SYSCALL_RAW_H
#define APN_SYSCALL_RAW_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __x86_64__


#define __NR_read 0
#define __NR_write 1
#define __NR_open 2
#define __NR_close 3
#define __NR_mmap 9
#define __NR_mprotect 10
#define __NR_munmap 11
#define __NR_rt_sigprocmask 14
#define __NR_nanosleep 35
#define __NR_exit 60
#define __NR_rt_sigtimedwait 128
#define __NR_arch_prctl 158
#define __NR_timer_create 222
#define __NR_timer_settime 223
#define __NR_timer_delete 226
#define __NR_getrandom 318
#define __NR_rseq 334


#define APN_RSEQ_SIG 0x53053053u
#define APN_RSEQ_FLAG_UNREGISTER 1
#define APN_ARCH_GET_FS 0x1003


#define APN_O_RDONLY 0


#define APN_SIG_BLOCK    0
#define APN_SIG_UNBLOCK  1
#define APN_SIG_SETMASK  2


#define APN_CLOCK_MONOTONIC 1


#define APN_SIGEV_SIGNAL 0


#define APN_SIGRTMIN 35


#define APN_SI_TIMER (-2)


#define APN_IS_ERR(x) ((unsigned long)(long)(x) >= (unsigned long)-4095L)

static inline long syscall0(long nr)
{
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "0" (nr)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long syscall1 (long nr, long a1)
{
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "0" (nr), "D" (a1)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long syscall2 (long nr, long a1, long a2)
{
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "0" (nr), "D" (a1), "S" (a2)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long syscall3(long nr, long a1, long a2, long a3)
{
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "0" (nr), "D" (a1), "S" (a2), "d" (a3)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long syscall4(long nr, long a1, long a2, long a3, long a4)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "0" (nr), "D" (a1), "S" (a2), "d" (a3), "r" (r10)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long syscall6(long nr, long a1,
                            long a2, long a3,
                            long a4, long a5, long a6)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "0" (nr), "D" (a1), "S" (a2), "d" (a3),
          "r" (r10), "r" (r8), "r" (r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline void *sys_mmap(void *addr, size_t len, int prot, int flags,
                             int fd, off_t off)
{
    return (void *)syscall6(__NR_mmap, (long)addr, (long)len, (long)prot,
                            (long)flags, (long)fd, (long)off);
}

static inline long sys_mprotect(void *addr, size_t len, int prot)
  {
      return syscall3(__NR_mprotect, (long)addr, (long)len, (long)prot);
  }

  static inline ssize_t sys_read(int fd, void *buf, size_t count)
  {
      return (ssize_t)syscall3(__NR_read, (long)fd, (long)buf, (long)count);
  }

  static inline ssize_t sys_write(int fd, const void *buf, size_t count)
  {
      return (ssize_t)syscall3(__NR_write, (long)fd, (long)buf, (long)count);
  }

  static inline void sys_exit(int status)
  {
      syscall1(__NR_exit, (long)status);
      __builtin_unreachable();
  }

  static inline ssize_t sys_getrandom(void *buf, size_t buflen, unsigned int flags)
  {
      return (ssize_t)syscall3(__NR_getrandom, (long)buf, (long)buflen,
  (long)flags);
  }


  struct apn_kernel_timespec
  {
      long tv_sec;
      long tv_nsec;
  };

  static inline long sys_nanosleep(const struct apn_kernel_timespec *req,
                                   struct apn_kernel_timespec *rem)
  {
      return syscall2(__NR_nanosleep, (long)req, (long)rem);
  }


  static inline long sys_rt_sigprocmask(int how, const unsigned long *set,
                                        unsigned long *oldset, size_t sigsetsize)
  {
      return syscall4(__NR_rt_sigprocmask, (long)how, (long)set,
                      (long)oldset, (long)sigsetsize);
  }


  static inline long sys_rseq(void *rseq, unsigned int rseq_len,
                              int flags, unsigned int sig)
  {
      return syscall4(__NR_rseq, (long)rseq, (long)rseq_len,
                      (long)flags, (long)sig);
  }


  static inline long sys_arch_prctl(int code, unsigned long *addr)
  {
      return syscall2(__NR_arch_prctl, (long)code, (long)addr);
  }






struct apn_sigevent
{
    union {
        long  sival_int;
        void *sival_ptr;
    } sigev_value;
    int sigev_signo;
    int sigev_notify;
    int _pad[12];
};


struct apn_itimerspec
{
    struct apn_kernel_timespec it_interval;
    struct apn_kernel_timespec it_value;
};


struct apn_siginfo
{
    int si_signo;
    int si_errno;
    int si_code;
    int _pad[29];
};





static inline long sys_open(const char *path, int flags, int mode)
{
    return syscall3(__NR_open, (long)path, (long)flags, (long)mode);
}

static inline long sys_close(int fd)
{
    return syscall1(__NR_close, (long)fd);
}

static inline long sys_munmap(void *addr, size_t len)
{
    return syscall2(__NR_munmap, (long)addr, (long)len);
}






static inline long sys_timer_create(int clockid,
                                    struct apn_sigevent *sev,
                                    int *timerid)
{
    return syscall3(__NR_timer_create, (long)clockid,
                    (long)sev, (long)timerid);
}


static inline long sys_timer_settime(int timerid, int flags,
                                     const struct apn_itimerspec *new_value,
                                     struct apn_itimerspec *old_value)
{
    return syscall4(__NR_timer_settime, (long)timerid, (long)flags,
                    (long)new_value, (long)old_value);
}

static inline long sys_timer_delete(int timerid)
{
    return syscall1(__NR_timer_delete, (long)timerid);
}


static inline long sys_rt_sigtimedwait(const unsigned long *set,
                                       struct apn_siginfo *info,
                                       const struct apn_kernel_timespec *timeout,
                                       size_t sigsetsize)
{
    return syscall4(__NR_rt_sigtimedwait, (long)set, (long)info,
                    (long)timeout, (long)sigsetsize);
}

#elif defined(__aarch64__)

#error "syscall_raw: aarch64 implementation not yet provided"

#else

#error "syscall_raw: unsupported architecture"

#endif

#endif
