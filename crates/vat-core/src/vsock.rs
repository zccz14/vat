//! Minimal async Linux `AF_VSOCK` listener and stream built directly on `libc`
//! and `tokio::io::unix::AsyncFd`.
//!
//! Used by the Linux KVM MicroVM backend so a networkless guest (`-nic none`)
//! can communicate exclusively with its host over VirtIO-vsock (control,
//! fail-closed egress tunnel, and Oracle RPC).

pub const VMADDR_CID_ANY: u32 = u32::MAX;
pub const VMADDR_CID_HOST: u32 = 2;

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};

    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    fn register_async_fd(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
        // SAFETY: `fd` is an exclusively owned, non-blocking socket descriptor
        // that remains valid for the entire lifetime of the returned `AsyncFd`.
        unsafe { Ok(AsyncFd::register(fd)?) }
    }

    fn make_sockaddr_vm(cid: u32, port: u32) -> libc::sockaddr_vm {
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = cid;
        addr
    }

    pub struct VsockListener {
        inner: AsyncFd<OwnedFd>,
        port: u32,
    }

    impl VsockListener {
        pub fn bind(cid: u32, port: u32) -> io::Result<Self> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_VSOCK,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };

            let addr = make_sockaddr_vm(cid, port);
            let bind_rc = unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            if bind_rc < 0 {
                return Err(io::Error::last_os_error());
            }

            let listen_rc = unsafe { libc::listen(owned.as_raw_fd(), 128) };
            if listen_rc < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut local: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            let bound_port = if unsafe {
                libc::getsockname(
                    owned.as_raw_fd(),
                    (&raw mut local).cast::<libc::sockaddr>(),
                    &raw mut len,
                )
            } == 0
            {
                local.svm_port
            } else {
                port
            };

            let inner = register_async_fd(owned)?;
            Ok(Self {
                inner,
                port: bound_port,
            })
        }

        pub fn local_port(&self) -> u32 {
            self.port
        }

        pub async fn accept(&self) -> io::Result<(VsockStream, u32)> {
            loop {
                let mut guard = self.inner.readable().await?;
                match guard.try_io(|inner| {
                    let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
                    let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
                    let fd = unsafe {
                        libc::accept4(
                            inner.as_raw_fd(),
                            (&raw mut peer).cast::<libc::sockaddr>(),
                            &raw mut len,
                            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                        Ok((owned, peer.svm_cid))
                    }
                }) {
                    Ok(Ok((owned, peer_cid))) => {
                        return Ok((
                            VsockStream {
                                inner: register_async_fd(owned)?,
                            },
                            peer_cid,
                        ));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    pub struct VsockStream {
        inner: AsyncFd<OwnedFd>,
    }

    impl VsockStream {
        pub async fn connect(cid: u32, port: u32) -> io::Result<Self> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_VSOCK,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };

            let addr = make_sockaddr_vm(cid, port);
            let rc = unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINPROGRESS) {
                    return Err(err);
                }
                let async_fd = register_async_fd(owned)?;
                let _guard = async_fd.writable().await?;
                let mut so_err: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let gso = unsafe {
                    libc::getsockopt(
                        async_fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&raw mut so_err).cast::<libc::c_void>(),
                        &raw mut len,
                    )
                };
                if gso < 0 {
                    return Err(io::Error::last_os_error());
                }
                if so_err != 0 {
                    return Err(io::Error::from_raw_os_error(so_err));
                }
                return Ok(Self { inner: async_fd });
            }

            Ok(Self {
                inner: register_async_fd(owned)?,
            })
        }
    }

    impl AsyncRead for VsockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            loop {
                let mut guard = ready!(self.inner.poll_read_ready(cx))?;
                let unfilled = buf.initialize_unfilled();
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::read(
                            inner.as_raw_fd(),
                            unfilled.as_mut_ptr().cast::<libc::c_void>(),
                            unfilled.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Ok(Err(e)) => return Poll::Ready(Err(e)),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    impl AsyncWrite for VsockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            loop {
                let mut guard = ready!(self.inner.poll_write_ready(cx))?;
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::send(
                            inner.as_raw_fd(),
                            buf.as_ptr().cast::<libc::c_void>(),
                            buf.len(),
                            libc::MSG_NOSIGNAL,
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(result) => return Poll::Ready(result),
                    Err(_would_block) => continue,
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let rc = unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOTCONN) {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(err))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    pub struct VsockListener;
    pub struct VsockStream;

    impl VsockListener {
        pub fn bind(_cid: u32, _port: u32) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK is only supported on Linux",
            ))
        }

        pub fn local_port(&self) -> u32 {
            0
        }

        pub async fn accept(&self) -> io::Result<(VsockStream, u32)> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK is only supported on Linux",
            ))
        }
    }

    impl VsockStream {
        pub async fn connect(_cid: u32, _port: u32) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK is only supported on Linux",
            ))
        }
    }

    impl AsyncRead for VsockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK is only supported on Linux",
            )))
        }
    }

    impl AsyncWrite for VsockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK is only supported on Linux",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}

pub use imp::{VsockListener, VsockStream};
