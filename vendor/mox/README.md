# Vendored mox_io

This package contains the `modules/mox_io/src` sources from
[lovez-dev/mox](https://github.com/lovez-dev/mox) at commit
`f5a9c55e176b0994ff8cc7795a55eed0e088c147`, under the original MIT license.
It exports the original `mox_io` module without the HTTP server, template tools,
examples or upstream build tooling. The complete I/O source subtree is retained
because the loop, native drivers and worker support share internal types.

The local Zig 0.17.1 port changes the inline assembly clobber syntax in
`src/os/abi/linux.zig` and `src/bootstrap/builtins.zig`. Public interfaces and
backend selection are unchanged: IOCP on Windows, epoll on Linux, kqueue on
macOS/FreeBSD, and explicit io_uring support on Linux.

Consumers obtain `dependency.module("mox_io")`. The module carries its native
system library dependencies. Keep an initialized loop at a stable address and
retain submitted buffers until their terminal completions are delivered,
including cancellation. Drain close completions before deinitializing the loop.

From this directory, `zig build check` compiles the native TCP lifecycle tests
and `zig build test` runs them. The tests use loopback sockets and cover transfer,
cancellation, operation deadlines and close retirement. The io_uring case runs
only on Linux when the kernel probe succeeds. `-Dtarget=...` selects a cross
compilation target for `check`.
