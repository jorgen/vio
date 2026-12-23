<p align="center">
  <img src="assets/banner.svg" alt="vio — async I/O, awaited." width="720">
</p>

# vio

**vio** is a lean C++23 async I/O library. It runs its own event loop on each
operating system's native mechanism, uses **C++20 coroutines** for the programming
model, and [BoringSSL](https://boringssl.googlesource.com/boringssl) for TLS. You
write straight-line `co_await` code; vio drives it on a single-threaded event loop
without callbacks or blocking.

```cpp
#include <vio/operation/tls_client.h>
#include <vio/run.h>

int main()
{
  return vio::run([](vio::event_loop_t &loop) -> vio::task_t<int>
  {
    auto client = vio::ssl_client_create(loop);
    if (!client) co_return 1;

    if (auto c = co_await vio::ssl_client_connect(client.value(), "example.com", 443); !c)
      co_return 1;

    std::string req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    co_await vio::ssl_client_write(client.value(), std::as_bytes(std::span(req)));

    auto reader = vio::ssl_client_create_reader(client.value()).value();
    for (;;)
    {
      auto chunk = co_await reader;              // std::expected<unique_buf_t, error_t>
      if (!chunk) break;                          // EOF or error
      std::fwrite(chunk->data(), 1, chunk->size(), stdout);
    }
    co_return 0;
  });
}
```

It's the async runtime under [prism](https://github.com/jorgen/prism) (a C++23
REST service library), but stands alone as a general-purpose networking toolkit.

## Highlights

- **Coroutines, not callbacks.** Every operation is a `co_await`-able that
  resolves to `std::expected<T, error_t>` — no error callbacks, no manual state
  machines. Errors are values, so vio builds cleanly with **`-fno-exceptions`
  `-fno-rtti`** (its `task_t` calls `std::terminate` on an unhandled exception
  rather than propagating).
- **Native event loops.** epoll or io_uring on Linux, kqueue on macOS, IOCP on
  Windows. On Linux, `VIO_BACKEND=epoll` or `VIO_BACKEND=io_uring` picks one at
  run time; epoll is the default.
- **TCP, TLS, UDP, DNS, files, timers, a thread pool, event pipes, child
  processes on a pseudo terminal, and serial ports** — one uniform coroutine
  surface on every platform.
- **TLS** via BoringSSL through a compile-time SSL-backend seam (LibreSSL and
  OpenSSL arms exist in the seam), with ALPN, SNI, OCSP stapling, and session
  resumption.
- **Cancellation & timeouts** are first-class: pass a `cancellation_t*` to any
  cancellable op and cancel it from a watchdog coroutine.
- **Backpressure-aware reads**: a queue reader, a **zero-copy `read_into`** that
  lands socket bytes straight in your buffer, and explicit `pause()`/`resume()`.
- **Header-mostly**, C++23, MIT-licensed. Runs on Linux, macOS, Windows (MSVC),
  and WebAssembly (Emscripten).

## Getting started

### The entry point

Two ways to start a loop and run a root coroutine:

```cpp
#include <vio/run.h>

// (1) vio::run — takes a callable returning task_t<T>; runs it to completion on a
// fresh loop and returns its result. The loop stops when the coroutine finishes.
int main()
{
  return vio::run([](vio::event_loop_t &loop) -> vio::task_t<int> { co_return 0; });
}

// (2) VIO_MAIN — generates main() for you; the body is a task_t<int> coroutine
// with `loop`, `argc`, `argv` in scope. Boilerplate-free.
VIO_MAIN(loop, argc, argv)
{
  co_await vio::sleep(loop, std::chrono::milliseconds{100});
  co_return 0;
}
```

### A timer

```cpp
#include <chrono>
#include <print>
#include <vio/operation/sleep.h>
#include <vio/run.h>

VIO_MAIN(loop, argc, argv)
{
  for (int i = 3; i > 0; --i)
  {
    std::println("{}...", i);
    co_await vio::sleep(loop, std::chrono::seconds{1});
  }
  std::println("liftoff");
  co_return 0;
}
```

See [`examples/hello_timer.cpp`](examples/hello_timer.cpp).

## Core concepts

### `event_loop_t`

One per thread. Created once (by `vio::run`, or directly); `run()` blocks until
`stop()`. `backend_name()` says which mechanism it runs on. Operations take it (or reach it through their handle) to register work.
On WASM nothing may block, so `run()` starts the loop and returns at once; the browser's own
callbacks run its turns (D69).

### `task_t<T>`

An **eager** coroutine: it starts running when called and suspends at the first
real `co_await`. `co_await`-ing one yields its `T`. Because an unhandled exception
in a `task_t` calls `std::terminate` (never propagates), vio is usable from
exception-free code. Detached fire-and-forget work uses `detached_task_t`, which
frees its own frame on completion.

### Results & errors

Every fallible operation returns `std::expected<T, vio::error_t>`, where
`error_t { int code; std::string msg; }`. Check `.has_value()` / `if (result)`,
read `result.value()` / `result.error()`. Cancellation surfaces as an error;
test it with `vio::is_cancelled(err)`. Codes are vio's own and the same on every
platform: `vio::errc::eof`, `vio::errc::canceled` and the rest are in
`vio/errc.h`, and `vio::error_message(code)` names one.

### Cancellation & timeouts

Cancellable operations take a trailing `cancellation_t*`. The idiom is a
**watchdog**: run the op, race it against a `vio::sleep` on a shared token, and
cancel whichever loses.

```cpp
vio::cancellation_t token;
auto watchdog = [](vio::event_loop_t &el, vio::cancellation_t &tok,
                   std::chrono::milliseconds d) -> vio::task_t<void>
{
  if (auto fired = co_await vio::sleep(el, d, &tok); fired && !tok.is_cancelled())
    tok.cancel();                        // deadline hit -> cancel the real op
}(loop, token, std::chrono::seconds{5});

auto result = co_await vio::write_tcp(sock, data, len, &token);
token.cancel();                          // op won the race -> stop the watchdog
co_await std::move(watchdog);            // both stop AND settle, every path
```

### The dangling-`this` rule (important)

A coroutine's frame outlives the statement that created it, so a **coroutine
lambda that captures by reference (including `this`) is a use-after-free waiting
to happen** — the captured storage may be gone by the time the coroutine
resumes. Prefer **free-function coroutines that take their dependencies by
value** (the values live in the coroutine frame), or capture by value / a
`shared_ptr`. This is the single most common vio footgun.

## Operations

| Area | Header | Entry points (see examples for exact usage) |
|---|---|---|
| **TCP client** | `operation/tcp.h` | `tcp_create`, `tcp_connect`, `tcp_create_reader`, `write_tcp` |
| **TCP server** | `operation/tcp_server.h` | `tcp_create_server`, `tcp_bind`, `tcp_listen`, `tcp_accept`, `sockname` |
| **TLS client** | `operation/tls_client.h` | `ssl_client_create`, `ssl_client_connect`, `ssl_client_write`, `ssl_client_create_reader` |
| **TLS server** | `operation/tls_server.h` | `ssl_server_*` + `ssl_config_t` (cert/key, ALPN); handshake, `ssl_server_client_alpn_selected` |
| **UDP** | `operation/udp.h` | `udp_create`, `udp_bind`, send / `udp_create_reader` |
| **DNS** | `operation/dns.h` | async `getaddrinfo` |
| **Files** | `operation/file.h` | open / read / write / stat / close |
| **Timers** | `operation/sleep.h` | `vio::sleep(loop, ms, cancel?)` |
| **Child process + pty** | `operation/process.h` | `process_spawn`, `process_create_reader`, `process_write`, `process_resize`, `process_kill`, `process_wait` |
| **Thread pool** | `thread_pool.h` | `thread_pool_t` — offload blocking work off the loop |
| **Event pipes** | `awaitable_event_pipe.h` | cross-coroutine / cross-thread signalling |
| **Addresses** | `operation/tcp.h` | `ip4_addr`, `ip6_addr` |
| **QUIC** | `quic/endpoint.h` | `tls_context_t`, `endpoint_t::create/bind/connect/run`, `connection_t` streams and datagrams; two contexts for peer-to-peer, `peer_verify` for mutual TLS |

### TCP client + server

```cpp
// server: accept one client, echo one message
auto server = vio::tcp_create_server(loop).value();
vio::tcp_bind(server, addr);
co_await vio::tcp_listen(server, /*backlog=*/128);
auto client = vio::tcp_accept(server).value();

auto reader = vio::tcp_create_reader(client).value();
auto in = co_await reader;                         // std::expected<unique_buf_t, error_t>
if (in) co_await vio::write_tcp(client, in->span());
```

`write_tcp` has an **owning overload** — move in any contiguous byte range
(`std::string`, `std::vector<std::byte>`, …) and vio keeps it alive until the
write finishes, so a cancelled write is UAF-free without a copy. Full
client+server round-trip: [`examples/tcp_echo.cpp`](examples/tcp_echo.cpp).

### Reading: queue, `read_into` (zero-copy), and backpressure

A `tcp_reader_t` supports three modes over one subscription:

- **`co_await reader`** — the queue path: yields an owned `unique_buf_t` per read.
- **`reader.read_into(std::span<std::byte> dst)`** — a read that lands socket
  bytes **directly in your buffer** (true zero-copy; the socket is read straight
  into `dst`), resolving to `std::expected<std::size_t, error_t>` (`0` == EOF).
  Nothing is read ahead between calls — the pull cadence is the backpressure.
- **`reader.pause()` / `reader.resume()`** — explicit start/stop of delivery.

```cpp
std::array<std::byte, 64 * 1024> buf{};
for (;;)
{
  auto n = co_await reader.read_into(std::span<std::byte>(buf.data(), buf.size()));
  if (!n || n.value() == 0) break;                 // EOF or error
  process(buf.data(), n.value());                   // reuse one buffer, no per-read alloc
}
```

See [`examples/tcp_read_into.cpp`](examples/tcp_read_into.cpp). (TLS readers
decrypt directly into a caller buffer via `reader.read(std::span<std::byte>)`;
they can't be truly zero-copy since the socket only ever carries ciphertext.)

### A child process on a pseudo terminal

```cpp
vio::process_options_t options;
options.program = "/bin/sh";                     // looked up on PATH when it has no slash
options.arguments = {"-c", "read line; echo got:$line"};
options.environment.push_back({"TERM", "xterm-256color"});
options.size = {.columns = 120, .rows = 40};

auto process = vio::process_spawn(loop, options).value();
auto reader = vio::process_create_reader(process).value();
co_await vio::process_write(process, std::string("hello
"));
vio::process_resize(process, {.columns = 100, .rows = 30});
for (;;)
{
  auto chunk = co_await reader;                  // std::expected<unique_buf_t, error_t>
  if (!chunk) break;                             // errc::eof once the child side has closed
  render(chunk->span());
}
auto status = co_await vio::process_wait(process); // exit_code, and signal on POSIX
```

POSIX uses `posix_openpt` and `fork`/`execve`; Windows uses ConPTY (Windows 10
1809 or newer) with overlapped pipes completing on the loop's IOCP port. Dropping
the last handle hangs up the terminal and ends the child (`DECISIONS.md` D61-D67).

### A serial port

```cpp
vio::serial_options_t options;
options.path = "COM5";                           // or "/dev/ttyACM0"; "\\.\" is put in front on Windows
options.baud_rate = 115200;                      // 8N1, no flow control and DTR high by default

auto port = vio::serial_port_open(loop, options).value();
auto reader = vio::serial_port_create_reader(port).value();
co_await vio::serial_port_write(port, std::string("scan
"));
for (;;)
{
  auto chunk = co_await reader;                  // std::expected<unique_buf_t, error_t>
  if (!chunk) break;                             // errc::eof when the device goes away
  handle(chunk->span());
}
```

Windows opens the port overlapped and completes reads and writes on the IOCP port;
POSIX sets the terminal raw and watches it like a socket (`DECISIONS.md` D70).

### An object store

```cpp
#include <vio/objstore/objstore.h>

auto store = vio::objstore::create_io_manager("s3://bucket/prefix", loop).value(); // also dir://, mem://, Azure

vio::objstore::write_options_t options;
options.content_type = "application/octet-stream";
options.cache_control = "public, max-age=31536000";
options.progress = [](uint64_t done, uint64_t total) { /* ... */ };
options.cancel = &cancel;                        // a cancellation_t; a cancelled upload is aborted
auto sent = co_await vio::objstore::upload_file(loop, *store, "big.bin", "local/big.bin", options);
```

A file larger than one part (16 MiB by default) goes to S3 as a multipart upload, four parts at a
time, each signed and retried on its own. `write_object_stream` does the same from any source that
can be read in pieces, and `write_object` takes a whole object in memory. A process that dies in
the middle of an upload leaves its parts in the bucket, so give the bucket a lifecycle rule that
aborts incomplete multipart uploads (`DECISIONS.md` D71).

### TLS

Client: [`examples/https_get.cpp`](examples/https_get.cpp) and
[`examples/https_fetch.cpp`](examples/https_fetch.cpp). A server binds an
`ssl_config_t` (cert/key files + ALPN list), finishes the handshake, and reads
the negotiated ALPN token to route protocols — see prism's TLS/HTTP2 server for a
full example.

## Building

Requires a C++23 compiler and CMake ≥ 3.30.

```bash
cmake --preset debug
cmake --build cmake-build-debug
./cmake-build-debug/test/vio_tests          # doctest suite
```

The presets pin `ninja` to a homebrew path (macOS-oriented). On Linux, configure
explicitly with your generator, e.g.:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

### Sanitizers

Presets `asan`, `tsan`, `ubsan` (the whole suite is sanitizer-clean):

```bash
cmake --preset asan && cmake --build cmake-build-asan && ./cmake-build-asan/test/vio_tests
```

### WebAssembly

Builds under Emscripten with no third-party dependencies. The loop is the same core as on native,
on a browser backend that never blocks: `run()` returns at once and `setTimeout`/`setImmediate`
callbacks run the turns. Timers, sleeps, event pipes, `loop_hooks.h` and `host_loop.h` work as on
native; sockets, files and processes do not. `vio::run` works too: `return vio::run(...)` from
main() keeps the runtime alive and exits with the task's result once the loop has finished. A
browser callback outside a turn calls `vio::loop_run_nested(loop)` to run one on the spot.

## Dependencies

Fetched at configure time via [cmake-dep](https://github.com/jorgen/cmake-dep):
**BoringSSL**, **ada** (URL parsing), **structify** (JSON for the object store),
**doctest** (tests), and **cmakerc** (embedded default CA bundle). Each is
togglable and overridable:

- `VIO_USE_SYSTEM_{BORINGSSL,ADA,STRUCTIFY,DOCTEST,CMAKERC}` — consume a pre-installed
  copy via `find_package` instead of fetching.
- `VIO_<DEP>_VERSION` / `VIO_<DEP>_URL` / `VIO_<DEP>_SHA256` — fetch a different
  version without editing the packages file, e.g.
  `-DVIO_BORINGSSL_URL=… -DVIO_BORINGSSL_SHA256=…`.

Building BoringSSL needs **Go** on `PATH`, and on Windows **NASM** as well. Both
are build-time only; neither ends up in the binary. Without an assembler
BoringSSL's configure step stops rather than silently producing a build with no
AES-NI in it, so a working Windows build is one that actually got the assembly.

`VIO_SSL_BACKEND` selects the backend. vio speaks the OpenSSL `SSL_*`/`BIO` API
through `src/vio/ssl_backend.h`, which is the only place the three diverge —
but `boringssl` is the only value the build wires up today; the `libressl` and
`openssl` arms keep the source portable and would each need fetching and linking
before they could be selected.

## Consuming vio

**FetchContent** (bundled deps, simplest):

```cmake
include(FetchContent)
FetchContent_Declare(vio
  GIT_REPOSITORY https://github.com/jorgen/vio.git
  GIT_TAG master)
FetchContent_MakeAvailable(vio)
target_link_libraries(my_app PRIVATE vio::vio)
```

**Installed / `find_package`**: build vio with `VIO_INSTALL=ON` **and** against
installed BoringSSL and ada (`-DVIO_USE_SYSTEM_BORINGSSL=ON -DVIO_USE_SYSTEM_ADA=ON`,
with both on `CMAKE_PREFIX_PATH`). In that configuration it installs a relocatable
`find_package(vio)` config, which finds BoringSSL through the `OpenSSL` CONFIG
package BoringSSL installs, and ada through its own. CI builds
[`test/install_consumer`](test/install_consumer) against exactly that install.

```cmake
find_package(vio CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE vio::vio)
```

`VIO_BUILD_TESTS` / `VIO_BUILD_EXAMPLES` (default ON) and `VIO_BUILD_SHARED`
(default OFF, static) round out the knobs. The installed library never contains
tests: with tests on, vio's tests for its internals are compiled into a separate
object library that only `vio_tests` links. A consumer that `add_subdirectory`s
vio should force `VIO_INSTALL OFF`.

## Examples

All under [`examples/`](examples/):

| File | Shows |
|---|---|
| `hello_timer.cpp` | `VIO_MAIN` + `vio::sleep` — the minimal program |
| `tcp_echo.cpp` | TCP server + client round-trip |
| `tcp_read_into.cpp` | zero-copy `read_into` + pause/resume backpressure |
| `udp_echo.cpp` | UDP send/receive |
| `https_get.cpp` / `https_fetch.cpp` | TLS client, ALPN, HTTP fetch |
| `dns_resolve.cpp` | async DNS |
| `file_copy.cpp` | async file I/O |
| `awaitable_event_pipe.cpp` | cross-coroutine signalling |
| `quic_echo.cpp` | QUIC start here — endpoint, handshake, one stream, teardown order |
| `quic_file_server.cpp` | QUIC request/response on concurrent streams, flow control |
| `quic_bulk_transfer.cpp` | Bulk send over QUIC, and the backpressure you must build yourself |
| `quic_datagram.cpp` | QUIC unreliable datagrams (RFC 9221) and their two-sided negotiation |
| `quic_zero_rtt.cpp` | QUIC session resumption and 0-RTT, with the anti-replay register |
| `quic_close.cpp` | How a QUIC connection ends — peer close, dead dial, idle timeout |
| `quic_peer.cpp` | Peer-to-peer QUIC — one endpoint that dials and answers, with mutual TLS |

## License

MIT © 2025 Jørgen Lind. See [LICENSE](LICENSE).
