/*
  Copyright (c) 2026 Jørgen Lind

  Permission is hereby granted, free of charge, to any person obtaining a copy of
  this software and associated documentation files (the "Software"), to deal in
  the Software without restriction, including without limitation the rights to
  use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
  of the Software, and to permit persons to whom the Software is furnished to do
  so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in
  all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
  THE SOFTWARE.
*/

#include <doctest/doctest.h>

#include <optional>
#include <string>
#include <utility>

#include <vio/errc.h>
#include <vio/event_loop.h>
#include <vio/operation/serial_port.h>
#include <vio/task.h>

#if !defined(_WIN32)
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace
{
struct run_t
{
  vio::event_loop_t loop;
  std::optional<vio::task_t<void>> task;

  template <typename Body>
  void operator()(Body body)
  {
    loop.run_in_loop([&] { task.emplace(body(loop)); });
    loop.run();
    CHECK(vio::detail::core(loop).open_resources() == 0);
  }
};

vio::serial_options_t options_for(std::string path)
{
  vio::serial_options_t options;
  options.path = std::move(path);
  return options;
}

#if defined(_WIN32)
const char *missing_port = "COM250";
#else
const char *missing_port = "/dev/vio-no-such-serial-port";

struct pty_pair_t
{
  pty_pair_t()
  {
    master = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0)
      return;
    if (const char *name = ::ptsname(master))
      slave_path = name;
  }

  ~pty_pair_t()
  {
    if (master >= 0)
      ::close(master);
  }

  pty_pair_t(const pty_pair_t &) = delete;
  pty_pair_t &operator=(const pty_pair_t &) = delete;

  std::string read_master(std::size_t want)
  {
    std::string out;
    while (out.size() < want)
    {
      pollfd entry{master, POLLIN, 0};
      if (::poll(&entry, 1, 5000) <= 0)
        break;
      char buffer[256];
      auto got = ::read(master, buffer, sizeof(buffer));
      if (got <= 0)
        break;
      out.append(buffer, static_cast<std::size_t>(got));
    }
    return out;
  }

  int master = -1;
  std::string slave_path;
};
#endif
} // namespace

TEST_CASE("serial port: options are validated")
{
  CHECK(vio::detail::serial_validate_options(options_for("port")) == 0);
  CHECK(vio::detail::serial_validate_options(options_for("")) == vio::errc::invalid_argument);
  auto options = options_for("port");
  options.baud_rate = 0;
  CHECK(vio::detail::serial_validate_options(options) == vio::errc::invalid_argument);
  options = options_for("port");
  options.data_bits = 4;
  CHECK(vio::detail::serial_validate_options(options) == vio::errc::invalid_argument);
  options.data_bits = 9;
  CHECK(vio::detail::serial_validate_options(options) == vio::errc::invalid_argument);
  options.data_bits = 7;
  options.parity = vio::serial_parity_t::even;
  options.stop_bits = vio::serial_stop_bits_t::two;
  options.flow_control = vio::serial_flow_control_t::hardware;
  CHECK(vio::detail::serial_validate_options(options) == 0);
}

TEST_CASE("serial port: opening a port that does not exist fails")
{
  vio::event_loop_t loop;
  auto port = vio::serial_port_open(loop, options_for(missing_port));
  REQUIRE_FALSE(port.has_value());
  CHECK(port.error().code < 0);
  CHECK(vio::detail::core(loop).open_resources() == 0);
}

#if !defined(_WIN32)
TEST_CASE("serial port: a file that is not a terminal is refused")
{
  char path[] = "/tmp/vio-serial-XXXXXX";
  int fd = ::mkstemp(path);
  REQUIRE(fd >= 0);
  ::close(fd);
  vio::event_loop_t loop;
  auto port = vio::serial_port_open(loop, options_for(path));
  ::unlink(path);
  REQUIRE_FALSE(port.has_value());
  CHECK(port.error().code == vio::errc::invalid_argument);
}

TEST_CASE("serial port: bytes travel both ways through a terminal")
{
  pty_pair_t pty;
  REQUIRE_FALSE(pty.slave_path.empty());
  std::string received;
  std::string echoed;
  run_t run;
  run([&](vio::event_loop_t &loop) {
    return [](vio::event_loop_t &loop, pty_pair_t &pty, std::string &received, std::string &echoed) -> vio::task_t<void> {
      {
        auto opened = vio::serial_port_open(loop, options_for(pty.slave_path));
        REQUIRE_MESSAGE(opened.has_value(), (opened ? std::string() : opened.error().msg));
        auto port = std::move(*opened);
        auto reader = vio::serial_port_create_reader(port);
        REQUIRE(reader.has_value());
        CHECK(vio::serial_port_create_reader(port).error().code == vio::errc::busy);

        const std::string request = "scan 0.5\n";
        REQUIRE(::write(pty.master, request.data(), request.size()) == static_cast<ssize_t>(request.size()));
        while (received.size() < request.size())
        {
          auto chunk = co_await *reader;
          REQUIRE(chunk.has_value());
          received.append(reinterpret_cast<const char *>(chunk->data()), chunk->size());
        }

        auto written = co_await vio::serial_port_write(port, std::string("x=12.5 z=0.0031\n"));
        CHECK(written.has_value());
        echoed = pty.read_master(16);
      }
      loop.stop();
    }(loop, pty, received, echoed);
  });
  CHECK(received == "scan 0.5\n");
  CHECK(echoed == "x=12.5 z=0.0031\n");
}

TEST_CASE("serial port: cancelling the reader ends a parked read")
{
  pty_pair_t pty;
  REQUIRE_FALSE(pty.slave_path.empty());
  int end = 0;
  run_t run;
  run([&](vio::event_loop_t &loop) {
    return [](vio::event_loop_t &loop, pty_pair_t &pty, int &end) -> vio::task_t<void> {
      {
        auto opened = vio::serial_port_open(loop, options_for(pty.slave_path));
        REQUIRE(opened.has_value());
        auto port = std::move(*opened);
        auto reader = vio::serial_port_create_reader(port);
        REQUIRE(reader.has_value());
        loop.run_in_loop([&reader] { reader->cancel(); });
        auto chunk = co_await *reader;
        REQUIRE_FALSE(chunk.has_value());
        end = chunk.error().code;
      }
      loop.stop();
    }(loop, pty, end);
  });
  CHECK(end == vio::errc::canceled);
}
#endif
