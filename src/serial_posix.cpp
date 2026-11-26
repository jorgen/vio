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

#if !defined(_WIN32)

#include <cerrno>
#include <cstdint>
#include <utility>

#include <fcntl.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include "serial_common.h"
#include "vio/detail/sys.h"
#include "vio/errc.h"
#include "vio/loop/loop_core.h"

namespace vio::detail
{
namespace
{
void close_quietly(int &fd) noexcept
{
  if (fd >= 0)
    ::close(fd);
  fd = -1;
}

bool speed_for(std::uint32_t baud, speed_t &speed) noexcept
{
  switch (baud)
  {
  case 1200: speed = B1200; return true;
  case 2400: speed = B2400; return true;
  case 4800: speed = B4800; return true;
  case 9600: speed = B9600; return true;
  case 19200: speed = B19200; return true;
  case 38400: speed = B38400; return true;
  case 57600: speed = B57600; return true;
  case 115200: speed = B115200; return true;
  case 230400: speed = B230400; return true;
#if defined(B460800)
  case 460800: speed = B460800; return true;
#endif
#if defined(B921600)
  case 921600: speed = B921600; return true;
#endif
#if defined(B1000000)
  case 1000000: speed = B1000000; return true;
#endif
#if defined(B2000000)
  case 2000000: speed = B2000000; return true;
#endif
  default: return false;
  }
}

int configure(int fd, const serial_options_t &options) noexcept
{
  speed_t speed = 0;
  if (!speed_for(options.baud_rate, speed))
    return errc::invalid_argument;
  termios attributes{};
  if (::tcgetattr(fd, &attributes) != 0)
    return errc_from_errno(errno);
  ::cfmakeraw(&attributes);
  attributes.c_cflag |= CLOCAL | CREAD;
  attributes.c_cflag &= ~static_cast<tcflag_t>(CSIZE);
  switch (options.data_bits)
  {
  case 5: attributes.c_cflag |= CS5; break;
  case 6: attributes.c_cflag |= CS6; break;
  case 7: attributes.c_cflag |= CS7; break;
  default: attributes.c_cflag |= CS8; break;
  }
  attributes.c_cflag &= ~static_cast<tcflag_t>(PARENB | PARODD);
  if (options.parity == serial_parity_t::odd)
    attributes.c_cflag |= PARENB | PARODD;
  else if (options.parity == serial_parity_t::even)
    attributes.c_cflag |= PARENB;
  if (options.stop_bits == serial_stop_bits_t::two)
    attributes.c_cflag |= CSTOPB;
  else
    attributes.c_cflag &= ~static_cast<tcflag_t>(CSTOPB);
  if (options.flow_control == serial_flow_control_t::hardware)
    attributes.c_cflag |= CRTSCTS;
  else
    attributes.c_cflag &= ~static_cast<tcflag_t>(CRTSCTS);
  attributes.c_iflag &= ~static_cast<tcflag_t>(IXON | IXOFF | IXANY);
  attributes.c_cc[VMIN] = 1;
  attributes.c_cc[VTIME] = 0;
  if (::cfsetispeed(&attributes, speed) != 0 || ::cfsetospeed(&attributes, speed) != 0)
    return errc_from_errno(errno);
  if (::tcsetattr(fd, TCSANOW, &attributes) != 0)
    return errc_from_errno(errno);
  int dtr = TIOCM_DTR;
  ::ioctl(fd, options.data_terminal_ready ? TIOCMBIS : TIOCMBIC, &dtr);
  ::tcflush(fd, TCIOFLUSH);
  return 0;
}
} // namespace

class serial_core_t final : public resource_t
{
public:
  explicit serial_core_t(loop_core_t &loop) noexcept
    : resource_t(loop, "serial port")
  {
    _read_ready.owner = this;
    _read_ready.complete = &serial_core_t::on_readable;
    _write_ready.owner = this;
    _write_ready.complete = &serial_core_t::on_writable;
    _removed.owner = this;
    _removed.run = &serial_core_t::on_removed;
    _settle_writers.owner = this;
    _settle_writers.run = &serial_core_t::on_settle_writers;
  }

  ~serial_core_t() override
  {
    close_quietly(_fd);
  }

  int start(int fd)
  {
    _fd = fd;
    _watch.socket = fd;
    if (int result = loop().backend().open_watch(_watch); result < 0)
      return result;
    _registered = true;
    return 0;
  }

  void abandon_start() noexcept
  {
    close_quietly(_fd);
  }

  int claim_reader(bool claim) noexcept
  {
    if (claim && _reader_claimed)
      return errc::busy;
    _reader_claimed = claim;
    return 0;
  }

  serial_op_t *parked_reader() const noexcept
  {
    return _reader;
  }

  int write(std::span<const std::byte> data, std::unique_ptr<owned_payload_t> owned, std::uint64_t &target)
  {
    if (_fd < 0 || closing())
      return errc::bad_descriptor;
    if (_writes.error != 0)
      return _writes.error;
    if (_writes.chunks.empty() && !_write_ready.parked)
    {
      auto sent = write_direct(data);
      if (sent < 0)
      {
        _writes.fail(static_cast<int>(sent));
        return static_cast<int>(sent);
      }
      _writes.sent_directly(static_cast<std::size_t>(sent));
      data = data.subspan(static_cast<std::size_t>(sent));
      if (data.empty())
      {
        target = _writes.enqueued;
        return 0;
      }
    }
    if (int result = _writes.enqueue(data, std::move(owned), target); result < 0)
      return result;
    if (!_write_ready.parked && drain() && !_write_waiters.empty())
      loop().defer(_settle_writers);
    return 0;
  }

  bool submit(serial_op_t &op)
  {
    switch (op.kind)
    {
    case serial_op_kind::read:
      if (_fd < 0 || closing())
      {
        op.error = errc::bad_descriptor;
        return true;
      }
      if (_reader)
      {
        op.error = errc::already_in_progress;
        return true;
      }
      if (attempt_read(op))
        return true;
      _reader = &op;
      op.parked = true;
      if (!_read_ready.parked)
        loop().backend().wait(_watch, interest_read, _read_ready);
      return false;
    case serial_op_kind::write:
      if (_writes.settles(op))
      {
        op.error = _writes.written >= op.target ? 0 : _writes.error;
        return true;
      }
      op.parked = true;
      _write_waiters.push_back(op);
      return false;
    }
    return true;
  }

  bool cancel(serial_op_t &op) noexcept
  {
    if (!op.parked)
      return false;
    op.parked = false;
    switch (op.kind)
    {
    case serial_op_kind::read:
      if (_reader == &op)
      {
        _reader = nullptr;
        loop().backend().cancel_wait(_watch, _read_ready);
      }
      break;
    case serial_op_kind::write:
      _write_waiters.remove(op);
      break;
    }
    return true;
  }

private:
  void do_close() noexcept override
  {
    loop().backend().cancel_wait(_watch, _read_ready);
    loop().backend().cancel_wait(_watch, _write_ready);
    if (loop().inherited())
      loop().unpost_inherited(_settle_writers);
    else
      loop().unpost(_settle_writers);
    if (_reader)
    {
      _reader->parked = false;
      _reader = nullptr;
    }
    while (auto *op = _write_waiters.front())
    {
      _write_waiters.remove(*op);
      op->parked = false;
    }
    _writes.fail(errc::bad_descriptor);
    if (_registered)
    {
      _registered = false;
      ++_pending_removals;
      loop().backend().close_watch(_watch, _removed);
    }
    close_quietly(_fd);
    continue_close();
  }

  void continue_close() noexcept
  {
    if (_pending_removals > 0 || _finished)
      return;
    _finished = true;
    close_finished();
  }

  bool attempt_read(serial_op_t &op)
  {
    if (_read_error != 0)
    {
      op.error = _read_error;
      return true;
    }
    if (_spare.data() == nullptr)
      _spare = serial_allocate_read_buffer();
    auto memory = std::span<std::byte>(_spare.data(), serial_read_buffer_size);
    std::size_t filled = 0;
    int ending = 0;
    while (filled < memory.size())
    {
      auto got = ::read(_fd, memory.data() + filled, memory.size() - filled);
      if (got > 0)
      {
        filled += static_cast<std::size_t>(got);
        continue;
      }
      if (got == 0)
      {
        ending = errc::eof;
        break;
      }
      if (errno == EINTR)
        continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        break;
      ending = errno == EIO ? errc::eof : errc_from_errno(errno);
      break;
    }
    if (ending != 0)
      _read_error = ending;
    if (filled > 0)
    {
      _spare.resize(filled);
      op.buffer = std::move(_spare);
      return true;
    }
    if (ending != 0)
    {
      op.error = ending;
      return true;
    }
    return false;
  }

  std::int64_t write_direct(std::span<const std::byte> data) noexcept
  {
    std::size_t total = 0;
    while (total < data.size())
    {
      auto sent = ::write(_fd, data.data() + total, data.size() - total);
      if (sent > 0)
      {
        total += static_cast<std::size_t>(sent);
        continue;
      }
      if (sent < 0 && errno == EINTR)
        continue;
      if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        break;
      if (total > 0)
        break;
      return sent < 0 && errno != EIO ? errc_from_errno(errno) : errc::broken_pipe;
    }
    return static_cast<std::int64_t>(total);
  }

  bool drain()
  {
    bool progressed = false;
    for (;;)
    {
      auto bytes = _writes.front();
      if (bytes.empty())
        return progressed;
      auto sent = ::write(_fd, bytes.data(), bytes.size());
      if (sent > 0)
      {
        _writes.advance(static_cast<std::size_t>(sent));
        progressed = true;
        continue;
      }
      if (sent < 0 && errno == EINTR)
        continue;
      if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
      {
        if (!_write_ready.parked)
          loop().backend().wait(_watch, interest_write, _write_ready);
        return progressed;
      }
      _writes.fail(sent < 0 && errno != EIO ? errc_from_errno(errno) : errc::broken_pipe);
      return true;
    }
  }

  void settle_writers()
  {
    while (auto *op = serial_take_settled_writer(_write_waiters, _writes))
      op->complete(op);
  }

  static void on_readable(io_op_t *raw)
  {
    auto &self = *static_cast<serial_core_t *>(raw->owner);
    auto *op = self._reader;
    if (!op)
      return;
    if (!self.attempt_read(*op))
    {
      self.loop().backend().wait(self._watch, interest_read, self._read_ready);
      return;
    }
    self._reader = nullptr;
    op->parked = false;
    op->complete(op);
  }

  static void on_writable(io_op_t *raw)
  {
    auto &self = *static_cast<serial_core_t *>(raw->owner);
    self.drain();
    self.settle_writers();
  }

  static void on_settle_writers(posted_t *node)
  {
    static_cast<serial_core_t *>(node->owner)->settle_writers();
  }

  static void on_removed(posted_t *node)
  {
    auto &self = *static_cast<serial_core_t *>(node->owner);
    --self._pending_removals;
    self.continue_close();
  }

  int _fd = -1;
  io_watch_t _watch;
  io_op_t _read_ready;
  io_op_t _write_ready;
  posted_t _removed;
  posted_t _settle_writers;
  serial_op_t *_reader = nullptr;
  serial_op_list_t _write_waiters;
  serial_write_queue_t _writes;
  unique_buf_t _spare;
  int _read_error = 0;
  int _pending_removals = 0;
  bool _registered = false;
  bool _reader_claimed = false;
  bool _finished = false;
};

void serial_core_deleter_t::operator()(serial_core_t *core) const noexcept
{
  delete core;
}

int serial_validate_options(const serial_options_t &options) noexcept
{
  int result = serial_check_options(options);
  speed_t speed = 0;
  if (result == 0 && !speed_for(options.baud_rate, speed))
    result = errc::invalid_argument;
  return result;
}

serial_core_t *serial_core_open(loop_core_t &loop, const serial_options_t &options, int &error)
{
  if (int result = serial_validate_options(options); result < 0)
  {
    error = result;
    return nullptr;
  }
  int fd = ::open(options.path.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
  {
    error = errc_from_errno(errno);
    return nullptr;
  }
  if (!::isatty(fd))
  {
    ::close(fd);
    error = errc::invalid_argument;
    return nullptr;
  }
  ::ioctl(fd, TIOCEXCL);
  if (int result = configure(fd, options); result < 0)
  {
    ::close(fd);
    error = result;
    return nullptr;
  }
  auto *core = new serial_core_t(loop);
  if (int result = core->start(fd); result < 0)
  {
    core->abandon_start();
    delete core;
    error = result;
    return nullptr;
  }
  return core;
}

resource_t &serial_core_resource(serial_core_t &core) noexcept
{
  return core;
}

int serial_core_claim_reader(serial_core_t &core, bool claim) noexcept
{
  return core.claim_reader(claim);
}

serial_op_t *serial_core_parked_reader(serial_core_t &core) noexcept
{
  return core.parked_reader();
}

int serial_core_write(serial_core_t &core, std::span<const std::byte> data, std::unique_ptr<owned_payload_t> owned, std::uint64_t &target)
{
  return core.write(data, std::move(owned), target);
}

bool serial_core_submit(serial_core_t &core, serial_op_t &op)
{
  return core.submit(op);
}

bool serial_core_cancel(serial_core_t &core, serial_op_t &op) noexcept
{
  return core.cancel(op);
}
} // namespace vio::detail

#endif
