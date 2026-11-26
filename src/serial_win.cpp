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

#if defined(_WIN32)

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include "serial_common.h"
#include "vio/detail/native.h"
#include "vio/detail/sys.h"
#include "vio/errc.h"
#include "vio/loop/loop_core.h"

namespace vio::detail
{
namespace
{
constexpr std::size_t max_write_chunk = std::size_t{1} << 20;

int widen_path(std::string_view path, std::wstring &out) noexcept
{
  std::string full;
  if (path.starts_with("\\\\"))
    full = path;
  else
    full = std::string("\\\\.\\") + std::string(path);
  int size = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, full.data(), static_cast<int>(full.size()), nullptr, 0);
  if (size <= 0)
    return errc::invalid_argument;
  out.resize(static_cast<std::size_t>(size));
  ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, full.data(), static_cast<int>(full.size()), out.data(), size);
  return 0;
}

int configure(HANDLE handle, const serial_options_t &options) noexcept
{
  DCB dcb{};
  dcb.DCBlength = sizeof(dcb);
  if (!::GetCommState(handle, &dcb))
    return errc_from_win32(::GetLastError());
  dcb.BaudRate = options.baud_rate;
  dcb.ByteSize = options.data_bits;
  dcb.fBinary = TRUE;
  dcb.fParity = options.parity == serial_parity_t::none ? FALSE : TRUE;
  dcb.Parity = options.parity == serial_parity_t::odd ? ODDPARITY : options.parity == serial_parity_t::even ? EVENPARITY : NOPARITY;
  dcb.StopBits = options.stop_bits == serial_stop_bits_t::two ? TWOSTOPBITS : ONESTOPBIT;
  const bool hardware = options.flow_control == serial_flow_control_t::hardware;
  dcb.fOutxCtsFlow = hardware ? TRUE : FALSE;
  dcb.fRtsControl = hardware ? RTS_CONTROL_HANDSHAKE : RTS_CONTROL_ENABLE;
  dcb.fOutxDsrFlow = FALSE;
  dcb.fDsrSensitivity = FALSE;
  dcb.fDtrControl = options.data_terminal_ready ? DTR_CONTROL_ENABLE : DTR_CONTROL_DISABLE;
  dcb.fOutX = FALSE;
  dcb.fInX = FALSE;
  dcb.fErrorChar = FALSE;
  dcb.fNull = FALSE;
  dcb.fAbortOnError = FALSE;
  if (!::SetCommState(handle, &dcb))
    return errc_from_win32(::GetLastError());

  COMMTIMEOUTS timeouts{};
  timeouts.ReadIntervalTimeout = MAXDWORD;
  timeouts.ReadTotalTimeoutMultiplier = MAXDWORD;
  timeouts.ReadTotalTimeoutConstant = MAXDWORD - 1;
  timeouts.WriteTotalTimeoutMultiplier = 0;
  timeouts.WriteTotalTimeoutConstant = 0;
  if (!::SetCommTimeouts(handle, &timeouts))
    return errc_from_win32(::GetLastError());
  ::PurgeComm(handle, PURGE_RXCLEAR | PURGE_TXCLEAR | PURGE_RXABORT | PURGE_TXABORT);
  return 0;
}

int transfer_error(unsigned long error) noexcept
{
  switch (error)
  {
  case ERROR_OPERATION_ABORTED:
    return errc::canceled;
  case ERROR_HANDLE_EOF:
    return errc::eof;
  default:
    return errc_from_win32(error);
  }
}
} // namespace

class serial_core_t final : public resource_t
{
public:
  explicit serial_core_t(loop_core_t &loop) noexcept
    : resource_t(loop, "serial port")
  {
    _read_io.owner = this;
    _read_io.complete = &serial_core_t::on_read_complete;
    _read_io.keeps_alive = false;
    _write_io.owner = this;
    _write_io.complete = &serial_core_t::on_write_complete;
    _settle_writers.owner = this;
    _settle_writers.run = &serial_core_t::on_settle_writers;
  }

  ~serial_core_t() override
  {
    close_handle();
  }

  int start(HANDLE handle)
  {
    _handle = handle;
    return loop().backend().associate_handle(_handle);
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
    if (!_handle || closing())
      return errc::bad_descriptor;
    if (int result = _writes.enqueue(data, std::move(owned), target); result < 0)
      return result;
    if (!_write_io.in_flight)
      start_write();
    return 0;
  }

  bool submit(serial_op_t &op)
  {
    switch (op.kind)
    {
    case serial_op_kind::read:
      if (!_handle || closing())
      {
        op.error = errc::bad_descriptor;
        return true;
      }
      if (_reader)
      {
        op.error = errc::already_in_progress;
        return true;
      }
      if (take_stashed(op))
        return true;
      if (!_read_io.in_flight && _read_error == 0)
        start_read();
      if (take_stashed(op))
        return true;
      if (!_read_io.in_flight)
      {
        op.error = _read_error != 0 ? _read_error : errc::io_error;
        return true;
      }
      _reader = &op;
      op.parked = true;
      loop().retain();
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
        loop().release();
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
    loop().unpost(_settle_writers);
    if (_reader)
    {
      _reader->parked = false;
      _reader = nullptr;
      loop().release();
    }
    while (auto *op = _write_waiters.front())
    {
      _write_waiters.remove(*op);
      op->parked = false;
    }
    _writes.fail(errc::bad_descriptor);
    if (_write_io.in_flight)
      ::CancelIoEx(_handle, &_write_io.overlapped);
    if (_read_io.in_flight)
      ::CancelIoEx(_handle, &_read_io.overlapped);
    continue_close();
  }

  void continue_close() noexcept
  {
    if (_read_io.in_flight || _write_io.in_flight)
      return;
    close_handle();
    if (!_finished)
    {
      _finished = true;
      close_finished();
    }
  }

  void close_handle() noexcept
  {
    if (_handle)
      ::CloseHandle(_handle);
    _handle = nullptr;
  }

  bool take_stashed(serial_op_t &op) noexcept
  {
    if (_stash.data() != nullptr)
    {
      op.buffer = std::move(_stash);
      return true;
    }
    if (_read_error != 0 && !_read_io.in_flight)
    {
      op.error = _read_error;
      return true;
    }
    return false;
  }

  void start_read()
  {
    _read_buffer = serial_allocate_read_buffer();
    auto &backend = loop().backend();
    backend.begin_overlapped(_read_io);
    if (::ReadFile(_handle, _read_buffer.data(), static_cast<DWORD>(serial_read_buffer_size), nullptr, &_read_io.overlapped))
      return;
    const DWORD error = ::GetLastError();
    if (error == ERROR_IO_PENDING)
      return;
    backend.abandon_overlapped(_read_io);
    _read_buffer.reset();
    _read_error = transfer_error(error);
  }

  void read_completed(const overlapped_op_t &io)
  {
    if (closing())
    {
      _read_buffer.reset();
      continue_close();
      return;
    }
    if (io.error == 0 && io.transferred == 0)
    {
      _read_buffer.reset();
      if (_reader)
        start_read();
      if (!_read_io.in_flight)
        deliver_read();
      return;
    }
    if (io.error == 0)
    {
      _read_buffer.resize(io.transferred);
      _stash = std::move(_read_buffer);
    }
    else
    {
      _read_buffer.reset();
      _read_error = transfer_error(io.error);
    }
    deliver_read();
  }

  void deliver_read()
  {
    auto *op = _reader;
    if (!op)
      return;
    if (!take_stashed(*op))
      return;
    _reader = nullptr;
    op->parked = false;
    loop().release();
    op->complete(op);
  }

  void start_write()
  {
    auto bytes = _writes.front();
    if (bytes.empty() || !_handle)
      return;
    const auto size = static_cast<DWORD>(std::min(bytes.size(), max_write_chunk));
    auto &backend = loop().backend();
    backend.begin_overlapped(_write_io);
    if (::WriteFile(_handle, bytes.data(), size, nullptr, &_write_io.overlapped))
      return;
    const DWORD error = ::GetLastError();
    if (error == ERROR_IO_PENDING)
      return;
    backend.abandon_overlapped(_write_io);
    _writes.fail(transfer_error(error));
    if (!_write_waiters.empty())
      loop().defer(_settle_writers);
  }

  void write_completed(const overlapped_op_t &io)
  {
    if (closing())
    {
      continue_close();
      return;
    }
    if (io.error != 0)
      _writes.fail(transfer_error(io.error));
    else
      _writes.advance(io.transferred);
    start_write();
    settle_writers();
  }

  void settle_writers()
  {
    while (auto *op = serial_take_settled_writer(_write_waiters, _writes))
      op->complete(op);
  }

  static void on_read_complete(overlapped_op_t *io)
  {
    static_cast<serial_core_t *>(io->owner)->read_completed(*io);
  }

  static void on_write_complete(overlapped_op_t *io)
  {
    static_cast<serial_core_t *>(io->owner)->write_completed(*io);
  }

  static void on_settle_writers(posted_t *node)
  {
    static_cast<serial_core_t *>(node->owner)->settle_writers();
  }

  HANDLE _handle = nullptr;
  overlapped_op_t _read_io;
  overlapped_op_t _write_io;
  posted_t _settle_writers;
  serial_op_t *_reader = nullptr;
  serial_op_list_t _write_waiters;
  serial_write_queue_t _writes;
  unique_buf_t _read_buffer;
  unique_buf_t _stash;
  int _read_error = 0;
  bool _reader_claimed = false;
  bool _finished = false;
};

void serial_core_deleter_t::operator()(serial_core_t *core) const noexcept
{
  delete core;
}

int serial_validate_options(const serial_options_t &options) noexcept
{
  return serial_check_options(options);
}

serial_core_t *serial_core_open(loop_core_t &loop, const serial_options_t &options, int &error)
{
  if (int result = serial_check_options(options); result < 0)
  {
    error = result;
    return nullptr;
  }
  std::wstring path;
  if (int result = widen_path(options.path, path); result < 0)
  {
    error = result;
    return nullptr;
  }
  HANDLE handle = ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
  if (handle == INVALID_HANDLE_VALUE)
  {
    error = errc_from_win32(::GetLastError());
    return nullptr;
  }
  if (int result = configure(handle, options); result < 0)
  {
    ::CloseHandle(handle);
    error = result;
    return nullptr;
  }
  auto *core = new serial_core_t(loop);
  if (int result = core->start(handle); result < 0)
  {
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
