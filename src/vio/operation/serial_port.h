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

#pragma once

#ifdef __EMSCRIPTEN__
#error "vio/operation/serial_port.h needs the native event loop"
#endif

#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "vio/cancellation.h"
#include "vio/errc.h"
#include "vio/error.h"
#include "vio/event_loop.h"
#include "vio/loop/loop_core.h"
#include "vio/owned_payload.h"
#include "vio/ref_counted_wrapper.h"
#include "vio/unique_buf.h"
#include "vio/vio_export.h"

namespace vio
{
enum class serial_parity_t : std::uint8_t
{
  none,
  odd,
  even
};

enum class serial_stop_bits_t : std::uint8_t
{
  one,
  two
};

enum class serial_flow_control_t : std::uint8_t
{
  none,
  hardware
};

struct serial_options_t
{
  std::string path;
  std::uint32_t baud_rate = 115200;
  std::uint8_t data_bits = 8;
  serial_parity_t parity = serial_parity_t::none;
  serial_stop_bits_t stop_bits = serial_stop_bits_t::one;
  serial_flow_control_t flow_control = serial_flow_control_t::none;
  bool data_terminal_ready = true;
};

namespace detail
{
class serial_core_t;

enum class serial_op_kind : std::uint8_t
{
  read,
  write
};

struct serial_op_t
{
  using complete_fn_t = void (*)(serial_op_t *op);

  complete_fn_t complete = nullptr;
  void *owner = nullptr;
  serial_op_t *next = nullptr;
  serial_op_t *prev = nullptr;
  std::uint64_t target = 0;
  unique_buf_t buffer;
  int error = 0;
  serial_op_kind kind = serial_op_kind::read;
  bool parked = false;
};

struct VIO_EXPORT serial_core_deleter_t
{
  void operator()(serial_core_t *core) const noexcept;
};

VIO_EXPORT int serial_validate_options(const serial_options_t &options) noexcept;
VIO_EXPORT serial_core_t *serial_core_open(loop_core_t &loop, const serial_options_t &options, int &error);
VIO_EXPORT resource_t &serial_core_resource(serial_core_t &core) noexcept;
VIO_EXPORT int serial_core_claim_reader(serial_core_t &core, bool claim) noexcept;
VIO_EXPORT serial_op_t *serial_core_parked_reader(serial_core_t &core) noexcept;
VIO_EXPORT int serial_core_write(serial_core_t &core, std::span<const std::byte> data, std::unique_ptr<owned_payload_t> owned, std::uint64_t &target);
VIO_EXPORT bool serial_core_submit(serial_core_t &core, serial_op_t &op);
VIO_EXPORT bool serial_core_cancel(serial_core_t &core, serial_op_t &op) noexcept;

inline error_t serial_error(int code)
{
  return code == vio_cancelled ? error_t{.code = vio_cancelled, .msg = "cancelled"} : make_error(code);
}
} // namespace detail

struct serial_port_state_t
{
  explicit serial_port_state_t(event_loop_t &loop)
    : event_loop(loop)
  {
  }

  event_loop_t &event_loop;
  std::unique_ptr<detail::serial_core_t, detail::serial_core_deleter_t> core;
};

struct serial_port_t
{
  ref_ptr_t<serial_port_state_t> handle;
};

inline std::expected<serial_port_t, error_t> serial_port_open(event_loop_t &loop, const serial_options_t &options)
{
  int code = 0;
  auto *core = detail::serial_core_open(detail::core(loop), options, code);
  if (!core)
    return std::unexpected(make_error(code));
  serial_port_t port{ref_ptr_t<serial_port_state_t>(loop)};
  port.handle->core.reset(core);
  port.handle.register_resource(detail::serial_core_resource(*core));
  return port;
}

class serial_reader_t
{
public:
  serial_reader_t(const serial_reader_t &) = delete;
  serial_reader_t &operator=(const serial_reader_t &) = delete;

  serial_reader_t(serial_reader_t &&other) noexcept
    : _handle(std::move(other._handle))
  {
  }

  serial_reader_t &operator=(serial_reader_t &&other) noexcept
  {
    if (this != &other)
    {
      release();
      _handle = std::move(other._handle);
    }
    return *this;
  }

  ~serial_reader_t()
  {
    release();
  }

  struct awaiter_t
  {
    explicit awaiter_t(serial_port_state_t *state) noexcept
      : state(state)
    {
    }

    awaiter_t(const awaiter_t &) = delete;
    awaiter_t &operator=(const awaiter_t &) = delete;

    ~awaiter_t()
    {
      if (op.parked)
        detail::serial_core_cancel(*state->core, op);
    }

    [[nodiscard]] bool await_ready() noexcept
    {
      if (state)
        return false;
      op.error = errc::bad_descriptor;
      return true;
    }

    bool await_suspend(std::coroutine_handle<> handle)
    {
      continuation = handle;
      op.kind = detail::serial_op_kind::read;
      op.owner = this;
      op.complete = &awaiter_t::on_complete;
      return !detail::serial_core_submit(*state->core, op);
    }

    std::expected<unique_buf_t, error_t> await_resume()
    {
      if (op.error != 0)
        return std::unexpected(detail::serial_error(op.error));
      return std::move(op.buffer);
    }

    static void on_complete(detail::serial_op_t *op)
    {
      static_cast<awaiter_t *>(op->owner)->continuation.resume();
    }

    serial_port_state_t *state;
    detail::serial_op_t op;
    std::coroutine_handle<> continuation = {};
  };

  awaiter_t operator co_await() noexcept
  {
    return awaiter_t{_handle ? &_handle.data() : nullptr};
  }

  void cancel()
  {
    if (!_handle)
      return;
    auto &core = *_handle->core;
    auto *op = detail::serial_core_parked_reader(core);
    if (!op)
      return;
    detail::serial_core_cancel(core, *op);
    op->error = errc::canceled;
    op->complete(op);
  }

private:
  friend std::expected<serial_reader_t, error_t> serial_port_create_reader(serial_port_t &port);

  explicit serial_reader_t(ref_ptr_t<serial_port_state_t> handle) noexcept
    : _handle(std::move(handle))
  {
  }

  void release() noexcept
  {
    if (!_handle)
      return;
    cancel();
    detail::serial_core_claim_reader(*_handle->core, false);
    _handle = ref_ptr_t<serial_port_state_t>::null();
  }

  ref_ptr_t<serial_port_state_t> _handle = ref_ptr_t<serial_port_state_t>::null();
};

inline std::expected<serial_reader_t, error_t> serial_port_create_reader(serial_port_t &port)
{
  if (!port.handle)
    return std::unexpected(make_error(errc::bad_descriptor));
  if (int result = detail::serial_core_claim_reader(*port.handle->core, true); result < 0)
    return std::unexpected(make_error(result));
  return serial_reader_t{port.handle};
}

class serial_write_future_t
{
public:
  serial_write_future_t(ref_ptr_t<serial_port_state_t> state, cancellation_t *cancel) noexcept
    : _state(std::move(state))
    , _cancel(cancel)
  {
    op.kind = detail::serial_op_kind::write;
  }

  serial_write_future_t(serial_write_future_t &&other) noexcept = default;
  serial_write_future_t(const serial_write_future_t &) = delete;
  serial_write_future_t &operator=(const serial_write_future_t &) = delete;
  serial_write_future_t &operator=(serial_write_future_t &&) = delete;

  ~serial_write_future_t()
  {
    if (op.parked)
      detail::serial_core_cancel(*_state->core, op);
  }

  [[nodiscard]] bool await_ready() noexcept
  {
    if (op.error != 0)
      return true;
    if (_cancel && _cancel->is_cancelled())
    {
      op.error = vio_cancelled;
      return true;
    }
    return false;
  }

  bool await_suspend(std::coroutine_handle<> handle)
  {
    _continuation = handle;
    op.owner = this;
    op.complete = &serial_write_future_t::on_complete;
    if (detail::serial_core_submit(*_state->core, op))
      return false;
    if (_cancel)
    {
      _registration = _cancel->register_callback([this] {
        if (!detail::serial_core_cancel(*_state->core, op))
          return;
        op.error = vio_cancelled;
        _continuation.resume();
      });
    }
    return true;
  }

  std::expected<void, error_t> await_resume()
  {
    _registration.reset();
    if (op.error != 0)
      return std::unexpected(detail::serial_error(op.error));
    return {};
  }

  detail::serial_op_t op;

private:
  static void on_complete(detail::serial_op_t *op)
  {
    static_cast<serial_write_future_t *>(op->owner)->_continuation.resume();
  }

  ref_ptr_t<serial_port_state_t> _state;
  cancellation_t *_cancel = nullptr;
  std::coroutine_handle<> _continuation = {};
  registration_t _registration;
};

namespace detail
{
inline serial_write_future_t serial_write_owned(serial_port_t &port, std::span<const std::byte> data, std::unique_ptr<owned_payload_t> owned, cancellation_t *cancel)
{
  serial_write_future_t ret(port.handle, cancel);
  if (!port.handle)
  {
    ret.op.error = errc::bad_descriptor;
    return ret;
  }
  if (int result = serial_core_write(*port.handle->core, data, std::move(owned), ret.op.target); result < 0)
    ret.op.error = result;
  return ret;
}
} // namespace detail

inline serial_write_future_t serial_port_write(serial_port_t &port, std::span<const std::byte> data, cancellation_t *cancel = nullptr)
{
  return detail::serial_write_owned(port, data, nullptr, cancel);
}

inline serial_write_future_t serial_port_write(serial_port_t &port, std::string_view text, cancellation_t *cancel = nullptr)
{
  return detail::serial_write_owned(port, std::as_bytes(std::span(text.data(), text.size())), nullptr, cancel);
}

template <typename Bytes>
  requires owned_byte_range<std::remove_cvref_t<Bytes>> && (!std::is_lvalue_reference_v<Bytes>) && (!std::is_const_v<std::remove_reference_t<Bytes>>)
serial_write_future_t serial_port_write(serial_port_t &port, Bytes &&data, cancellation_t *cancel = nullptr)
{
  auto holder = std::make_unique<owned_payload_impl_t<std::remove_cvref_t<Bytes>>>(std::forward<Bytes>(data));
  auto view = std::as_bytes(std::span(std::ranges::data(holder->value), std::ranges::size(holder->value)));
  return detail::serial_write_owned(port, view, std::move(holder), cancel);
}
} // namespace vio
