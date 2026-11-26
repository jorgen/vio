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

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <vector>

#include "vio/errc.h"
#include "vio/operation/serial_port.h"

namespace vio::detail
{
inline constexpr std::size_t serial_read_buffer_size = 16384;

class serial_op_list_t
{
public:
  [[nodiscard]] bool empty() const noexcept
  {
    return _head == nullptr;
  }

  [[nodiscard]] serial_op_t *front() const noexcept
  {
    return _head;
  }

  void push_back(serial_op_t &op) noexcept
  {
    op.next = nullptr;
    op.prev = _tail;
    if (_tail)
      _tail->next = &op;
    else
      _head = &op;
    _tail = &op;
  }

  void remove(serial_op_t &op) noexcept
  {
    if (op.prev)
      op.prev->next = op.next;
    else
      _head = op.next;
    if (op.next)
      op.next->prev = op.prev;
    else
      _tail = op.prev;
    op.next = nullptr;
    op.prev = nullptr;
  }

private:
  serial_op_t *_head = nullptr;
  serial_op_t *_tail = nullptr;
};

struct serial_write_chunk_t
{
  std::vector<std::byte> copy;
  std::unique_ptr<owned_payload_t> owned;
  std::span<const std::byte> bytes;
  std::size_t sent = 0;
};

class serial_write_queue_t
{
public:
  int enqueue(std::span<const std::byte> data, std::unique_ptr<owned_payload_t> owned, std::uint64_t &target)
  {
    if (error != 0)
      return error;
    if (!data.empty())
    {
      auto &chunk = chunks.emplace_back();
      if (owned)
      {
        chunk.owned = std::move(owned);
        chunk.bytes = data;
      }
      else
      {
        chunk.copy.assign(data.begin(), data.end());
        chunk.bytes = chunk.copy;
      }
      enqueued += data.size();
    }
    target = enqueued;
    return 0;
  }

  void sent_directly(std::size_t count) noexcept
  {
    enqueued += count;
    written += count;
  }

  [[nodiscard]] std::span<const std::byte> front() const noexcept
  {
    if (chunks.empty())
      return {};
    auto &chunk = chunks.front();
    return chunk.bytes.subspan(chunk.sent);
  }

  void advance(std::size_t count) noexcept
  {
    written += count;
    auto &chunk = chunks.front();
    chunk.sent += count;
    if (chunk.sent >= chunk.bytes.size())
      chunks.pop_front();
  }

  void fail(int code) noexcept
  {
    if (error == 0)
      error = code;
    chunks.clear();
  }

  [[nodiscard]] bool settles(const serial_op_t &op) const noexcept
  {
    return written >= op.target || error != 0;
  }

  std::deque<serial_write_chunk_t> chunks;
  std::uint64_t enqueued = 0;
  std::uint64_t written = 0;
  int error = 0;
};

inline serial_op_t *serial_take_settled_writer(serial_op_list_t &waiters, const serial_write_queue_t &queue) noexcept
{
  for (auto *op = waiters.front(); op; op = op->next)
  {
    if (!queue.settles(*op))
      continue;
    waiters.remove(*op);
    op->parked = false;
    op->error = queue.written >= op->target ? 0 : queue.error;
    return op;
  }
  return nullptr;
}

inline unique_buf_t serial_allocate_read_buffer()
{
  auto memory = default_alloc(nullptr, serial_read_buffer_size);
  return unique_buf_t(memory, default_dealloc, nullptr);
}

inline int serial_check_options(const serial_options_t &options) noexcept
{
  if (options.path.empty() || options.baud_rate == 0)
    return errc::invalid_argument;
  if (options.data_bits < 5 || options.data_bits > 8)
    return errc::invalid_argument;
  if (options.parity != serial_parity_t::none && options.parity != serial_parity_t::odd && options.parity != serial_parity_t::even)
    return errc::invalid_argument;
  if (options.stop_bits != serial_stop_bits_t::one && options.stop_bits != serial_stop_bits_t::two)
    return errc::invalid_argument;
  if (options.flow_control != serial_flow_control_t::none && options.flow_control != serial_flow_control_t::hardware)
    return errc::invalid_argument;
  return 0;
}
} // namespace vio::detail
