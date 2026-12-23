/*
  Copyright (c) 2024 Jørgen Lind

  Permission is hereby granted, free of charge, to any person obtaining a copy of
  this software and associated documentation files (the "Software"), to deal in
  the Software without restriction, including without limitation the rights to
  use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
  of the Software, and to permit persons to whom the Software is furnished to do
  so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
  THE SOFTWARE.
*/
#pragma once

#include <vio/cancellation.h>
#include <vio/errc.h>
#include <vio/error.h>
#include <vio/event_loop.h>
#include <vio/task.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <string>
#include <utility>

// A coroutine object-store abstraction (modeled on OpenVDS's IOManager): whole-object writes and
// range-capable reads over a pluggable backend. Backends: in-memory, a local directory of files, and
// the cloud object stores (S3-compatible via AWS SigV4, Azure Blob via Shared Key / SAS). All methods
// run on a vio event loop and return std::expected<T, error_t>.
namespace vio::objstore
{

// A byte range within an object. size < 0 means "to the end of the object" (the whole object when
// offset is 0), mirroring OpenVDS's IORange.
struct io_range_t
{
  int64_t offset = 0;
  int64_t size = -1;
};

struct object_info_t
{
  bool exists = false;
  uint64_t size = 0;
};

// Fills `dst` with the object's bytes from `offset` on and returns how many it wrote. Anything but
// dst.size() means the source ended early, and fails the write. Called for one piece at a time, in order,
// and never twice for the same piece, so the source may be a stream.
using read_part_t = std::function<task_t<std::expected<uint64_t, error_t>>(uint64_t offset, std::span<uint8_t> dst)>;

// How write_object_stream writes. The fields from part_size on are for the stores that send parts (S3).
struct write_options_t
{
  std::string content_type;  // Content-Type the object is served with (empty => the store's default)
  std::string cache_control; // Cache-Control the object is served with (empty => none)

  // Called on the loop when a piece is stored, with the bytes stored so far and the object's size.
  std::function<void(uint64_t done, uint64_t total)> progress;

  // Fails the write with vio_cancelled. Has to outlive the write.
  cancellation_t *cancel = nullptr;

  uint64_t part_size = 16 * 1024 * 1024;       // raised when the object would need too many parts
  uint32_t parts_in_flight = 4;                // the write holds at most this many parts in memory
  uint32_t max_attempts = 6;                   // tries per request, the first included
  std::chrono::milliseconds retry_delay{500};  // before the first retry; doubles up to 20 s
  std::chrono::milliseconds idle_timeout{60'000}; // a try on which nothing moves for this long has failed (0 => never)
};

namespace detail
{
inline error_t write_cancelled()
{
  return error_t{.code = vio_cancelled, .msg = "cancelled"};
}

inline std::unique_ptr<uint8_t[]> allocate_part(uint64_t size)
{
  if (size > uint64_t((std::numeric_limits<std::ptrdiff_t>::max)()))
    return nullptr;
  return std::unique_ptr<uint8_t[]>(new (std::nothrow) uint8_t[static_cast<std::size_t>(size)]);
}

inline task_t<std::expected<void, error_t>> read_whole_part(const read_part_t &read_part, uint64_t offset, std::span<uint8_t> dst)
{
  auto got = co_await read_part(offset, dst);
  if (!got.has_value())
    co_return std::unexpected(got.error());
  if (*got != dst.size())
    co_return std::unexpected(error_t{.code = errc::io_error, .msg = "The source ended early: " + std::to_string(*got) + " of " + std::to_string(dst.size()) + " bytes at offset " + std::to_string(offset)});
  co_return std::expected<void, error_t>{};
}
} // namespace detail

class io_manager_t
{
public:
  virtual ~io_manager_t() = default;

  // Read (a range of) an object into dst (caller-owned, large enough for the range). Returns the
  // number of bytes read. A missing object is an error.
  virtual task_t<std::expected<uint64_t, error_t>> read_object(std::string name, uint8_t *dst, io_range_t range = {}) = 0;

  // Whole-object read that never sends a Range header and never overruns the caller's buffer:
  // fails when the object is larger than `capacity`, otherwise returns the object's byte count.
  // The default is HEAD-then-GET; concrete stores override with a single capacity-checked read.
  virtual task_t<std::expected<uint64_t, error_t>> read_object_all(std::string name, uint8_t *dst, uint64_t capacity)
  {
    auto info = co_await object_info(name);
    if (!info.has_value())
      co_return std::unexpected(info.error());
    if (!info->exists)
      co_return std::unexpected(error_t{.code = 1, .msg = "Object not found: " + name});
    if (info->size > capacity)
      co_return std::unexpected(error_t{.code = 1, .msg = "Object larger than caller buffer: " + name});
    co_return co_await read_object(std::move(name), dst, io_range_t{});
  }

  // Write a whole object (create or atomically replace) from `size` bytes of `data`.
  virtual task_t<std::expected<void, error_t>> write_object(std::string name, std::shared_ptr<uint8_t[]> data, uint64_t size) = 0;

  // Write a whole object of exactly `size` bytes, read in pieces from `read_part`. All or nothing: a failed or
  // cancelled write leaves the object that was there. S3 sends the pieces as parts and the file store writes
  // them as they come; this default, for the other stores, collects the object in memory for write_object and
  // does not keep content_type and cache_control.
  virtual task_t<std::expected<void, error_t>> write_object_stream(std::string name, uint64_t size, read_part_t read_part, write_options_t options = {})
  {
    std::shared_ptr<uint8_t[]> data = detail::allocate_part(size);
    if (!data)
      co_return std::unexpected(make_error(errc::out_of_memory));
    const uint64_t step = std::max<uint64_t>(options.part_size, 64 * 1024);
    for (uint64_t offset = 0; offset < size;)
    {
      if (options.cancel && options.cancel->is_cancelled())
        co_return std::unexpected(detail::write_cancelled());
      const auto length = static_cast<std::size_t>(std::min(step, size - offset));
      if (auto read = co_await detail::read_whole_part(read_part, offset, {data.get() + offset, length}); !read)
        co_return std::unexpected(read.error());
      offset += length;
    }
    if (options.cancel && options.cancel->is_cancelled())
      co_return std::unexpected(detail::write_cancelled());
    if (auto written = co_await write_object(std::move(name), std::move(data), size); !written)
      co_return std::unexpected(written.error());
    if (options.progress)
      options.progress(size, size);
    co_return std::expected<void, error_t>{};
  }

  // Existence + size. A missing object is object_info_t{exists=false}, not an error.
  virtual task_t<std::expected<object_info_t, error_t>> object_info(std::string name) = 0;

  // Remove an object. Removing a missing object is not an error (idempotent).
  virtual task_t<std::expected<void, error_t>> remove_object(std::string name) = 0;
};

// The create_io_manager(url, loop) factory is in <vio/objstore/create_object_store.h>.

} // namespace vio::objstore
