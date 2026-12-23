/*
  Copyright (c) 2026 Jørgen Lind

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

#include <vio/objstore/object_store.h>
#include <vio/operation/file.h>

#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <utility>

namespace vio::objstore
{

// Write the local file at `path` to `store` as the object `name`, reading it in pieces. Fails, and writes
// nothing, if the file's size or modification time changes while it is being read.
inline task_t<std::expected<void, error_t>> upload_file(event_loop_t &loop, io_manager_t &store, std::string name, std::string path, write_options_t options = {})
{
  auto opened = open_file(loop, path, file_open_flags_t(file_open_flag_t::rdonly), 0);
  if (!opened.has_value())
    co_return std::unexpected(error_t{.code = opened.error().code, .msg = "Could not open " + path + ": " + opened.error().msg});
  file_t &file = **opened;
  auto status = fstat_file(file);
  if (!status.has_value())
    co_return std::unexpected(error_t{.code = status.error().code, .msg = "Could not stat " + path + ": " + status.error().msg});
  const file_stat_t before = *status;

  read_part_t read_part = [&loop, &file, &path, &before](uint64_t offset, std::span<uint8_t> dst) -> task_t<std::expected<uint64_t, error_t>>
  {
    uint64_t done = 0;
    while (done < dst.size())
    {
      auto got = co_await read_file(loop, file, dst.data() + done, dst.size() - static_cast<std::size_t>(done), int64_t(offset + done));
      if (!got.has_value())
        co_return std::unexpected(error_t{.code = got.error().code, .msg = "Could not read " + path + ": " + got.error().msg});
      if (*got == 0)
        break;
      done += *got;
    }
    if (offset + done == before.st_size)
    {
      auto after = fstat_file(file);
      if (!after.has_value())
        co_return std::unexpected(after.error());
      if (after->st_size != before.st_size || after->st_mtim.tv_sec != before.st_mtim.tv_sec || after->st_mtim.tv_nsec != before.st_mtim.tv_nsec)
        co_return std::unexpected(error_t{.code = errc::io_error, .msg = path + " changed while it was being uploaded"});
    }
    co_return done;
  };
  co_return co_await store.write_object_stream(std::move(name), before.st_size, std::move(read_part), std::move(options));
}

} // namespace vio::objstore
