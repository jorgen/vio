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

#include <vio/objstore/object_store.h>
#include <vio/operation/file.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace vio::objstore
{

inline bool file_object_name_ok(const std::string &name)
{
  if (name.empty() || name.front() == '/' || name.find('\0') != std::string::npos || name.find('\\') != std::string::npos)
    return false;
#ifdef _WIN32
  if (name.find(':') != std::string::npos)
    return false;
#endif
  std::size_t start = 0;
  for (;;)
  {
    const std::size_t end = name.find('/', start);
    const std::string_view segment(name.data() + start, (end == std::string::npos ? name.size() : end) - start);
    if (segment == "..")
      return false;
    if (end == std::string::npos)
      return true;
    start = end + 1;
  }
}

// One file per object under a directory: object "name" -> "<dir>/<name>". Writes are atomic (a unique
// temp file, fsync, rename over the final name), so a torn/partial object is never visible; reads are
// ranged file reads.
class file_dir_io_manager_t : public io_manager_t
{
public:
  file_dir_io_manager_t(std::string dir, event_loop_t &loop)
    : _dir(std::move(dir))
    , _loop(loop)
  {
  }

  task_t<std::expected<uint64_t, error_t>> read_object_all(std::string name, uint8_t *dst, uint64_t capacity) override
  {
    if (!file_object_name_ok(name))
      co_return std::unexpected(invalid_name(name));
    std::string path = _dir + "/" + name;
    auto st = stat_file(_loop, path);
    if (!st.has_value())
      co_return std::unexpected(error_t{.code = 1, .msg = "Object not found: " + name});
    uint64_t fsize = uint64_t(st.value().st_size);
    if (fsize > capacity)
      co_return std::unexpected(error_t{.code = 1, .msg = "Object larger than caller buffer: " + name});
    co_return co_await read_object(std::move(name), dst, io_range_t{0, int64_t(fsize)});
  }

  task_t<std::expected<uint64_t, error_t>> read_object(std::string name, uint8_t *dst, io_range_t range) override
  {
    if (!file_object_name_ok(name))
      co_return std::unexpected(invalid_name(name));
    std::string path = _dir + "/" + name;
    auto open_result = open_file(_loop, path, file_open_flags_t(file_open_flag_t::rdonly), 0);
    if (!open_result.has_value())
      co_return std::unexpected(error_t{.code = 1, .msg = "Object not found: " + name});
    auto &file = open_result.value();

    uint64_t offset = range.offset < 0 ? 0 : uint64_t(range.offset);
    uint64_t size;
    if (range.size < 0)
    {
      auto st = fstat_file(*file);
      if (!st.has_value())
        co_return std::unexpected(error_t{.code = 1, .msg = "Could not stat object: " + name});
      uint64_t fsize = uint64_t(st.value().st_size);
      size = fsize > offset ? fsize - offset : 0;
    }
    else
    {
      size = uint64_t(range.size);
    }

    uint64_t done = 0;
    while (done < size)
    {
      const auto want = static_cast<std::size_t>(std::min<uint64_t>(size - done, SIZE_MAX));
      auto r = co_await read_file(_loop, *file, dst + done, want, int64_t(offset + done));
      if (!r.has_value())
        co_return std::unexpected(r.error());
      if (r.value() == 0)
        break;
      done += r.value();
    }
    co_return done;
  }

  task_t<std::expected<void, error_t>> write_object(std::string name, std::shared_ptr<uint8_t[]> data, uint64_t size) override
  {
    auto temp = create_temp(name);
    if (!temp.has_value())
      co_return std::unexpected(temp.error());
    if (auto written = co_await write_all(*temp, {data.get(), static_cast<std::size_t>(size)}, 0); !written)
      co_return std::unexpected(discard(*temp, written.error()));
    co_return co_await commit(*temp, name);
  }

  task_t<std::expected<void, error_t>> write_object_stream(std::string name, uint64_t size, read_part_t read_part, write_options_t options = {}) override
  {
    const uint64_t part_size = std::min(size, std::max<uint64_t>(options.part_size, 64 * 1024));
    auto part = detail::allocate_part(part_size);
    if (!part)
      co_return std::unexpected(make_error(errc::out_of_memory));
    auto temp = create_temp(name);
    if (!temp.has_value())
      co_return std::unexpected(temp.error());
    for (uint64_t offset = 0; offset < size;)
    {
      if (options.cancel && options.cancel->is_cancelled())
        co_return std::unexpected(discard(*temp, detail::write_cancelled()));
      const std::span<uint8_t> piece(part.get(), static_cast<std::size_t>(std::min(part_size, size - offset)));
      if (auto read = co_await detail::read_whole_part(read_part, offset, piece); !read)
        co_return std::unexpected(discard(*temp, read.error()));
      if (auto written = co_await write_all(*temp, piece, offset); !written)
        co_return std::unexpected(discard(*temp, written.error()));
      offset += piece.size();
      if (options.progress)
        options.progress(offset, size);
    }
    if (options.cancel && options.cancel->is_cancelled())
      co_return std::unexpected(discard(*temp, detail::write_cancelled()));
    co_return co_await commit(*temp, name);
  }

  task_t<std::expected<object_info_t, error_t>> object_info(std::string name) override
  {
    if (!file_object_name_ok(name))
      co_return std::unexpected(invalid_name(name));
    auto st = stat_file(_loop, _dir + "/" + name);
    object_info_t out;
    out.exists = st.has_value();
    out.size = st.has_value() ? uint64_t(st.value().st_size) : 0;
    co_return out;
  }

  task_t<std::expected<void, error_t>> remove_object(std::string name) override
  {
    if (!file_object_name_ok(name))
      co_return std::unexpected(invalid_name(name));
    (void)unlink_file(_loop, _dir + "/" + name); // idempotent
    co_return {};
  }

private:
  struct temp_t
  {
    std::optional<auto_close_file_t> file;
    std::string path;
  };

  std::expected<temp_t, error_t> create_temp(const std::string &name)
  {
    if (!file_object_name_ok(name))
      return std::unexpected(invalid_name(name));
#ifdef _WIN32
    int dir_mode = 0;
#else
    int dir_mode = S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH;
#endif
    (void)mkdir_path(_loop, _dir, dir_mode);
    for (auto slash = name.find('/'); slash != std::string::npos; slash = name.find('/', slash + 1))
      (void)mkdir_path(_loop, _dir + "/" + name.substr(0, slash), dir_mode);

    auto made = mkstemp_file(_loop, _dir + "/.tmp_XXXXXX");
    if (!made.has_value())
      return std::unexpected(made.error());
    temp_t temp;
    temp.file.emplace(std::move(made->first));
    temp.path = std::move(made->second);
    return temp;
  }

  task_t<std::expected<void, error_t>> write_all(temp_t &temp, std::span<const uint8_t> data, uint64_t offset)
  {
    while (!data.empty())
    {
      auto wr = co_await write_file(_loop, **temp.file, data.data(), data.size(), int64_t(offset));
      if (!wr.has_value())
        co_return std::unexpected(wr.error());
      if (*wr == 0)
        co_return std::unexpected(make_error(errc::io_error));
      data = data.subspan(*wr);
      offset += *wr;
    }
    co_return std::expected<void, error_t>{};
  }

  error_t discard(temp_t &temp, error_t error)
  {
    temp.file.reset();
    (void)unlink_file(_loop, temp.path);
    return error;
  }

  task_t<std::expected<void, error_t>> commit(temp_t &temp, const std::string &name)
  {
    if (auto synced = co_await fsync_file(_loop, **temp.file); !synced.has_value())
      co_return std::unexpected(discard(temp, synced.error()));
    temp.file.reset(); // close before rename (required on Windows)
    if (auto renamed = rename_file(_loop, temp.path, _dir + "/" + name); !renamed.has_value())
      co_return std::unexpected(discard(temp, renamed.error()));
    co_return std::expected<void, error_t>{};
  }

  static error_t invalid_name(const std::string &name)
  {
    return error_t{.code = errc::invalid_argument, .msg = "Invalid object name: " + name};
  }

  std::string _dir;
  event_loop_t &_loop;
};

} // namespace vio::objstore
