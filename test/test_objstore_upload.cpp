#include "require_expected.h"

#include <doctest/doctest.h>

#include <vio/crypto.h>
#include <vio/event_loop.h>
#include <vio/objstore/objstore.h>
#include <vio/operation/sleep.h>
#include <vio/operation/tcp.h>
#include <vio/operation/tcp_server.h>
#include <vio/task.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace
{
using vio::objstore::write_options_t;
constexpr uint64_t mib = 1024 * 1024;

struct wire_request_t
{
  std::string method;
  std::string path;
  std::string query;
  std::map<std::string, std::string> headers;
  std::string body;

  [[nodiscard]] std::string header(const std::string &name) const
  {
    auto it = headers.find(name);
    return it == headers.end() ? std::string() : it->second;
  }

  [[nodiscard]] std::string parameter(const std::string &name) const
  {
    const std::string text = "&" + query;
    auto a = text.find("&" + name + "=");
    if (a == std::string::npos)
      return {};
    a += name.size() + 2;
    return text.substr(a, text.find('&', a) - a);
  }

  [[nodiscard]] bool is_part(int number) const
  {
    return method == "PUT" && parameter("partNumber") == std::to_string(number);
  }

  [[nodiscard]] bool is_completion() const
  {
    return method == "POST" && query.starts_with("uploadId=");
  }
};

struct reply_t
{
  enum class kind_t
  {
    answer,
    drop,
    hold
  };
  kind_t kind = kind_t::answer;
  int status = 200;
  std::string body;
  std::string headers;
};

reply_t s3_error(int status, const std::string &code)
{
  return {.status = status, .body = "<?xml version=\"1.0\"?>\n<Error><Code>" + code + "</Code><Message>mock</Message></Error>", .headers = {}};
}

struct mock_s3_t
{
  explicit mock_s3_t(vio::event_loop_t &loop)
    : loop(loop)
  {
    auto addr = vio::ip4_addr("127.0.0.1", 0);
    REQUIRE_EXPECTED(addr);
    auto made = vio::tcp_create_server(loop);
    REQUIRE_EXPECTED(made);
    server.emplace(std::move(*made));
    auto bound = vio::tcp_bind(*server, reinterpret_cast<const sockaddr *>(&*addr));
    REQUIRE_EXPECTED(bound);
    auto name = vio::sockname(server->tcp);
    REQUIRE_EXPECTED(name);
    sockaddr_storage storage = *name;
    port = ntohs(reinterpret_cast<const sockaddr_in *>(&storage)->sin_port);
    ++running;
    accept_all();
  }

  [[nodiscard]] vio::objstore::s3_io_manager_t::config_t config() const
  {
    vio::objstore::s3_io_manager_t::config_t cfg;
    cfg.https = false;
    cfg.host = "127.0.0.1";
    cfg.port = port;
    cfg.bucket = "bucket";
    cfg.prefix = "up";
    cfg.access_key = "AKIDEXAMPLE";
    cfg.secret_key = "secret-of-AKIDEXAMPLE";
    cfg.path_style = true;
    return cfg;
  }

  vio::task_t<void> shut_down()
  {
    stop.cancel();
    while (running > 0)
      co_await vio::sleep(loop, std::chrono::milliseconds(1));
    server.reset();
  }

  [[nodiscard]] std::size_t count(const std::function<bool(const wire_request_t &)> &which) const
  {
    return static_cast<std::size_t>(std::count_if(log.begin(), log.end(), which));
  }

  vio::event_loop_t &loop;
  uint16_t port = 0;
  std::function<std::optional<reply_t>(const wire_request_t &)> fault;
  std::vector<wire_request_t> log;
  std::map<std::string, std::string> objects;
  std::map<std::string, std::map<int, std::string>> uploads;
  std::size_t parts_under_way = 0;
  std::size_t most_parts_under_way = 0;
  int bad_signatures = 0;

private:
  vio::detached_task_t accept_all()
  {
    while ((co_await vio::tcp_listen(*server, 16, &stop)).has_value())
    {
      if (auto accepted = vio::tcp_accept(*server))
      {
        ++running;
        serve(std::move(*accepted));
      }
    }
    --running;
  }

  vio::detached_task_t serve(vio::tcp_t accepted)
  {
    {
      auto connection = std::move(accepted);
      auto opened = vio::tcp_create_reader(connection);
      auto reader = std::move(*opened);
      auto registration = stop.register_callback([&reader] { reader.cancel(); });
      std::string pending;
      while (!stop.is_cancelled())
      {
        auto request = co_await read_request(reader, pending);
        if (!request)
          break;
        reply_t reply = respond(*request);
        if (reply.kind == reply_t::kind_t::drop)
          break;
        if (reply.kind == reply_t::kind_t::hold)
        {
          (void)(co_await reader);
          break;
        }
        std::string wire = "HTTP/1.1 " + std::to_string(reply.status) + " Mock\r\n" + reply.headers;
        wire += (request->method == "HEAD" ? "" : "Content-Length: " + std::to_string(reply.body.size()) + "\r\n") + "\r\n" + reply.body;
        if (auto written = co_await vio::write_tcp(connection, reinterpret_cast<const uint8_t *>(wire.data()), wire.size()); !written)
          break;
      }
    }
    --running;
  }

  vio::task_t<std::optional<wire_request_t>> read_request(vio::tcp_reader_t &reader, std::string &pending)
  {
    std::size_t end = 0;
    while ((end = pending.find("\r\n\r\n")) == std::string::npos)
    {
      auto chunk = co_await reader;
      if (!chunk)
        co_return std::nullopt;
      pending.append(chunk->chars(), chunk->size());
    }
    wire_request_t request;
    const auto eol = pending.find("\r\n");
    const auto sp1 = pending.find(' ');
    const auto sp2 = pending.find(' ', sp1 + 1);
    request.method = pending.substr(0, sp1);
    request.path = pending.substr(sp1 + 1, sp2 - sp1 - 1);
    if (auto question = request.path.find('?'); question != std::string::npos)
    {
      request.query = request.path.substr(question + 1);
      request.path.resize(question);
    }
    for (std::size_t at = eol + 2; at < end + 2;)
    {
      const auto line_end = pending.find("\r\n", at);
      const auto colon = pending.find(':', at);
      request.headers[vio::objstore::detail::to_lower(pending.substr(at, colon - at))] = pending.substr(colon + 2, line_end - colon - 2);
      at = line_end + 2;
    }
    pending.erase(0, end + 4);
    const std::size_t length = std::strtoull(request.header("content-length").c_str(), nullptr, 10);
    const bool part = !request.parameter("partNumber").empty();
    if (part)
      most_parts_under_way = std::max(most_parts_under_way, ++parts_under_way);
    bool complete = true;
    while (pending.size() < length)
    {
      auto chunk = co_await reader;
      if (!chunk)
      {
        complete = false;
        break;
      }
      pending.append(chunk->chars(), chunk->size());
    }
    if (part)
      --parts_under_way;
    if (!complete)
      co_return std::nullopt;
    request.body = pending.substr(0, length);
    pending.erase(0, length);
    co_return request;
  }

  [[nodiscard]] static bool signed_properly(const wire_request_t &request)
  {
    const std::string authorization = request.header("authorization");
    const auto credential = authorization.find("Credential=");
    const auto names = authorization.find("SignedHeaders=");
    if (credential == std::string::npos || names == std::string::npos)
      return false;
    const std::string key = authorization.substr(credential + 11, authorization.find('/', credential) - credential - 11);
    const auto *bytes = reinterpret_cast<const uint8_t *>(request.body.data());
    if (request.header("x-amz-content-sha256") != vio::crypto::to_hex(vio::crypto::sha256({bytes, request.body.size()})))
      return false;
    std::vector<vio::objstore::signed_header_t> headers;
    std::string list = authorization.substr(names + 14, authorization.find(',', names) - names - 14) + ";";
    for (std::size_t at = 0; at < list.size();)
    {
      const auto next = list.find(';', at);
      headers.push_back({list.substr(at, next - at), request.header(list.substr(at, next - at))});
      at = next + 1;
    }
    std::vector<std::string> parameters;
    std::string query = request.query.empty() ? std::string() : request.query + "&";
    for (std::size_t at = 0; at < query.size();)
    {
      const auto next = query.find('&', at);
      parameters.push_back(query.substr(at, next - at));
      at = next + 1;
    }
    std::sort(parameters.begin(), parameters.end());
    query.clear();
    for (const auto &p : parameters)
      query += (query.empty() ? "" : "&") + p;
    const std::string date = request.header("x-amz-date");
    return authorization == vio::objstore::aws_sigv4_authorization(request.method, request.path, query, headers, request.header("x-amz-content-sha256"), key, "secret-of-" + key, "us-east-1", "s3", date, date.substr(0, 8));
  }

  reply_t respond(const wire_request_t &request)
  {
    log.push_back(request);
    if (!signed_properly(request))
    {
      ++bad_signatures;
      return s3_error(403, "SignatureDoesNotMatch");
    }
    if (fault)
    {
      if (auto reply = fault(request))
        return *reply;
    }
    return store(request);
  }

public:
  reply_t store(const wire_request_t &request)
  {
    if (request.query == "uploads=")
    {
      const std::string id = "id/" + std::to_string(++created) + "+=";
      uploads[id];
      return {.body = "<InitiateMultipartUploadResult><Bucket>bucket</Bucket><UploadId>" + id + "</UploadId></InitiateMultipartUploadResult>", .headers = {}};
    }
    if (request.query.empty() && request.method == "PUT")
    {
      objects[request.path] = request.body;
      return {.body = {}, .headers = {}};
    }
    if (request.method == "HEAD")
    {
      auto it = objects.find(request.path);
      if (it == objects.end())
        return {.status = 404, .body = {}, .headers = {}};
      return {.body = {}, .headers = "Content-Length: " + std::to_string(it->second.size()) + "\r\n"};
    }
    auto upload = uploads.end();
    for (auto it = uploads.begin(); it != uploads.end(); ++it)
    {
      if (vio::objstore::uri_encode(it->first, false) == request.parameter("uploadId"))
        upload = it;
    }
    if (upload == uploads.end())
      return s3_error(404, "NoSuchUpload");
    if (request.method == "DELETE")
    {
      uploads.erase(upload);
      return {.status = 204, .body = {}, .headers = {}};
    }
    if (request.method == "PUT")
    {
      const int number = std::stoi(request.parameter("partNumber"));
      upload->second[number] = request.body;
      return {.body = {}, .headers = "ETag: \"part-" + std::to_string(number) + "\"\r\n"};
    }
    std::string expected;
    std::string whole;
    for (const auto &[number, bytes] : upload->second)
    {
      expected += "<Part><PartNumber>" + std::to_string(number) + "</PartNumber><ETag>\"part-" + std::to_string(number) + "\"</ETag></Part>";
      whole += bytes;
    }
    if (request.body.find(">" + expected + "</CompleteMultipartUpload>") == std::string::npos)
      return s3_error(400, "InvalidPart");
    objects[request.path] = std::move(whole);
    uploads.erase(upload);
    return {.body = "<?xml version=\"1.0\"?>\n\n   <CompleteMultipartUploadResult><ETag>\"x-3\"</ETag></CompleteMultipartUploadResult>", .headers = {}};
  }

private:
  std::optional<vio::tcp_server_t> server;
  vio::cancellation_t stop;
  int running = 0;
  int created = 0;
};

std::string content(uint64_t size)
{
  std::string s(static_cast<std::size_t>(size), '\0');
  uint32_t x = 1;
  for (auto &c : s)
  {
    x = x * 1664525u + 1013904223u;
    c = static_cast<char>(x >> 24);
  }
  return s;
}

vio::objstore::read_part_t from_memory(const std::string &data)
{
  return [&data](uint64_t offset, std::span<uint8_t> dst) -> vio::task_t<std::expected<uint64_t, vio::error_t>>
  {
    const auto n = std::min<std::size_t>(dst.size(), data.size() - static_cast<std::size_t>(offset));
    memcpy(dst.data(), data.data() + offset, n);
    co_return uint64_t(n);
  };
}

write_options_t quick()
{
  write_options_t options;
  options.part_size = 5 * mib;
  options.retry_delay = std::chrono::milliseconds(2);
  return options;
}

using result_t = std::expected<void, vio::error_t>;

template <typename Body>
void with_mock(Body body)
{
  vio::event_loop_t loop;
  bool finished = false;
  loop.run_in_loop([&]
  {
    return [](vio::event_loop_t &loop, Body &body, bool &finished) -> vio::task_t<void>
    {
      {
        mock_s3_t mock(loop);
        co_await body(loop, mock);
        CHECK(mock.bad_signatures == 0);
        co_await mock.shut_down();
      }
      finished = true;
      loop.stop();
    }(loop, body, finished);
  });
  loop.run();
  CHECK(finished);
}

struct temp_file_t
{
  explicit temp_file_t(const std::string &data)
  {
    write(data);
  }
  ~temp_file_t()
  {
    std::error_code ignored;
    std::filesystem::remove(path, ignored);
  }
  temp_file_t(const temp_file_t &) = delete;
  temp_file_t &operator=(const temp_file_t &) = delete;

  void write(const std::string &data) const
  {
    std::ofstream(path, std::ios::binary | std::ios::trunc).write(data.data(), static_cast<std::streamsize>(data.size()));
  }

  std::string path = "vio_upload_test_source.bin";
};
} // namespace

TEST_SUITE("objstore upload")
{
TEST_CASE("a part size keeps the object within 10,000 parts")
{
  using vio::objstore::s3_part_size;
  constexpr uint64_t gib = 1024 * mib;
  constexpr uint64_t tib = 1024 * gib;
  CHECK(s3_part_size(0, 16 * mib) == 16 * mib);
  CHECK(s3_part_size(3 * gib, 1) == 5 * mib);
  CHECK(s3_part_size(100 * gib, 16 * mib) == 16 * mib);
  CHECK(s3_part_size(10'000 * 16 * mib, 16 * mib) == 16 * mib);
  CHECK(s3_part_size(10'000 * 16 * mib + 1, 16 * mib) == 17 * mib);
  const uint64_t largest = s3_part_size(5 * tib, 16 * mib);
  CHECK((5 * tib + largest - 1) / largest <= 10'000);
  CHECK(largest == 525 * mib);
  CHECK(s3_part_size(10'000 * 5 * gib, 16 * mib) == 5 * gib);
  CHECK(s3_part_size(10'000 * 5 * gib + 1, 16 * mib) == 0);
}

TEST_CASE("the canonical query is encoded and sorted, and signs as AWS's own vector does")
{
  using vio::objstore::canonical_query;
  CHECK(canonical_query({}) == "");
  CHECK(canonical_query({{"uploads", ""}}) == "uploads=");
  CHECK(canonical_query({{"uploadId", "a/b+c=&d e"}, {"partNumber", "7"}}) == "partNumber=7&uploadId=a%2Fb%2Bc%3D%26d%20e");

  const std::string empty_sha = vio::crypto::to_hex(vio::crypto::sha256({}));
  auto authorization = vio::objstore::aws_sigv4_authorization("GET", "/", canonical_query({{"Param2", "value2"}, {"Param1", "value1"}}), {{"host", "example.amazonaws.com"}, {"x-amz-date", "20150830T123600Z"}}, empty_sha,
                                                              "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", "20150830T123600Z", "20150830");
  CHECK(authorization.ends_with("Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"));
  CHECK(vio::objstore::detail::canonical_header_value("  public,   max-age=60 ") == "public, max-age=60");
}

TEST_CASE("an object that fits in one part is one PUT with its headers signed")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    for (uint64_t size : {uint64_t(0), uint64_t(1000), 5 * mib})
    {
      mock.log.clear();
      const std::string data = content(size);
      auto options = quick();
      options.content_type = "application/octet-stream";
      options.cache_control = "public,  max-age=31536000";
      std::vector<uint64_t> progress;
      options.progress = [&progress](uint64_t done, uint64_t) { progress.push_back(done); };
      auto written = co_await store.write_object_stream("a b.bin", size, from_memory(data), options);
      REQUIRE_EXPECTED(written);
      REQUIRE(mock.log.size() == 1);
      const auto &request = mock.log[0];
      CHECK(request.method == "PUT");
      CHECK(request.query.empty());
      CHECK(request.header("content-length") == std::to_string(size));
      CHECK(request.header("content-type") == "application/octet-stream");
      CHECK(request.header("cache-control") == "public,  max-age=31536000");
      CHECK(request.header("authorization").find("SignedHeaders=cache-control;content-type;host;") != std::string::npos);
      CHECK((mock.objects["/bucket/up/a%20b.bin"] == data));
      CHECK(progress == std::vector<uint64_t>{size});
    }
  });
}

TEST_CASE("a larger object is sent in parts, a few at a time")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(28 * mib + 17);
    auto options = quick();
    options.parts_in_flight = 3;
    options.content_type = "application/x-tessera";
    options.cache_control = "no-cache";
    std::vector<uint64_t> progress;
    options.progress = [&](uint64_t done, uint64_t total)
    {
      CHECK(total == data.size());
      progress.push_back(done);
    };
    std::vector<uint64_t> offsets;
    auto source = from_memory(data);
    auto written = co_await store.write_object_stream(
      "big.bin", data.size(),
      [&](uint64_t offset, std::span<uint8_t> dst)
      {
        offsets.push_back(offset);
        return source(offset, dst);
      },
      options);
    REQUIRE_EXPECTED(written);
    CHECK((mock.objects["/bucket/up/big.bin"] == data));
    CHECK(mock.uploads.empty());
    CHECK(offsets == std::vector<uint64_t>{0, 5 * mib, 10 * mib, 15 * mib, 20 * mib, 25 * mib});
    REQUIRE(progress.size() == 6);
    CHECK(std::is_sorted(progress.begin(), progress.end()));
    CHECK(progress.back() == data.size());
    CHECK(mock.most_parts_under_way > 1);
    CHECK(mock.most_parts_under_way <= 3);
    REQUIRE(mock.log.size() == 8);
    CHECK(mock.log.front().query == "uploads=");
    CHECK(mock.log.front().header("content-type") == "application/x-tessera");
    CHECK(mock.log.front().header("cache-control") == "no-cache");
    CHECK(mock.log[1].query.find("partNumber=") == 0);
    CHECK(mock.log[1].query.find("&uploadId=id%2F1%2B%3D") != std::string::npos);
    CHECK(mock.log.back().is_completion());
  });
}

TEST_CASE("a part that fails for a passing reason is sent again, on its own")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(12 * mib);
    int tries = 0;
    mock.fault = [&tries](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (!request.is_part(2))
        return std::nullopt;
      switch (++tries)
      {
      case 1:
        return s3_error(503, "SlowDown");
      case 2:
        return reply_t{.kind = reply_t::kind_t::drop, .body = {}, .headers = {}};
      case 3:
        return s3_error(400, "RequestTimeout");
      case 4:
        return s3_error(429, "TooManyRequests");
      default:
        return std::nullopt;
      }
    };
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), quick());
    REQUIRE_EXPECTED(written);
    CHECK((mock.objects["/bucket/up/big.bin"] == data));
    CHECK(tries >= 5);
    CHECK(mock.count([](const auto &r) { return r.is_part(1); }) == 1);
    CHECK(mock.count([](const auto &r) { return r.is_part(3); }) == 1);
  });
}

TEST_CASE("a part on which nothing moves is given up and sent again")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(6 * mib);
    int tries = 0;
    mock.fault = [&tries](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (request.is_part(1) && ++tries == 1)
        return reply_t{.kind = reply_t::kind_t::hold, .body = {}, .headers = {}};
      return std::nullopt;
    };
    auto options = quick();
    options.idle_timeout = std::chrono::milliseconds(500);
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), options);
    REQUIRE_EXPECTED(written);
    CHECK(tries == 2);
    CHECK((mock.objects["/bucket/up/big.bin"] == data));

    mock.fault = [](const wire_request_t &) -> std::optional<reply_t> { return reply_t{.kind = reply_t::kind_t::hold, .body = {}, .headers = {}}; };
    options.max_attempts = 1;
    options.idle_timeout = std::chrono::milliseconds(50);
    auto stalled = co_await store.write_object_stream("small.bin", 10, from_memory(data), options);
    REQUIRE_FALSE(stalled.has_value());
    CHECK(stalled.error().code == vio::errc::timed_out);
  });
}

TEST_CASE("a refused part fails the upload at once and aborts it")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(23 * mib);
    mock.fault = [](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (request.is_part(2))
        return s3_error(403, "AccessDenied");
      return std::nullopt;
    };
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), quick());
    REQUIRE_FALSE(written.has_value());
    CHECK(written.error().msg.find("part 2 failed: HTTP 403") != std::string::npos);
    CHECK(mock.count([](const auto &r) { return r.is_part(2); }) == 1);
    CHECK(mock.count([](const auto &r) { return r.is_completion(); }) == 0);
    CHECK(mock.count([](const auto &r) { return r.method == "DELETE"; }) >= 1);
    CHECK(mock.uploads.empty());
    CHECK(mock.objects.empty());
  });
}

TEST_CASE("a part that never succeeds is tried max_attempts times, and an abort that fails is reported")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(6 * mib);
    mock.fault = [](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (request.is_part(2) || request.method == "DELETE")
        return s3_error(500, "InternalError");
      return std::nullopt;
    };
    auto options = quick();
    options.max_attempts = 4;
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), options);
    REQUIRE_FALSE(written.has_value());
    CHECK(mock.count([](const auto &r) { return r.is_part(2); }) == 4);
    CHECK(mock.count([](const auto &r) { return r.method == "DELETE"; }) == 3);
    CHECK(written.error().msg.find("part 2 failed: HTTP 500") != std::string::npos);
    CHECK(written.error().msg.find("could not be aborted") != std::string::npos);
    CHECK(mock.objects.empty());
  });
}

TEST_CASE("a completion answered 200 with an error in it has failed")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(6 * mib);
    int completions = 0;
    std::string code = "InternalError";
    int failures = 1;
    mock.fault = [&](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (request.is_completion() && ++completions <= failures)
        return s3_error(200, code);
      return std::nullopt;
    };
    auto passing = co_await store.write_object_stream("one.bin", data.size(), from_memory(data), quick());
    REQUIRE_EXPECTED(passing);
    CHECK(completions == 2);
    CHECK((mock.objects["/bucket/up/one.bin"] == data));

    completions = 0;
    failures = 100;
    auto options = quick();
    options.max_attempts = 3;
    auto lasting = co_await store.write_object_stream("two.bin", data.size(), from_memory(data), options);
    REQUIRE_FALSE(lasting.has_value());
    CHECK(completions == 3);
    CHECK(mock.uploads.empty());

    completions = 0;
    code = "InvalidPart";
    auto refused = co_await store.write_object_stream("three.bin", data.size(), from_memory(data), quick());
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().msg.find("InvalidPart") != std::string::npos);
    CHECK(completions == 1);
    CHECK(mock.uploads.empty());
    CHECK(mock.objects.size() == 1);
  });
}

TEST_CASE("a completion whose answer was lost is recognised when it is sent again")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(6 * mib);
    int completions = 0;
    mock.fault = [&](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (!request.is_completion() || ++completions > 1)
        return std::nullopt;
      (void)mock.store(request);
      return reply_t{.kind = reply_t::kind_t::drop, .body = {}, .headers = {}};
    };
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), quick());
    REQUIRE_EXPECTED(written);
    CHECK(completions == 2);
    CHECK((mock.objects["/bucket/up/big.bin"] == data));

    completions = 0;
    mock.fault = [&](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (request.is_completion())
        mock.uploads.clear();
      return std::nullopt;
    };
    auto gone = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), quick());
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().msg.find("NoSuchUpload") != std::string::npos);
  });
}

TEST_CASE("cancelling an upload aborts it")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(28 * mib);
    mock.fault = [](const wire_request_t &request) -> std::optional<reply_t>
    {
      if (request.is_part(2))
        return reply_t{.kind = reply_t::kind_t::hold, .body = {}, .headers = {}};
      return std::nullopt;
    };
    vio::cancellation_t cancel;
    auto options = quick();
    options.cancel = &cancel;
    options.parts_in_flight = 2;
    options.progress = [&cancel](uint64_t done, uint64_t)
    {
      if (done >= 15 * mib)
        cancel.cancel();
    };
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), options);
    REQUIRE_FALSE(written.has_value());
    CHECK(vio::is_cancelled(written.error()));
    CHECK(mock.count([](const auto &r) { return r.method == "DELETE"; }) == 2);
    CHECK(mock.uploads.empty());
    CHECK(mock.objects.empty());

    const auto requests = mock.log.size();
    auto never = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), options);
    REQUIRE_FALSE(never.has_value());
    CHECK(vio::is_cancelled(never.error()));
    CHECK(mock.log.size() == requests);
  });
}

TEST_CASE("a source that ends early never completes an object")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(12 * mib);
    auto multipart = co_await store.write_object_stream("big.bin", data.size() + 1, from_memory(data), quick());
    REQUIRE_FALSE(multipart.has_value());
    CHECK(multipart.error().msg.find("ended early") != std::string::npos);
    CHECK(mock.uploads.empty());
    auto options = quick();
    options.part_size = 16 * mib;
    auto single = co_await store.write_object_stream("big.bin", data.size() + 1, from_memory(data), options);
    REQUIRE_FALSE(single.has_value());
    CHECK(mock.count([](const auto &r) { return r.is_completion() || (r.method == "PUT" && r.query.empty()); }) == 0);
    CHECK(mock.objects.empty());
  });
}

TEST_CASE("a control character in a header is refused before anything is sent")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    const std::string data = content(10);
    auto options = quick();
    options.content_type = "text/plain\r\nx-amz-acl: public-read";
    auto written = co_await store.write_object_stream("a", data.size(), from_memory(data), options);
    REQUIRE_FALSE(written.has_value());
    CHECK(written.error().code == vio::errc::invalid_argument);
    CHECK(mock.log.empty());
  });
}

namespace
{
struct rotating_provider_t : vio::objstore::credentials_provider_t
{
  int asked = 0;
  vio::task_t<std::expected<vio::objstore::credentials_t, vio::error_t>> credentials(vio::event_loop_t &) override
  {
    if (++asked == 3)
      co_return std::unexpected(vio::error_t{.code = -1, .msg = "the token service did not answer"});
    vio::objstore::credentials_t c;
    c.access_key = "KEY" + std::to_string(asked);
    c.secret_key = "secret-of-" + c.access_key;
    c.session_token = "token" + std::to_string(asked);
    co_return c;
  }
};
} // namespace

TEST_CASE("every part is signed with the credentials that are current when it is sent")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    auto config = mock.config();
    config.provider = std::make_shared<rotating_provider_t>();
    vio::objstore::s3_io_manager_t store(loop, config);
    const std::string data = content(12 * mib);
    auto written = co_await store.write_object_stream("big.bin", data.size(), from_memory(data), quick());
    REQUIRE_EXPECTED(written);
    std::vector<std::string> keys;
    for (const auto &request : mock.log)
      keys.push_back(request.header("x-amz-security-token"));
    std::sort(keys.begin(), keys.end());
    CHECK(std::unique(keys.begin(), keys.end()) == keys.end());
    CHECK(keys.size() == 5);
  });
}

TEST_CASE("upload_file sends a local file")
{
  with_mock([](vio::event_loop_t &loop, mock_s3_t &mock) -> vio::task_t<void>
  {
    const std::string data = content(12 * mib + 3);
    temp_file_t file(data);
    vio::objstore::s3_io_manager_t store(loop, mock.config());
    auto options = quick();
    options.content_type = "application/x-tessera";
    auto written = co_await vio::objstore::upload_file(loop, store, "tiles/a.bin", file.path, options);
    REQUIRE_EXPECTED(written);
    CHECK((mock.objects["/bucket/up/tiles/a.bin"] == data));

    auto missing = co_await vio::objstore::upload_file(loop, store, "b", "vio_upload_test_no_such_file", options);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().code == vio::errc::no_such_file);

    options.parts_in_flight = 1;
    options.progress = [&](uint64_t done, uint64_t)
    {
      if (done == 5 * mib)
        std::ofstream(file.path, std::ios::binary | std::ios::app).write("more", 4);
    };
    auto changed = co_await vio::objstore::upload_file(loop, store, "grown.bin", file.path, options);
    REQUIRE_FALSE(changed.has_value());
    CHECK(changed.error().msg.find("changed while") != std::string::npos);
    CHECK(mock.uploads.empty());
    CHECK(mock.objects.size() == 1);
  });
}

TEST_CASE("the memory and file stores take a stream, and a failed one leaves the old object")
{
  vio::event_loop_t loop;
  loop.run_in_loop([&loop]
  {
    return [](vio::event_loop_t &loop) -> vio::task_t<void>
    {
      const std::string dir = "vio_upload_test_dir";
      const std::string data = content(3 * mib + 5);
      temp_file_t file(data);
      vio::objstore::memory_io_manager_t memory;
      vio::objstore::file_dir_io_manager_t files(dir, loop);
      for (vio::objstore::io_manager_t *store : {static_cast<vio::objstore::io_manager_t *>(&memory), static_cast<vio::objstore::io_manager_t *>(&files)})
      {
        write_options_t options;
        options.part_size = mib;
        uint64_t progress = 0;
        options.progress = [&progress](uint64_t done, uint64_t) { progress = done; };
        auto written = co_await vio::objstore::upload_file(loop, *store, "a/b", file.path, options);
        REQUIRE_EXPECTED(written);
        CHECK(progress == data.size());

        auto early = co_await store->write_object_stream("a/b", data.size() + 1, from_memory(data), options);
        CHECK_FALSE(early.has_value());
        vio::cancellation_t cancel;
        options.cancel = &cancel;
        int pieces = 0;
        auto cancelled = co_await store->write_object_stream(
          "a/b", data.size(),
          [&](uint64_t, std::span<uint8_t> dst) -> vio::task_t<std::expected<uint64_t, vio::error_t>>
          {
            if (++pieces == 2)
              cancel.cancel();
            co_return uint64_t(dst.size());
          },
          options);
        REQUIRE_FALSE(cancelled.has_value());
        CHECK(vio::is_cancelled(cancelled.error()));
        CHECK(pieces == 2);

        std::string got(data.size() + 1, '\0');
        auto read = co_await store->read_object_all("a/b", reinterpret_cast<uint8_t *>(got.data()), got.size());
        REQUIRE_EXPECTED(read);
        got.resize(static_cast<std::size_t>(*read));
        CHECK((got == data));

        auto empty = co_await store->write_object_stream("empty", 0, from_memory(data));
        REQUIRE_EXPECTED(empty);
        auto info = co_await store->object_info("empty");
        REQUIRE_EXPECTED(info);
        CHECK(info->exists);
        CHECK(info->size == 0);
      }
      std::size_t left = 0;
      for (const auto &entry : std::filesystem::directory_iterator(dir))
        left += entry.path().filename().string().starts_with(".tmp") ? 1 : 0;
      CHECK(left == 0);
      std::filesystem::remove_all(dir);
      loop.stop();
    }(loop);
  });
  loop.run();
}
} // TEST_SUITE
