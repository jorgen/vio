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

#include <vio/crypto.h>
#include <vio/objstore/credentials.h>
#include <vio/objstore/http_object_store.h>
#include <vio/objstore/signing.h>

#include <vio/operation/sleep.h>

#include <algorithm>
#include <chrono>
#include <coroutine>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vio::objstore
{

inline constexpr uint64_t s3_min_part_size = 5ull << 20;
inline constexpr uint64_t s3_max_part_size = 5ull << 30;
inline constexpr uint64_t s3_max_parts = 10'000;

// The part size for an object of `size` bytes: the wanted one, or the least whole number of MiB that keeps
// the object within s3_max_parts. 0 when no part size does.
inline uint64_t s3_part_size(uint64_t size, uint64_t wanted)
{
  constexpr uint64_t mib = 1ull << 20;
  uint64_t part = std::clamp(wanted, s3_min_part_size, s3_max_part_size);
  if (const uint64_t least = size / s3_max_parts + (size % s3_max_parts != 0 ? 1 : 0); least > part)
    part = (least + mib - 1) / mib * mib;
  return part <= s3_max_part_size ? part : 0;
}

namespace detail
{
inline std::string xml_element(std::string_view xml, std::string_view name)
{
  const std::string open = "<" + std::string(name) + ">";
  const std::string close = "</" + std::string(name) + ">";
  auto a = xml.find(open);
  if (a == std::string_view::npos)
    return {};
  a += open.size();
  const auto b = xml.find(close, a);
  if (b == std::string_view::npos)
    return {};
  std::string out(xml.substr(a, b - a));
  for (const auto &[entity, character] : {std::pair{"&quot;", "\""}, std::pair{"&lt;", "<"}, std::pair{"&gt;", ">"}, std::pair{"&amp;", "&"}})
  {
    for (auto at = out.find(entity); at != std::string::npos; at = out.find(entity, at + 1))
      out.replace(at, std::string_view(entity).size(), character);
  }
  return out;
}

inline std::string xml_escape(std::string_view text)
{
  std::string out;
  for (char c : text)
  {
    if (c == '&')
      out += "&amp;";
    else if (c == '<')
      out += "&lt;";
    else if (c == '>')
      out += "&gt;";
    else
      out += c;
  }
  return out;
}

inline bool s3_worth_retrying(int status, std::string_view body)
{
  if (status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504)
    return true;
  const std::string code = xml_element(body, "Code");
  return code == "RequestTimeout" || code == "SlowDown" || code == "InternalError" || code == "ServiceUnavailable";
}

inline bool header_value_ok(std::string_view value)
{
  return std::none_of(value.begin(), value.end(), [](char c) { return (static_cast<unsigned char>(c) < 0x20 && c != '\t') || c == 0x7f; });
}
} // namespace detail

// S3-compatible object store (AWS S3, minio, ...) using AWS Signature Version 4. Supports both
// path-style (https://endpoint/bucket/key, used by minio/custom endpoints) and virtual-host style
// (https://bucket.endpoint/key, the AWS default).
class s3_io_manager_t : public http_io_manager_t
{
public:
  struct config_t
  {
    bool https = true;
    std::string host;   // endpoint host, e.g. "s3.us-east-1.amazonaws.com" or "127.0.0.1"
    uint16_t port = 0;  // 0 => default for the scheme
    std::string region = "us-east-1";
    std::string bucket;
    std::string prefix; // key prefix within the bucket (may be empty; no leading/trailing '/')
    std::string access_key;
    std::string secret_key;
    std::string session_token; // AWS STS temporary-credential token (empty for long-lived keys)
    bool path_style = false;
    // Optional async credentials source. When set, it supplies (and refreshes) the access_key / secret_key
    // / session_token used to sign each request, overriding the static values above; when null, the static
    // values are signed with as-is. Built by resolve_credential_chain (create_object_store.h) for a plain
    // AWS URL with no explicit credentials.
    std::shared_ptr<credentials_provider_t> provider;
  };

  s3_io_manager_t(event_loop_t &loop, config_t cfg)
    : http_io_manager_t(loop)
    , _cfg(std::move(cfg))
    , _provider(_cfg.provider)
    , _current{_cfg.access_key, _cfg.secret_key, _cfg.session_token, std::nullopt}
  {
    _allow_plaintext = !_cfg.https;
  }

  // An object that fits in one part is a single PUT, a larger one a multipart upload: parts_in_flight parts at
  // a time, each retried on its own. A failed or cancelled upload is aborted, so no parts are left behind, but
  // a process that dies in the middle leaves its parts: give the bucket a lifecycle rule for those
  // (AbortIncompleteMultipartUpload).
  task_t<std::expected<void, error_t>> write_object_stream(std::string name, uint64_t size, read_part_t read_part, write_options_t options = {}) override
  {
    if (!detail::header_value_ok(options.content_type) || !detail::header_value_ok(options.cache_control))
      co_return std::unexpected(error_t{.code = errc::invalid_argument, .msg = "Control character in Content-Type or Cache-Control"});
    const uint64_t part_size = s3_part_size(size, options.part_size);
    if (part_size == 0)
      co_return std::unexpected(make_error(errc::file_too_large));
    if (options.cancel && options.cancel->is_cancelled())
      co_return std::unexpected(detail::write_cancelled());
    // Missing credentials are not worth retrying; later on, failing to renew them may be the network's fault.
    if (auto creds = co_await ensure_credentials(); !creds)
      co_return std::unexpected(creds.error());

    std::vector<http::header_t> headers;
    if (!options.content_type.empty())
      headers.push_back({"Content-Type", options.content_type});
    if (!options.cache_control.empty())
      headers.push_back({"Cache-Control", options.cache_control});

    if (size <= part_size)
    {
      auto data = detail::allocate_part(size);
      if (!data)
        co_return std::unexpected(make_error(errc::out_of_memory));
      const std::span<uint8_t> whole(data.get(), static_cast<std::size_t>(size));
      if (!whole.empty())
      {
        if (auto read = co_await detail::read_whole_part(read_part, 0, whole); !read)
          co_return std::unexpected(read.error());
      }
      const call_t call{.what = "write_object_stream " + name, .method = "PUT", .name = name, .query = {}, .headers = std::move(headers), .body = whole, .expects = {}};
      auto answer = co_await send(call, options, options.cancel);
      if (!answer.has_value())
        co_return std::unexpected(answer.error());
      if (answer->response.status == 404)
        co_return std::unexpected(http_error(404, call.what, answer->response.body));
      if (options.progress)
        options.progress(size, size);
      co_return std::expected<void, error_t>{};
    }

    const call_t create{.what = "write_object_stream " + name, .method = "POST", .name = name, .query = canonical_query({{"uploads", ""}}), .headers = std::move(headers), .body = {}, .expects = "UploadId"};
    auto created = co_await send(create, options, options.cancel);
    if (!created.has_value())
      co_return std::unexpected(created.error());

    upload_t upload(name, options, size);
    upload.id = detail::xml_element(created->response.body, "UploadId");
    if (upload.id.empty())
      co_return std::unexpected(http_error(created->response.status, create.what, created->response.body));
    const uint64_t parts = (size + part_size - 1) / part_size;
    const auto buffers = static_cast<std::size_t>(std::min<uint64_t>(parts, std::max<uint32_t>(options.parts_in_flight, 1)));
    upload.etags.resize(static_cast<std::size_t>(parts));
    upload.buffers.resize(buffers);
    for (std::size_t i = buffers; i > 0; --i)
      upload.idle.push_back(i - 1);

    registration_t cancelled;
    if (options.cancel && options.cancel->is_cancelled())
      upload.fail(detail::write_cancelled());
    else if (options.cancel)
      cancelled = options.cancel->register_callback([&upload] { upload.fail(detail::write_cancelled()); });

    co_await send_parts(upload, read_part, part_size);
    if (!upload.error)
    {
      if (auto completed = co_await complete_upload(upload); !completed)
        upload.fail(std::move(completed.error()));
    }
    cancelled.reset();
    if (!upload.error)
      co_return std::expected<void, error_t>{};

    if (auto aborted = co_await abort_upload(upload); !aborted)
      upload.error->msg += "; its parts are still stored, because upload " + upload.id + " could not be aborted: " + aborted.error().msg;
    co_return std::unexpected(std::move(*upload.error));
  }

protected:
  // Refresh _current from the credentials provider before each signed request. A no-op when there is no
  // provider (static credentials), so the injected-config / connection-string paths are unchanged.
  task_t<std::expected<void, error_t>> ensure_credentials() override
  {
    if (!_provider)
      co_return std::expected<void, error_t>{};
    auto creds = co_await _provider->credentials(_loop);
    if (!creds)
      co_return std::unexpected(creds.error());
    _current = std::move(*creds);
    co_return std::expected<void, error_t>{};
  }

  http::request_t build_request(const std::string &method, const std::string &name, std::span<const uint8_t> payload, const io_range_t *range) const override
  {
    return build_signed_request(method, name, "", {}, anonymous() ? std::string() : crypto::to_hex(crypto::sha256(payload)), range);
  }

private:
  [[nodiscard]] bool anonymous() const
  {
    return _current.access_key.empty() || _current.secret_key.empty();
  }

  // `query` comes from canonical_query(); `headers` are sent and signed. `payload_sha` is not used when anonymous().
  http::request_t build_signed_request(const std::string &method, const std::string &name, const std::string &query, const std::vector<http::header_t> &headers, const std::string &payload_sha,
                                       const io_range_t *range) const
  {
    std::string amz_date, date_stamp, rfc1123;
    utc_now(amz_date, date_stamp, rfc1123);

    std::string key = _cfg.prefix.empty() ? name : (_cfg.prefix + "/" + name);

    std::string canonical_uri;
    std::string url_host;
    if (_cfg.path_style)
    {
      canonical_uri = "/" + uri_encode(_cfg.bucket, false) + "/" + uri_encode(key, true);
      url_host = _cfg.host;
    }
    else
    {
      canonical_uri = "/" + uri_encode(key, true);
      url_host = _cfg.bucket + "." + _cfg.host;
    }

    std::string host_value = host_header(_cfg.https, url_host, _cfg.port);
    std::string url = (_cfg.https ? "https://" : "http://") + host_value + canonical_uri;
    if (!query.empty())
      url += "?" + query;

    http::request_t req;
    req.method = method;
    req.url = std::move(url);
    req.allow_plaintext = _allow_plaintext;
    req.ca_mem = _ca_mem;
    // Host and Content-Length are added by vio::http::fetch; do not duplicate them here.
    if (range && range->size >= 0 && method == "GET")
      req.headers.push_back({"Range", "bytes=" + std::to_string(range->offset) + "-" + std::to_string(range->offset + range->size - 1)});

    for (const auto &h : headers)
      req.headers.push_back(h);

    // Anonymous access to a public bucket: with no credentials, send an UNSIGNED request. A SigV4 signature
    // computed from an empty access key would be rejected by S3 even for a public object; omitting the
    // Authorization header lets S3 serve objects that a bucket policy has made publicly readable.
    if (anonymous())
      return req;

    // Signed (AWS Signature Version 4). The credential material comes from _current (kept fresh by
    // ensure_credentials); the endpoint / region / addressing come from _cfg.
    std::vector<signed_header_t> signed_headers = {{"host", host_value}, {"x-amz-content-sha256", payload_sha}, {"x-amz-date", amz_date}};
    for (const auto &h : headers)
      signed_headers.push_back({h.name, h.value});
    // STS temporary credentials require x-amz-security-token to be a *signed* header (and sent on the wire).
    // aws_sigv4_authorization lowercases + sorts the header list, so append order is irrelevant.
    if (!_current.session_token.empty())
      signed_headers.push_back({"x-amz-security-token", _current.session_token});
    std::string authorization = aws_sigv4_authorization(method, canonical_uri, query, signed_headers, payload_sha, _current.access_key, _current.secret_key, _cfg.region, "s3", amz_date, date_stamp);
    req.headers.push_back({"x-amz-date", amz_date});
    req.headers.push_back({"x-amz-content-sha256", payload_sha});
    if (!_current.session_token.empty())
      req.headers.push_back({"x-amz-security-token", _current.session_token});
    req.headers.push_back({"Authorization", authorization});
    return req;
  }

  struct call_t
  {
    std::string what;
    std::string method;
    const std::string &name;
    std::string query;
    std::vector<http::header_t> headers;
    std::span<const uint8_t> body;
    std::string_view expects; // an element a successful answer has to contain
    bool reuse_connection = true;
  };

  struct answer_t
  {
    http::response_t response;
    uint32_t attempts = 0;
  };

  std::chrono::milliseconds retry_wait(std::chrono::milliseconds first, uint32_t attempt)
  {
    const int64_t longest = std::clamp<int64_t>(first.count(), 0, 20'000) << std::min<uint32_t>(attempt - 1, 15);
    const int64_t wait = std::min<int64_t>(longest, 20'000);
    return std::chrono::milliseconds(std::uniform_int_distribution<int64_t>(wait / 2, wait)(_jitter));
  }

  // Send a request until it is answered with success, a refusal no retry can change, or max_attempts.
  // Every try is signed anew with credentials that are valid then.
  task_t<std::expected<answer_t, error_t>> send(const call_t &call, const write_options_t &options, cancellation_t *cancel)
  {
    std::string payload_sha;
    for (uint32_t attempt = 1;; ++attempt)
    {
      if (cancel && cancel->is_cancelled())
        co_return std::unexpected(detail::write_cancelled());
      error_t failure;
      bool retry = true;
      if (auto creds = co_await ensure_credentials(); !creds)
      {
        failure = creds.error();
      }
      else
      {
        if (payload_sha.empty() && !anonymous())
          payload_sha = crypto::to_hex(crypto::sha256(call.body));
        auto request = build_signed_request(call.method, call.name, call.query, call.headers, payload_sha, nullptr);
        request.body_view = call.body;
        request.idle_timeout = options.idle_timeout;
        auto response = co_await do_fetch(request, cancel, call.reuse_connection);
        if (!response.has_value())
        {
          failure = error_t{.code = response.error().code, .msg = call.what + " failed: " + response.error().msg};
          retry = !is_cancelled(failure);
        }
        else
        {
          const bool success = response->status >= 200 && response->status < 300;
          if (success && (call.expects.empty() || response->body.find("<" + std::string(call.expects)) != std::string::npos))
            co_return answer_t{std::move(*response), attempt};
          if (response->status == 404 && detail::xml_element(response->body, "Code") == "NoSuchUpload")
            co_return answer_t{std::move(*response), attempt};
          failure = http_error(response->status, call.what, response->body);
          retry = detail::s3_worth_retrying(response->status, response->body);
        }
      }
      if (!retry || attempt >= options.max_attempts)
        co_return std::unexpected(std::move(failure));
      (void)co_await sleep(_loop, retry_wait(options.retry_delay, attempt), cancel);
    }
  }

  struct upload_t
  {
    struct changed_t
    {
      upload_t &upload;
      [[nodiscard]] bool await_ready() const noexcept
      {
        return false;
      }
      void await_suspend(std::coroutine_handle<> handle) noexcept
      {
        upload.waiter = handle;
      }
      void await_resume() const noexcept
      {
      }
    };

    upload_t(const std::string &name, const write_options_t &options, uint64_t size)
      : name(name)
      , options(options)
      , size(size)
    {
    }

    const std::string &name;
    const write_options_t &options;
    uint64_t size;
    std::string id;
    std::vector<std::unique_ptr<uint8_t[]>> buffers;
    std::vector<std::size_t> idle;
    std::vector<std::string> etags;
    std::size_t in_flight = 0;
    uint64_t stored = 0;
    bool cut_off = false;
    std::optional<error_t> error;
    cancellation_t stop;
    std::coroutine_handle<> waiter;

    changed_t changed()
    {
      return {*this};
    }

    void fail(error_t why)
    {
      if (error)
        return;
      error = std::move(why);
      stop.cancel();
    }

    void part_ended(std::size_t buffer)
    {
      --in_flight;
      idle.push_back(buffer);
      if (auto handle = std::exchange(waiter, {}))
        handle.resume();
    }
  };

  task_t<std::expected<std::string, error_t>> send_part(upload_t &upload, uint32_t number, std::span<const uint8_t> part)
  {
    const call_t call{.what = "write_object_stream " + upload.name + " part " + std::to_string(number),
                      .method = "PUT",
                      .name = upload.name,
                      .query = canonical_query({{"partNumber", std::to_string(number)}, {"uploadId", upload.id}}),
                      .headers = {},
                      .body = part,
                      .expects = {}};
    auto answer = co_await send(call, upload.options, &upload.stop);
    if (!answer.has_value())
      co_return std::unexpected(answer.error());
    if (answer->response.status == 404)
      co_return std::unexpected(http_error(404, call.what, answer->response.body));
    std::string etag(answer->response.header("ETag"));
    if (etag.empty())
      co_return std::unexpected(error_t{.code = -1, .msg = call.what + " failed: no ETag in the answer (a browser shows it only if the bucket's CORS rules expose it)"});
    co_return etag;
  }

  detached_task_t run_part(upload_t &upload, uint32_t number, std::size_t buffer, std::size_t length)
  {
    {
      auto etag = co_await send_part(upload, number, {upload.buffers[buffer].get(), length});
      if (!etag.has_value())
      {
        upload.cut_off = upload.cut_off || is_cancelled(etag.error());
        upload.fail(std::move(etag.error()));
      }
      else
      {
        upload.etags[number - 1] = std::move(*etag);
        upload.stored += length;
        if (!upload.error && upload.options.progress)
          upload.options.progress(upload.stored, upload.size);
      }
    }
    upload.part_ended(buffer);
  }

  // Read the object part by part and send each as soon as a buffer is free. Returns once no part is under way.
  task_t<void> send_parts(upload_t &upload, const read_part_t &read_part, uint64_t part_size)
  {
    uint32_t number = 0;
    for (uint64_t offset = 0; offset < upload.size && !upload.error;)
    {
      while (upload.idle.empty())
        co_await upload.changed();
      if (upload.error)
        break;
      const std::size_t buffer = upload.idle.back();
      if (!upload.buffers[buffer])
        upload.buffers[buffer] = detail::allocate_part(part_size);
      if (!upload.buffers[buffer])
      {
        upload.fail(make_error(errc::out_of_memory));
        break;
      }
      const auto length = static_cast<std::size_t>(std::min(part_size, upload.size - offset));
      upload.idle.pop_back();
      auto read = co_await detail::read_whole_part(read_part, offset, {upload.buffers[buffer].get(), length});
      if (!read.has_value())
        upload.fail(std::move(read.error()));
      if (upload.error)
        break;
      ++upload.in_flight;
      run_part(upload, ++number, buffer, length);
      offset += length;
    }
    while (upload.in_flight > 0)
      co_await upload.changed();
  }

  task_t<std::expected<void, error_t>> complete_upload(upload_t &upload)
  {
    std::string body = "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">";
    for (std::size_t i = 0; i < upload.etags.size(); ++i)
      body += "<Part><PartNumber>" + std::to_string(i + 1) + "</PartNumber><ETag>" + detail::xml_escape(upload.etags[i]) + "</ETag></Part>";
    body += "</CompleteMultipartUpload>";
    const call_t call{.what = "write_object_stream " + upload.name + " completion",
                      .method = "POST",
                      .name = upload.name,
                      .query = canonical_query({{"uploadId", upload.id}}),
                      .headers = {{"Content-Type", "application/xml"}},
                      .body = {reinterpret_cast<const uint8_t *>(body.data()), body.size()},
                      .expects = "CompleteMultipartUploadResult",
                      .reuse_connection = false};
    auto answer = co_await send(call, upload.options, &upload.stop);
    if (!answer.has_value())
      co_return std::unexpected(answer.error());
    if (answer->response.status != 404)
      co_return std::expected<void, error_t>{};
    // The upload is gone. After a try whose answer was lost, that try may be what completed it.
    if (answer->attempts > 1)
    {
      auto info = co_await object_info(upload.name);
      if (info.has_value() && info->exists && info->size == upload.size)
        co_return std::expected<void, error_t>{};
    }
    co_return std::unexpected(http_error(404, call.what, answer->response.body));
  }

  // Not cancellable: parts that are left behind are billed. A part cut off by a cancel may still be stored
  // after the first abort, so then there is a second one.
  task_t<std::expected<void, error_t>> abort_upload(upload_t &upload)
  {
    write_options_t options;
    options.max_attempts = std::min<uint32_t>(upload.options.max_attempts, 3);
    options.retry_delay = upload.options.retry_delay;
    options.idle_timeout = upload.options.idle_timeout;
    const call_t call{.what = "write_object_stream " + upload.name + " abort", .method = "DELETE", .name = upload.name, .query = canonical_query({{"uploadId", upload.id}}), .headers = {}, .body = {}, .expects = {}};
    auto answer = co_await send(call, options, nullptr);
    if (answer.has_value() && answer->response.status != 404 && upload.cut_off)
    {
      (void)co_await sleep(_loop, options.retry_delay);
      answer = co_await send(call, options, nullptr);
    }
    if (!answer.has_value())
      co_return std::unexpected(answer.error());
    co_return std::expected<void, error_t>{};
  }

  config_t _cfg;
  std::shared_ptr<credentials_provider_t> _provider; // null => sign with the static _current credentials
  credentials_t _current;                            // the credentials build_request signs with
  std::minstd_rand _jitter{std::random_device{}()};
};

} // namespace vio::objstore
