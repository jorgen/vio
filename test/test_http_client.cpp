#include <doctest/doctest.h>

#include <vio/event_loop.h>
#include <vio/operation/http_client.h>
#include <vio/operation/tcp.h>
#include <vio/operation/tcp_server.h>
#include <vio/operation/tls_server.h>
#include <vio/task.h>

#include "require_expected.h"
#include "tls_test_helpers.h"

#include <algorithm>
#include <cstdio>
#include <expected>
#include <string>
#include <utility>

#ifndef _WIN32
#include <vio/ssl_backend.h>

#include <openssl/x509v3.h> // IP-SAN construction for the ca_mem loopback cases (see below)
#endif

TEST_SUITE("http_client parse_response")
{
  TEST_CASE("status line and identity body")
  {
    std::string raw =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/json\r\n"
      "Content-Length: 11\r\n"
      "\r\n"
      "{\"ok\":true}";
    auto response = vio::http::detail::parse_response(raw);
    REQUIRE(response.has_value());
    CHECK(response->status == 200);
    CHECK(response->body == "{\"ok\":true}");
    CHECK(std::string(response->header("content-type")) == "application/json");
    CHECK(std::string(response->header("Content-Type")) == "application/json");
    CHECK(response->header("missing").empty());
  }

  TEST_CASE("non-200 status")
  {
    std::string raw = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    auto response = vio::http::detail::parse_response(raw);
    REQUIRE(response.has_value());
    CHECK(response->status == 404);
    CHECK(response->body.empty());
  }

  TEST_CASE("chunked transfer-encoding is de-chunked")
  {
    std::string raw =
      "HTTP/1.1 200 OK\r\n"
      "Transfer-Encoding: chunked\r\n"
      "\r\n"
      "5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
    auto response = vio::http::detail::parse_response(raw);
    REQUIRE(response.has_value());
    CHECK(response->status == 200);
    CHECK(response->body == "Hello World");
  }

  TEST_CASE("missing header terminator is an error")
  {
    std::string raw = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n";
    auto response = vio::http::detail::parse_response(raw);
    CHECK_FALSE(response.has_value());
  }
}

TEST_SUITE("http_client chunked_decoder")
{
  // Bytes arrive in arbitrary pieces; feeding one byte at a time crosses every state boundary.
  TEST_CASE("byte-at-a-time with extensions and trailers stops at the message end")
  {
    const std::string wire = "5;name=x\r\nHello\r\nA\r\n, chunked!\r\n0\r\nX-Trailer: 1\r\n\r\nNEXT";
    vio::http::detail::chunked_decoder_t decoder;
    std::string decoded;
    std::size_t consumed = 0;
    for (std::size_t i = 0; i < wire.size() && !decoder.done(); ++i)
    {
      auto r = decoder.feed(std::string_view(wire).substr(i, 1), [&](std::string_view d) -> std::expected<void, vio::error_t> {
        decoded.append(d);
        return {};
      });
      REQUIRE(r.has_value());
      consumed += *r;
    }
    CHECK(decoder.done());
    CHECK(decoded == "Hello, chunked!");
    CHECK(wire.substr(consumed) == "NEXT");
  }

  TEST_CASE("a non-hex chunk size is an error")
  {
    vio::http::detail::chunked_decoder_t decoder;
    auto r = decoder.feed("zz\r\n", [](std::string_view) -> std::expected<void, vio::error_t> { return {}; });
    CHECK_FALSE(r.has_value());
  }
}

namespace
{
std::expected<std::pair<vio::tcp_server_t, int>, vio::error_t> bound_http_server(vio::event_loop_t &event_loop)
{
  auto addr = vio::ip4_addr("127.0.0.1", 0);
  if (!addr)
    return std::unexpected(addr.error());
  auto server = vio::tcp_create_server(event_loop);
  if (!server)
    return std::unexpected(server.error());
  auto bound = vio::tcp_bind(server.value(), reinterpret_cast<const sockaddr *>(&addr.value()));
  if (!bound)
    return std::unexpected(bound.error());
  auto sn = vio::sockname(server->tcp);
  if (!sn)
    return std::unexpected(sn.error());
  sockaddr_storage storage = sn.value();
  const auto *in = reinterpret_cast<const sockaddr_in *>(&storage);
  return std::make_pair(std::move(server.value()), static_cast<int>(ntohs(in->sin_port)));
}

vio::task_t<void> plaintext_scenario(vio::event_loop_t &event_loop, std::string &captured, vio::http::response_t &resp_out, bool &ok)
{
  auto server_and_port = bound_http_server(event_loop);
  REQUIRE_EXPECTED(server_and_port);
  const int port = server_and_port->second;

  auto server_task = [](vio::tcp_server_t s, std::string &captured_request) -> vio::task_t<void>
  {
    auto server = std::move(s);
    auto listen_result = co_await vio::tcp_listen(server, 10);
    REQUIRE_EXPECTED(listen_result);
    auto accepted = vio::tcp_accept(server);
    REQUIRE_EXPECTED(accepted);
    auto conn = std::move(accepted.value());

    auto reader_or_err = vio::tcp_create_reader(conn);
    REQUIRE_EXPECTED(reader_or_err);
    auto reader = std::move(reader_or_err.value());
    while (captured_request.find("\r\n\r\n") == std::string::npos)
    {
      auto chunk = co_await reader;
      if (!chunk)
        break;
      captured_request.append(chunk.value().chars(), chunk.value().size());
    }

    std::string response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    auto write_result = co_await vio::write_tcp(conn, reinterpret_cast<const uint8_t *>(response.data()), response.size());
    REQUIRE_EXPECTED(write_result);
  }(std::move(server_and_port->first), captured);

  co_await [](vio::event_loop_t &el, int p, vio::http::response_t &out, bool &success) -> vio::task_t<void>
  {
    vio::http::request_t req;
    req.method = "GET";
    req.url = "http://127.0.0.1:" + std::to_string(p) + "/x?y=1";
    req.allow_plaintext = true;
    req.headers.push_back(vio::http::header_t{"X-Test", "abc"});
    auto resp = co_await vio::http::fetch_once(el, req);
    REQUIRE_EXPECTED(resp);
    out = std::move(resp.value());
    success = true;
  }(event_loop, port, resp_out, ok);

  co_await std::move(server_task);
}
} // namespace

TEST_SUITE("http_client plaintext")
{
  // fetch_once with allow_plaintext drives a plain-TCP HTTP/1.1 request against a loopback backend.
  TEST_CASE("opt-in plaintext round-trips and forwards a single Host + custom header")
  {
    vio::event_loop_t event_loop;
    std::string captured;
    vio::http::response_t resp;
    bool ok = false;

    event_loop.run_in_loop(
      [&]
      {
        return [](vio::event_loop_t &el, std::string &cap, vio::http::response_t &out, bool &success) -> vio::task_t<void>
        {
          co_await plaintext_scenario(el, cap, out, success);
          el.stop();
        }(event_loop, captured, resp, ok);
      });
    event_loop.run();

    REQUIRE(ok);
    CHECK(resp.status == 200);
    CHECK(resp.body == "hello");
    CHECK(captured.find("GET /x?y=1 HTTP/1.1\r\n") != std::string::npos);
    CHECK(captured.find("X-Test: abc\r\n") != std::string::npos);
    const auto first_host = captured.find("Host:");
    REQUIRE(first_host != std::string::npos);
    CHECK(captured.find("Host:", first_host + 1) == std::string::npos);
    // A non-default port must appear in the Host header (RFC 9110); servers that
    // echo Host into absolute URLs (e.g. an ACME directory) otherwise break. The
    // loopback backend listens on an ephemeral (non-80) port, so a "host:port"
    // colon must be present.
    CHECK(captured.find("Host: 127.0.0.1:") != std::string::npos);
  }

  // Safety: without the opt-in flag, http:// is still refused (protects existing callers).
  TEST_CASE("plaintext http is refused without the opt-in flag")
  {
    vio::event_loop_t event_loop;
    bool checked = false;

    event_loop.run_in_loop(
      [&]
      {
        return [](vio::event_loop_t &el, bool &done) -> vio::task_t<void>
        {
          vio::http::request_t req;
          req.method = "GET";
          req.url = "http://127.0.0.1:1/x";
          auto resp = co_await vio::http::fetch_once(el, req);
          CHECK_FALSE(resp.has_value());
          if (!resp.has_value())
            CHECK(resp.error().msg == std::string("http: only https is supported"));
          done = true;
          el.stop();
        }(event_loop, checked);
      });
    event_loop.run();

    CHECK(checked);
  }
}

namespace
{
// Serve `count` keep-alive responses (Content-Length framed) back-to-back on a SINGLE accepted connection.
// Proves the client frames each response at its Content-Length (so the next request can be read on the same
// socket) and returns the connection to the pool between requests.
vio::task_t<void> keepalive_reuse_scenario(vio::event_loop_t &event_loop, int count, vio::http::connection_pool_t &pool, std::vector<vio::http::response_t> &out, bool &ok)
{
  auto server_and_port = bound_http_server(event_loop);
  REQUIRE_EXPECTED(server_and_port);
  const int port = server_and_port->second;

  auto server_task = [](vio::tcp_server_t s, int n) -> vio::task_t<void>
  {
    auto server = std::move(s);
    auto listen_result = co_await vio::tcp_listen(server, 10);
    REQUIRE_EXPECTED(listen_result);
    auto accepted = vio::tcp_accept(server); // exactly one connection for all n requests
    REQUIRE_EXPECTED(accepted);
    auto conn = std::move(accepted.value());
    auto reader_or = vio::tcp_create_reader(conn);
    REQUIRE_EXPECTED(reader_or);
    auto reader = std::move(reader_or.value());
    std::string buf;
    for (int i = 0; i < n; ++i)
    {
      while (buf.find("\r\n\r\n") == std::string::npos)
      {
        auto chunk = co_await reader;
        if (!chunk)
          co_return;
        buf.append(chunk.value().chars(), chunk.value().size());
      }
      buf.erase(0, buf.find("\r\n\r\n") + 4); // consume the (body-less) request
      std::string response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
      auto w = co_await vio::write_tcp(conn, reinterpret_cast<const uint8_t *>(response.data()), response.size());
      REQUIRE_EXPECTED(w);
    }
  }(std::move(server_and_port->first), count);

  co_await [](vio::event_loop_t &el, int p, int n, vio::http::connection_pool_t &pl, std::vector<vio::http::response_t> &results, bool &success) -> vio::task_t<void>
  {
    for (int i = 0; i < n; ++i)
    {
      vio::http::request_t req;
      req.method = "GET";
      req.url = "http://127.0.0.1:" + std::to_string(p) + "/a";
      req.allow_plaintext = true;
      auto resp = co_await vio::http::fetch_once(el, req, nullptr, &pl);
      REQUIRE_EXPECTED(resp);
      results.push_back(std::move(resp.value()));
    }
    pl.idle.clear(); // close pooled connections while the loop is still alive (asan-clean teardown)
    success = true;
  }(event_loop, port, count, pool, out, ok);

  co_await std::move(server_task);
}
} // namespace

TEST_SUITE("http_client keep-alive")
{
  // Two requests share one connection: the pool creates exactly one connection and reuses it once.
  TEST_CASE("pool reuses a single connection across requests")
  {
    vio::event_loop_t event_loop;
    vio::http::connection_pool_t pool;
    std::vector<vio::http::response_t> resps;
    bool ok = false;

    event_loop.run_in_loop(
      [&]
      {
        return [](vio::event_loop_t &el, vio::http::connection_pool_t &pl, std::vector<vio::http::response_t> &out, bool &success) -> vio::task_t<void>
        {
          co_await keepalive_reuse_scenario(el, 2, pl, out, success);
          el.stop();
        }(event_loop, pool, resps, ok);
      });
    event_loop.run();

    REQUIRE(ok);
    REQUIRE(resps.size() == 2);
    CHECK(resps[0].status == 200);
    CHECK(resps[0].body == "hello");
    CHECK(resps[1].status == 200);
    CHECK(resps[1].body == "hello");
    CHECK(pool.creations == 1); // only the first request opened a socket
    CHECK(pool.reuses == 1);    // the second request rode the pooled connection
    CHECK(pool.discards_stale == 0);
  }
}

namespace
{
struct stream_result_t
{
  std::expected<vio::http::response_t, vio::error_t> response = std::unexpected(vio::error_t{.code = -1, .msg = "not run"});
  std::string streamed;
  int starts = 0;
  long long announced = -2;
  std::size_t pieces = 0;
};

// Serve one request with `response`, written in `pieces` separate writes, and fetch it with the streaming
// callbacks set. `fail_after` > 0 makes on_body fail once that many bytes have been streamed.
vio::task_t<void> streaming_scenario(vio::event_loop_t &event_loop, std::string response, std::size_t pieces, std::size_t fail_after, stream_result_t &out)
{
  auto server_and_port = bound_http_server(event_loop);
  REQUIRE_EXPECTED(server_and_port);
  const int port = server_and_port->second;

  auto server_task = [](vio::tcp_server_t s, std::string resp, std::size_t n) -> vio::task_t<void>
  {
    auto server = std::move(s);
    auto listen_result = co_await vio::tcp_listen(server, 10);
    REQUIRE_EXPECTED(listen_result);
    auto accepted = vio::tcp_accept(server);
    REQUIRE_EXPECTED(accepted);
    auto conn = std::move(accepted.value());
    auto reader_or = vio::tcp_create_reader(conn);
    REQUIRE_EXPECTED(reader_or);
    auto reader = std::move(reader_or.value());
    std::string request;
    while (request.find("\r\n\r\n") == std::string::npos)
    {
      auto chunk = co_await reader;
      if (!chunk)
        co_return;
      request.append(chunk.value().chars(), chunk.value().size());
    }
    const std::size_t step = (resp.size() + n - 1) / n;
    for (std::size_t off = 0; off < resp.size(); off += step)
    {
      auto w = co_await vio::write_tcp(conn, reinterpret_cast<const uint8_t *>(resp.data() + off), std::min(step, resp.size() - off));
      if (!w)
        co_return; // the client may abort mid-body
    }
  }(std::move(server_and_port->first), std::move(response), pieces);

  co_await [](vio::event_loop_t &el, int p, std::size_t fail_at, stream_result_t &res) -> vio::task_t<void>
  {
    vio::http::request_t req;
    req.url = "http://127.0.0.1:" + std::to_string(p) + "/big";
    req.allow_plaintext = true;
    req.on_body_start = [&res](const vio::http::response_t &head, long long length) -> std::expected<void, vio::error_t> {
      CHECK(head.status / 100 == 2);
      ++res.starts;
      res.announced = length;
      return {};
    };
    req.on_body = [&res, fail_at](std::string_view data) -> std::expected<void, vio::error_t> {
      res.streamed.append(data);
      ++res.pieces;
      if (fail_at > 0 && res.streamed.size() >= fail_at)
        return std::unexpected(vio::error_t{.code = -1, .msg = "sink full"});
      return {};
    };
    res.response = co_await vio::http::fetch_once(el, req);
  }(event_loop, port, fail_after, out);

  co_await std::move(server_task);
}

stream_result_t run_streaming(std::string response, std::size_t pieces, std::size_t fail_after = 0)
{
  vio::event_loop_t event_loop;
  stream_result_t result;
  event_loop.run_in_loop(
    [&]
    {
      return [](vio::event_loop_t &el, std::string resp, std::size_t n, std::size_t fail, stream_result_t &res) -> vio::task_t<void>
      {
        co_await streaming_scenario(el, std::move(resp), n, fail, res);
        el.stop();
      }(event_loop, std::move(response), pieces, fail_after, result);
    });
  event_loop.run();
  return result;
}

std::string big_body(std::size_t n)
{
  std::string s(n, '\0');
  for (std::size_t i = 0; i < n; ++i)
    s[i] = static_cast<char>('a' + (i * 7) % 26);
  return s;
}
} // namespace

TEST_SUITE("http_client streaming body")
{
  TEST_CASE("Content-Length body goes to on_body, not response.body")
  {
    const std::string body = big_body(1 << 20);
    auto r = run_streaming("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body, 64);
    REQUIRE_EXPECTED(r.response);
    CHECK(r.response->status == 200);
    CHECK(r.response->body.empty());
    CHECK(r.starts == 1);
    CHECK(r.announced == static_cast<long long>(body.size()));
    CHECK(r.streamed == body);
    CHECK(r.pieces > 1);
  }

  TEST_CASE("chunked body is de-chunked into on_body")
  {
    const std::string body = big_body(300'000);
    std::string wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (std::size_t off = 0; off < body.size(); off += 4093)
    {
      const std::size_t n = std::min<std::size_t>(4093, body.size() - off);
      char size_line[32];
      std::snprintf(size_line, sizeof size_line, "%zx\r\n", n);
      wire.append(size_line).append(body, off, n).append("\r\n");
    }
    wire.append("0\r\n\r\n");
    auto r = run_streaming(std::move(wire), 97);
    REQUIRE_EXPECTED(r.response);
    CHECK(r.response->body.empty());
    CHECK(r.announced == -1);
    CHECK(r.streamed == body);
  }

  TEST_CASE("a non-2xx body is collected as usual")
  {
    auto r = run_streaming("HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found", 1);
    REQUIRE_EXPECTED(r.response);
    CHECK(r.response->status == 404);
    CHECK(r.response->body == "not found");
    CHECK(r.starts == 0);
    CHECK(r.streamed.empty());
  }

  TEST_CASE("an on_body error aborts the request with that error")
  {
    const std::string body = big_body(1 << 20);
    auto r = run_streaming("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body, 64, 1000);
    REQUIRE_FALSE(r.response.has_value());
    CHECK(r.response.error().msg == std::string("sink full"));
    CHECK(r.streamed.size() < body.size());
  }
}

// The ca_mem end-to-end cases connect fetch_once to a literal 127.0.0.1 (a single
// address, so no IPv4/IPv6 candidate failover) against a loopback TLS server whose
// leaf carries an IP SAN for 127.0.0.1 (verified by IP, so no DNS name is needed).
// The IP SAN needs x509v3.h, which collides with <wincrypt.h> on Windows, so the
// whole section is skipped there (the ACME client ships on Linux).
#ifndef _WIN32
namespace
{
// A CA plus a leaf whose subjectAltName is IP:127.0.0.1 (what fetch_once verifies
// against when the URL host is that literal address).
vio_test::cert_set_t make_ip_cert_set()
{
  EVP_PKEY *ca_key = vio_test::make_key();
  X509 *ca = X509_new();
  X509_set_version(ca, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(ca), 1);
  X509_gmtime_adj(X509_get_notBefore(ca), 0);
  X509_gmtime_adj(X509_get_notAfter(ca), 31536000L);
  X509_set_pubkey(ca, ca_key);
  auto *ca_name = X509_get_subject_name(ca);
  X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("vio loopback CA"), -1, -1, 0);
  X509_set_issuer_name(ca, ca_name);
  X509_sign(ca, ca_key, EVP_sha256());

  EVP_PKEY *leaf_key = vio_test::make_key();
  X509 *leaf = X509_new();
  X509_set_version(leaf, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(leaf), 2);
  X509_gmtime_adj(X509_get_notBefore(leaf), 0);
  X509_gmtime_adj(X509_get_notAfter(leaf), 31536000L);
  X509_set_pubkey(leaf, leaf_key);
  auto *leaf_name = X509_get_subject_name(leaf);
  X509_NAME_add_entry_by_txt(leaf_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("127.0.0.1"), -1, -1, 0);
  X509_set_issuer_name(leaf, ca_name);

  GENERAL_NAMES *sans = sk_GENERAL_NAME_new_null();
  GENERAL_NAME *gn = GENERAL_NAME_new();
  ASN1_OCTET_STRING *ip = a2i_IPADDRESS("127.0.0.1");
  GENERAL_NAME_set0_value(gn, GEN_IPADD, ip);
  sk_GENERAL_NAME_push(sans, gn);
  X509_add1_ext_i2d(leaf, NID_subject_alt_name, sans, 0, 0);
  GENERAL_NAMES_free(sans);

  X509_sign(leaf, ca_key, EVP_sha256());

  vio_test::cert_set_t out{.ca_cert = vio_test::pem_from_cert(ca), .cert = vio_test::pem_from_cert(leaf), .key = vio_test::pem_from_key(leaf_key)};
  X509_free(ca);
  EVP_PKEY_free(ca_key);
  X509_free(leaf);
  EVP_PKEY_free(leaf_key);
  return out;
}

// A loopback TLS/1.1 server presenting `certs`; replies 200 to one request then
// completes (destroying its client, which close_notifies → the client's read loop
// sees EOF). Tolerates a client that aborts the handshake (the untrusted-CA case),
// so both scenarios drive the same server.
vio::task_t<void> https_ca_scenario(vio::event_loop_t &event_loop, vio_test::cert_set_t certs, bool trust_ca, std::expected<vio::http::response_t, vio::error_t> &result_out, vio::http::request_t request = {},
                                    std::string *body_out = nullptr, bool answer = true)
{
  auto ep = vio_test::get_ephemeral_port(event_loop);
  REQUIRE_EXPECTED(ep);
  const int port = ep->second;

  auto server_task = [](vio::event_loop_t &el, vio::tcp_server_t s, std::vector<uint8_t> cert, std::vector<uint8_t> key, std::size_t body_size, std::string *body, bool reply) -> vio::task_t<void>
  {
    vio::ssl_config_t sc;
    sc.cert_mem = std::move(cert);
    sc.key_mem = std::move(key);
    auto server_or = vio::ssl_server_create(el, std::move(s), "127.0.0.1", sc);
    REQUIRE_EXPECTED(server_or);
    auto server = std::move(server_or.value());
    auto listen_result = co_await vio::ssl_server_listen(server, 10);
    REQUIRE_EXPECTED(listen_result);
    auto accepted = vio::ssl_server_accept(server);
    REQUIRE_EXPECTED(accepted);
    auto client = std::move(accepted.value());

    auto reader_or = vio::ssl_server_client_create_reader(client);
    REQUIRE_EXPECTED(reader_or);
    auto reader = std::move(reader_or.value());
    std::string request;
    bool have_request = false;
    while (request.find("\r\n\r\n") == std::string::npos)
    {
      auto chunk = co_await reader;
      if (!chunk)
        break;
      request.append(chunk.value().chars(), chunk.value().size());
      have_request = true;
    }
    if (!have_request)
      co_return; // client aborted the handshake (untrusted CA) — nothing to reply to
    const std::size_t head_size = request.find("\r\n\r\n") + 4;
    while (request.size() < head_size + body_size)
    {
      auto chunk = co_await reader;
      if (!chunk)
        co_return;
      request.append(chunk.value().chars(), chunk.value().size());
    }
    if (body)
      *body = request.substr(head_size);
    if (!reply)
    {
      while ((co_await reader).has_value())
      {
      }
      co_return;
    }
    std::string response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    auto write_result = co_await vio::ssl_server_client_write(client, std::as_bytes(std::span(response)));
    REQUIRE_EXPECTED(write_result);
  }(event_loop, std::move(ep->first), certs.cert, certs.key, request.body_view.size(), body_out, answer);

  co_await [](vio::event_loop_t &el, int p, std::vector<uint8_t> ca, bool trust, std::expected<vio::http::response_t, vio::error_t> &out, vio::http::request_t req) -> vio::task_t<void>
  {
    req.url = "https://127.0.0.1:" + std::to_string(p) + "/health";
    if (trust)
      req.ca_mem = std::move(ca);
    out = co_await vio::http::fetch_once(el, req);
  }(event_loop, port, certs.ca_cert, trust_ca, result_out, std::move(request));

  co_await std::move(server_task);
}
} // namespace

TEST_SUITE("http_client https ca_mem")
{
  // request_t::ca_mem makes fetch_once verify the peer against a private CA bundle
  // (the mechanism the ACME client uses to trust a Pebble/staging CA).
  TEST_CASE("ca_mem trust anchor lets fetch_once verify a private CA")
  {
    vio::event_loop_t event_loop;
    auto certs = make_ip_cert_set();
    std::expected<vio::http::response_t, vio::error_t> result = std::unexpected(vio::error_t{});

    event_loop.run_in_loop(
      [&]
      {
        return [](vio::event_loop_t &el, vio_test::cert_set_t c, std::expected<vio::http::response_t, vio::error_t> &out) -> vio::task_t<void>
        {
          co_await https_ca_scenario(el, std::move(c), true, out);
          el.stop();
        }(event_loop, certs, result);
      });
    event_loop.run();

    REQUIRE(result.has_value());
    CHECK(result->status == 200);
    CHECK(result->body == "hello");
  }

  TEST_CASE("a borrowed body goes out over TLS, and a server that never answers it is given up on")
  {
    const std::string body = big_body(9 * 1024 * 1024 + 1);
    for (bool answer : {true, false})
    {
      vio::event_loop_t event_loop;
      auto certs = make_ip_cert_set();
      std::expected<vio::http::response_t, vio::error_t> result = std::unexpected(vio::error_t{});
      std::string received;
      event_loop.run_in_loop(
        [&]
        {
          return [](vio::event_loop_t &el, vio_test::cert_set_t c, std::expected<vio::http::response_t, vio::error_t> &out, const std::string &sent, std::string &got, bool reply) -> vio::task_t<void>
          {
            vio::http::request_t request;
            request.method = "PUT";
            request.body_view = {reinterpret_cast<const uint8_t *>(sent.data()), sent.size()};
            request.idle_timeout = std::chrono::milliseconds(reply ? 10'000 : 1'000);
            co_await https_ca_scenario(el, std::move(c), true, out, std::move(request), &got, reply);
            el.stop();
          }(event_loop, certs, result, body, received, answer);
        });
      event_loop.run();
      CHECK((received == body));
      CHECK(result.has_value() == answer);
      if (!result.has_value())
        CHECK(result.error().code == vio::errc::timed_out);
    }
  }

  // Without ca_mem the private CA is untrusted, so verification fails (proving the
  // trust really comes from ca_mem and not a disabled check).
  TEST_CASE("without ca_mem the private CA is rejected")
  {
    vio::event_loop_t event_loop;
    auto certs = make_ip_cert_set();
    std::expected<vio::http::response_t, vio::error_t> result = vio::http::response_t{};

    event_loop.run_in_loop(
      [&]
      {
        return [](vio::event_loop_t &el, vio_test::cert_set_t c, std::expected<vio::http::response_t, vio::error_t> &out) -> vio::task_t<void>
        {
          co_await https_ca_scenario(el, std::move(c), false, out);
          el.stop();
        }(event_loop, certs, result);
      });
    event_loop.run();

    CHECK_FALSE(result.has_value());
  }
}
#endif // !_WIN32
