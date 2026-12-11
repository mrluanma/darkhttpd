// Fuzzer that runs darkhttpd in a background thread.
#include <arpa/inet.h>
#include <err.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <thread>

extern "C" int darkhttpd(int argc, const char** argv);
extern "C" volatile int running;

namespace {
int argc = 6;
const char* argv[] = {"./a.out", "tmp.fuzz", "--log", "/dev/null",
  "--port", "8080"};
std::thread* thr;
const char* host = "127.0.0.1";
int port = 8080;
struct sockaddr_in addrin;
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool inited = false;
  if (!inited) {
    thr = new std::thread([]() { darkhttpd(argc, argv); });

    // If PORT is set in the environment, use it as the port number.
    char* port_str = getenv("PORT");
    if (port_str) {
      port = atoi(port_str);
      argv[argc - 1] = port_str;
    }

    addrin.sin_family = AF_INET;
    addrin.sin_port = htons(port);
    if (inet_aton(host, &addrin.sin_addr) == 0) err(1, "inet_aton");
    while (!running) { std::this_thread::yield(); }
    inited = true;
  }

  char buf[4096];
  ssize_t rcvd, sent;

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == -1) err(1, "socket");

  // Close with RST instead of FIN: avoids the client-side TIME_WAIT that
  // would otherwise exhaust ephemeral ports over thousands of iterations.
  struct linger lin = {1, 0};
  if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &lin, sizeof(lin)) == -1)
    err(1, "setsockopt SO_LINGER");

  // Under sustained fuzzing the listen backlog can transiently fill up;
  // retry briefly before declaring failure. A persistently refused connect
  // still means the server died, so surface that.
  bool connected = false;
  for (int attempt = 0; attempt < 200; attempt++) {
    if (connect(fd, (const struct sockaddr*)&addrin,
               sizeof(struct sockaddr)) == 0) {
      connected = true;
      break;
    }
    if (errno == EISCONN) {
      connected = true;
      break;
    }
    if (errno != EINTR && errno != ECONNREFUSED && errno != ECONNRESET &&
        errno != EADDRINUSE && errno != EADDRNOTAVAIL) {
      err(1, "connect");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (!connected) {
    err(1, "connect: server not accepting after 200 attempts");
  }

  sent = send(fd, data, size, 0);
  if (sent != size) err(1, "send");

  send(fd, "\n\n\n", 3, 0);  // To finish the request so we can recv().

  rcvd = recv(fd, buf, sizeof(buf), 0);
  // if (rcvd == -1) err(1, "recv");
  close(fd);

  return 0;
}

/* vim:set ts=2 sw=2 sts=2 expandtab tw=78: */
