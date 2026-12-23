#define _GNU_SOURCE
#include <srt/srt.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>

#include "doink/key.h"
#include "doink/srt_server.h"

#define MAX_SESS 64
#define KEY_MAX DOINK_KEY_MAX

typedef struct {
  char key[KEY_MAX];
  char tag[11];
  SRTSOCKET sock;
  int gfd;
  SRTSOCKET fwd;
  int gen;
  int used;
  unsigned peer;
} sess_t;

static sess_t sessions[MAX_SESS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const char *gateway_path = "/run/doink-srt/gateway.sock";
static int batch_max = 65536;
static int gen_counter = 0;
static int stats_every = 0;
static int fwd_latency = 300;
static volatile int stopping = 0;

static void logf_(const char *fmt, ...) {
  char ts[32]; time_t t = time(NULL); struct tm tm; localtime_r(&t, &tm);
  strftime(ts, sizeof ts, "%H:%M:%S", &tm);
  fprintf(stderr, "%s doink-srt: ", ts);
  va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
  fputc('\n', stderr);
}

static void tag_of(const char *key, char *out) {
  unsigned long long h = 1469598103934665603ULL;
  for (const char *p = key; *p; p++) { h ^= (unsigned char)*p; h *= 1099511628211ULL; }
  snprintf(out, 11, "%010llx", h & 0xffffffffffULL);
}

#define REFUSED_MAX 256
#define REFUSED_SECS 600

static struct { unsigned long long h; time_t until; } refused[REFUSED_MAX];
static pthread_mutex_t refused_lock = PTHREAD_MUTEX_INITIALIZER;

static unsigned long long key_hash(const char *key) {
  unsigned long long h = 1469598103934665603ULL;
  for (const char *p = key; *p; p++) { h ^= (unsigned char)*p; h *= 1099511628211ULL; }
  return h;
}

static void refused_add(const char *key) {
  unsigned long long h = key_hash(key);
  time_t now = time(NULL);
  pthread_mutex_lock(&refused_lock);
  int slot = 0;
  for (int i = 0; i < REFUSED_MAX; i++) {
    if (refused[i].h == h || refused[i].until <= now) { slot = i; break; }
    if (refused[i].until < refused[slot].until) slot = i;
  }
  refused[slot].h = h; refused[slot].until = now + REFUSED_SECS;
  pthread_mutex_unlock(&refused_lock);
}

static int refused_has(const char *key) {
  unsigned long long h = key_hash(key);
  time_t now = time(NULL);
  int hit = 0;
  pthread_mutex_lock(&refused_lock);
  for (int i = 0; i < REFUSED_MAX && !hit; i++) hit = refused[i].h == h && refused[i].until > now;
  pthread_mutex_unlock(&refused_lock);
  return hit;
}

static int gateway_refused(int gfd) {
  char ans[16] = {0};
  return gfd >= 0 && recv(gfd, ans, sizeof ans - 1, MSG_DONTWAIT) > 0 && !strncmp(ans, "refused", 7);
}

static void write_count(void) {
  int n = 0;
  for (int i = 0; i < MAX_SESS; i++) if (sessions[i].used) n++;
  char tmp[] = "/run/doink-srt/sessions.tmp";
  FILE *f = fopen(tmp, "w");
  if (!f) return;
  fprintf(f, "%d\n", n); fclose(f);
  rename(tmp, "/run/doink-srt/sessions");
}

static void end_session(sess_t *s, const char *why) {
  logf_("%s: %s", s->tag, why);
  if (s->sock != SRT_INVALID_SOCK) { srt_close(s->sock); s->sock = SRT_INVALID_SOCK; }
  if (s->gfd >= 0) { close(s->gfd); s->gfd = -1; }
  if (s->fwd != SRT_INVALID_SOCK) { srt_close(s->fwd); s->fwd = SRT_INVALID_SOCK; }
}

// EARLY=1: what an encoder sent goes to the gateway as soon as it is whole, not after SRT's latency (srt_rcv_early). The
// gateway then has to hold it for as long as a lost packet may take, so it is told how long that is, and what the encoder
// itself asked for: where that is less than LATENCY_FLOOR_MS the two differ.
static int early = 0, latency_floor = 0;

static int gateway_line(const char *key, SRTSOCKET sock, char *out, size_t size) {
  int agreed = 0, own = 0, len = sizeof agreed;
  if (!early || srt_getsockflag(sock, SRTO_RCVLATENCY, &agreed, &len) == SRT_ERROR || agreed <= 0) return snprintf(out, size, "%s\n", key);
  len = sizeof own;
  if (agreed > latency_floor || srt_getsockflag(sock, SRTO_PEERLATENCY, &own, &len) == SRT_ERROR || own <= 0 || own > agreed) own = agreed;
  return snprintf(out, size, "%s %d %d\n", key, agreed, own);
}

static int gateway_connect(const char *key, SRTSOCKET sock) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
  strncpy(a.sun_path, gateway_path, sizeof a.sun_path - 1);
  int sz = 4 * 1024 * 1024; setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
  char line[KEY_MAX + 32]; int n = gateway_line(key, sock, line, sizeof line);
  if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0 || write(fd, line, n) != n) { close(fd); return -1; }
  fcntl(fd, F_SETFL, O_NONBLOCK);
  return fd;
}

typedef struct { char ip[64]; int port; char key[KEY_MAX]; } target_t;

static int forward_lookup(const char *key, target_t *r) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
  strncpy(a.sun_path, gateway_path, sizeof a.sun_path - 1);
  char line[KEY_MAX + 2]; int n = snprintf(line, sizeof line, "?%s\n", key);
  char ans[400]; int got = 0;
  if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0 && write(fd, line, n) == n) {
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    while (got < (int)sizeof ans - 1 && !memchr(ans, '\n', got)) {
      struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
      long left = 4000 - ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000);
      struct pollfd pf = { fd, POLLIN, 0 };
      if (left <= 0 || poll(&pf, 1, (int)left) <= 0) break;
      ssize_t k = read(fd, ans + got, sizeof ans - 1 - got);
      if (k <= 0) break;
      got += k;
    }
  }
  close(fd);
  ans[got] = 0;
  char ip[64], fkey[KEY_MAX]; int port = 0;
  if (sscanf(ans, "forward %63s %d %139s", ip, &port, fkey) != 3 || port < 1 || port > 65535) return 0;
  struct in_addr probe;
  if (inet_pton(AF_INET, ip, &probe) != 1) return 0;
  memcpy(r->ip, ip, sizeof r->ip); r->port = port; memcpy(r->key, fkey, sizeof r->key);
  return 1;
}

static SRTSOCKET forward_connect(const target_t *r) {
  SRTSOCKET f = srt_create_socket();
  if (f == SRT_INVALID_SOCK) return f;
  char sid[KEY_MAX + 16]; int sl = snprintf(sid, sizeof sid, "publish:%s", r->key);
  srt_setsockflag(f, SRTO_STREAMID, sid, sl);
  srt_setsockflag(f, SRTO_LATENCY, &fwd_latency, sizeof fwd_latency);
  int tmo = 3000; srt_setsockflag(f, SRTO_CONNTIMEO, &tmo, sizeof tmo);
  struct sockaddr_in sa; memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)r->port);
  inet_pton(AF_INET, r->ip, &sa.sin_addr);
  if (srt_connect(f, (struct sockaddr *)&sa, sizeof sa) == SRT_ERROR) { srt_close(f); return SRT_INVALID_SOCK; }
  int no = 0; srt_setsockflag(f, SRTO_SNDSYN, &no, sizeof no);
  return f;
}

// Hands the gateway what it will take of the batch; what it will not stays. -1: the session is over.
static int flush_batch(sess_t *s, int gen, const char *key, char *batch, int *batched, struct timespec *since) {
  int over = 0;
  pthread_mutex_lock(&lock);
  if (s->used && s->gen == gen && s->gfd >= 0) {
    ssize_t w = write(s->gfd, batch, *batched);
    if (w > 0) { memmove(batch, batch + w, *batched - w); *batched -= w; if (!*batched) since->tv_sec = 0; else clock_gettime(CLOCK_MONOTONIC, since); }
    else if (w < 0 && errno != EAGAIN) {
      int no = gateway_refused(s->gfd);
      if (no) refused_add(key);
      end_session(s, no ? "gateway refused the key" : "gateway ended the publish"); s->used = 0; write_count(); over = 1;
    }
  } else over = 1;
  pthread_mutex_unlock(&lock);
  return over ? -1 : 0;
}

typedef struct { sess_t *s; int gen; SRTSOCKET sock; } thread_arg;

// Loss: a gap in the SRT sequence (a packet given up on) or a payload dropped here puts one marker TS packet in front of
// the next payload to the gateway: PID 0x1FFF, payload "DKLOSS" + u32 BE, the most TS packets that can be missing. Only
// while every payload has been whole TS packets; never on the forward to a channel's own box.
static void loss_marker(char *p, long packets) {
  memset(p, 0xff, 188);
  p[0] = 0x47; p[1] = 0x1f; p[2] = (char)0xff; p[3] = 0x10;
  memcpy(p + 4, "DKLOSS", 6);
  unsigned long n = packets > 0xffffffffL ? 0xffffffffUL : (unsigned long)packets;
  p[10] = (char)(n >> 24); p[11] = (char)(n >> 16); p[12] = (char)(n >> 8); p[13] = (char)n;
}
static void *session_thread(void *arg) {
  thread_arg a = *(thread_arg *)arg; free(arg);
  sess_t *s = a.s; int gen = a.gen; SRTSOCKET sock = a.sock;
  char buf[1500];
  static __thread char batch[65536];
  int batched = 0;
  struct timespec firstAt = {0};
  long dropped = 0, bytes = 0, gaps = 0, gapPackets = 0, pendingLoss = 0;
  int32_t lastSeq = -1; int whole = 1, maxPackets = 0;
  int tmo = getenv("RCVTIMEO_MS") ? atoi(getenv("RCVTIMEO_MS")) : 250;
  srt_setsockflag(sock, SRTO_RCVTIMEO, &tmo, sizeof tmo);
  time_t checked = time(NULL), lastData = time(NULL);
  SRTSOCKET fwd = SRT_INVALID_SOCK;
  char mykey[KEY_MAX] = {0};
  {
    char key[KEY_MAX];
    pthread_mutex_lock(&lock);
    int mine = s->used && s->gen == gen;
    if (mine) { memcpy(key, s->key, sizeof key); memcpy(mykey, s->key, sizeof mykey); }
    pthread_mutex_unlock(&lock);
    if (!mine) return NULL;
    target_t r; int forwarded = forward_lookup(key, &r);
    int gfd = -1; const char *fail = NULL;
    if (forwarded) { fwd = forward_connect(&r); if (fwd == SRT_INVALID_SOCK) fail = "forward target unreachable, closing the publisher"; }
    else { gfd = gateway_connect(key, sock); if (gfd < 0) fail = "gateway unreachable, closing the publisher"; }
    pthread_mutex_lock(&lock);
    mine = s->used && s->gen == gen;
    if (mine && fail) { end_session(s, fail); s->used = 0; write_count(); }
    else if (mine) { s->gfd = gfd; s->fwd = fwd; logf_("%s: %s", s->tag, forwarded ? "forwarding" : "gateway"); }
    pthread_mutex_unlock(&lock);
    if (!mine) { if (gfd >= 0) close(gfd); if (fwd != SRT_INVALID_SOCK) srt_close(fwd); }
    if (!mine || fail) return NULL;
  }
  for (;;) {
    pthread_mutex_lock(&lock);
    int alive = s->used && s->gen == gen && s->sock == sock;
    int gfd = s->gfd;
    pthread_mutex_unlock(&lock);
    if (!alive) break;
    time_t now = time(NULL);
    if (now != checked) {
      checked = now;
      if (stats_every && now % stats_every == 0) {
        SRT_TRACEBSTATS st;
        if (srt_bstats(sock, &st, 0) == 0) logf_("%s: stats recv %lld lost %d dropped %d belated %d latency %d gaps %ld gap-packets %ld own-drops %ld whole %d", s->tag, (long long)st.pktRecvTotal, st.pktRcvLossTotal, st.pktRcvDropTotal, st.pktRcvBelated, st.msRcvTsbPdDelay, gaps, gapPackets, dropped, whole);
      }
      int gone = 0; const char *why = NULL;
      if (gfd >= 0) {
        struct pollfd pf = { gfd, POLLIN | POLLRDHUP, 0 };
        if (poll(&pf, 1, 0) > 0) {
          if ((pf.revents & POLLIN) && gateway_refused(gfd)) {
            refused_add(mykey); gone = 1; why = "gateway refused the key";
          } else if (pf.revents & (POLLRDHUP | POLLHUP | POLLERR)) { gone = 1; why = "gateway ended the publish"; }
        }
      }
      if (fwd != SRT_INVALID_SOCK && srt_getsockstate(fwd) != SRTS_CONNECTED) { gone = 1; why = "forward connection lost, closing the publisher"; }
      if (now - lastData > 30) { gone = 1; why = "no data for 30 s"; }
      if (gone) {
        pthread_mutex_lock(&lock);
        if (s->used && s->gen == gen) { end_session(s, why); s->used = 0; write_count(); }
        pthread_mutex_unlock(&lock);
        break;
      }
    }
    // The gateway is behind, or was handed seconds of a stream at once: what comes next stays in SRT's own buffer meanwhile.
    if (gfd >= 0 && batched + 188 + (int)sizeof buf > (int)sizeof batch) {
      struct pollfd pf = { gfd, POLLOUT, 0 };
      poll(&pf, 1, 100);
      if (flush_batch(s, gen, mykey, batch, &batched, &firstAt) < 0) break;
      if (batched + 188 + (int)sizeof buf > (int)sizeof batch) continue;
    }
    SRT_MSGCTRL mc = srt_msgctrl_default;
    int n = srt_recvmsg2(sock, buf, sizeof buf, &mc);
    if (batched) {
      struct timespec now2; clock_gettime(CLOCK_MONOTONIC, &now2);
      long waited = (now2.tv_sec - firstAt.tv_sec) * 1000 + (now2.tv_nsec - firstAt.tv_nsec) / 1000000;
      if ((n == SRT_ERROR || n + batched > batch_max || waited >= 10) && flush_batch(s, gen, mykey, batch, &batched, &firstAt) < 0) break;
    }
    if (n == SRT_ERROR) {
      int e = srt_getlasterror(NULL);
      if (e == SRT_EASYNCRCV || e == SRT_ETIMEOUT) continue;
      pthread_mutex_lock(&lock);
      if (s->used && s->gen == gen) {
        char why[96]; snprintf(why, sizeof why, "publisher gone (%s), %ld bytes, %ld dropped", srt_getlasterror_str(), bytes, dropped);
        end_session(s, why); s->used = 0; write_count();
      }
      pthread_mutex_unlock(&lock);
      break;
    }
    if (n <= 0) continue;
    bytes += n; lastData = time(NULL);
    if (n % 188) whole = 0; else if (n / 188 > maxPackets) maxPackets = n / 188;
    if (lastSeq >= 0) {
      int32_t gap = (mc.pktseq - lastSeq - 1) & 0x7fffffff;
      if (gap && gap < 0x40000000) { gaps++; gapPackets += gap; pendingLoss += (long)gap * maxPackets; }
    }
    lastSeq = mc.pktseq;
    if (fwd != SRT_INVALID_SOCK) { if (srt_sendmsg(fwd, buf, n, -1, 0) == SRT_ERROR) dropped++; }
    else {
      if (pendingLoss && whole && batched + 188 + n <= (int)sizeof batch) { loss_marker(batch + batched, pendingLoss); batched += 188; pendingLoss = 0; }
      if (batched + n > (int)sizeof batch) { dropped++; pendingLoss += n / 188; continue; }
      if (!batched) clock_gettime(CLOCK_MONOTONIC, &firstAt);
      memcpy(batch + batched, buf, n); batched += n;
    }
  }
  return NULL;
}

static int listen_cb(void *opaq, SRTSOCKET ns, int hsversion, const struct sockaddr *peer, const char *streamid) {
  (void)opaq; (void)hsversion; (void)peer;
  char key[KEY_MAX];
  if (!streamid || !doink_streamid_ok(streamid) || !doink_key_from_streamid(streamid, key, sizeof key) || refused_has(key)) { srt_setrejectreason(ns, 1403); return -1; }
  return 0;
}

static void on_accept(SRTSOCKET ns, const struct sockaddr_in *peer, int ext) {
  char sid[512]; int len = sizeof sid;
  if (srt_getsockflag(ns, SRTO_STREAMID, sid, &len) == SRT_ERROR) { srt_close(ns); return; }
  sid[len < (int)sizeof sid ? len : (int)sizeof sid - 1] = 0;
  char key[KEY_MAX];
  if (!doink_key_from_streamid(sid, key, sizeof key)) { srt_close(ns); return; }
  char ip[64]; inet_ntop(AF_INET, &peer->sin_addr, ip, sizeof ip);
  char tag[11]; tag_of(key, tag);
  pthread_mutex_lock(&lock);
  sess_t *s = NULL;
  for (int i = 0; i < MAX_SESS; i++) if (sessions[i].used && !strcmp(sessions[i].key, key)) { s = &sessions[i]; break; }
  if (s) { end_session(s, "replaced by a new connection"); s->used = 0; }
  else for (int i = 0; i < MAX_SESS; i++) if (!sessions[i].used) { s = &sessions[i]; break; }
  if (!s) { pthread_mutex_unlock(&lock); logf_("%s: no session slot", tag); srt_close(ns); return; }
  memset(s, 0, sizeof *s);
  strncpy(s->key, key, sizeof s->key - 1); memcpy(s->tag, tag, sizeof s->tag);
  s->sock = ns; s->gfd = -1; s->fwd = SRT_INVALID_SOCK; s->used = 1; s->gen = ++gen_counter;
  s->peer = ext ? (ntohl(peer->sin_addr.s_addr) & 0xffffu) << 16 | ntohs(peer->sin_port) : 0;
  logf_("%s: publisher %s connected", tag, ip);
  write_count();
  pthread_t th;
  thread_arg *ta = malloc(sizeof *ta);
  if (ta) { ta->s = s; ta->gen = s->gen; ta->sock = s->sock; }
  if (ta && pthread_create(&th, NULL, session_thread, ta) == 0) pthread_detach(th);
  else { free(ta); end_session(s, "thread"); s->used = 0; }
  pthread_mutex_unlock(&lock);
}

static const char *listen_addr = ":8890";
static int ext_fd = -1;
static SRTSOCKET listeners[2];
static int nlisteners = 0;
static int eid = -1;
static SRTSOCKET ext_listener = SRT_INVALID_SOCK;
static pthread_t runner;

static SRTSOCKET make_listener(const struct sockaddr_in *sa, int udp) {
  SRTSOCKET ls = srt_create_socket();
  if (ls == SRT_INVALID_SOCK) { logf_("socket: %s", srt_getlasterror_str()); return ls; }
  int yes = 1; srt_setsockflag(ls, SRTO_REUSEADDR, &yes, sizeof yes);
  int rcvbuf = 16 * 1024 * 1024; srt_setsockflag(ls, SRTO_RCVBUF, &rcvbuf, sizeof rcvbuf);
  if (udp < 0) { int urcv = 16 * 1024 * 1024; srt_setsockflag(ls, SRTO_UDP_RCVBUF, &urcv, sizeof urcv); }
  if (getenv("TSBPD")) { int t = atoi(getenv("TSBPD")); srt_setsockflag(ls, SRTO_TSBPDMODE, &t, sizeof t); }
  // A floor under the sender's latency: SRT uses the larger of the two sides, so a sender asking for more keeps its own.
  if (latency_floor > 0) srt_setsockflag(ls, SRTO_RCVLATENCY, &latency_floor, sizeof latency_floor);
  int r = udp >= 0 ? srt_bind_acquire(ls, udp) : srt_bind(ls, (const struct sockaddr *)sa, sizeof *sa);
  if (r == SRT_ERROR) { logf_("bind: %s", srt_getlasterror_str()); srt_close(ls); return SRT_INVALID_SOCK; }
  srt_listen_callback(ls, listen_cb, NULL);
  if (srt_listen(ls, 16) == SRT_ERROR) { logf_("listen: %s", srt_getlasterror_str()); srt_close(ls); return SRT_INVALID_SOCK; }
  int nb = 0; srt_setsockflag(ls, SRTO_RCVSYN, &nb, sizeof nb);
  return ls;
}

static int setup(void) {
  if (getenv("GATEWAY") && *getenv("GATEWAY")) gateway_path = getenv("GATEWAY");
  if (getenv("BATCH")) batch_max = atoi(getenv("BATCH"));
  if (batch_max > 65536) batch_max = 65536;
  if (getenv("STATS_EVERY")) stats_every = atoi(getenv("STATS_EVERY"));
  if (getenv("FORWARD_LATENCY_MS")) fwd_latency = atoi(getenv("FORWARD_LATENCY_MS"));
  if (getenv("KEY_SECRET_FILE") && *getenv("KEY_SECRET_FILE") && doink_key_load(getenv("KEY_SECRET_FILE")) != 0) { logf_("cannot read KEY_SECRET_FILE"); return -1; }
  for (int i = 0; i < MAX_SESS; i++) { sessions[i].sock = SRT_INVALID_SOCK; sessions[i].gfd = -1; sessions[i].fwd = SRT_INVALID_SOCK; }
  if (getenv("LATENCY_FLOOR_MS")) latency_floor = atoi(getenv("LATENCY_FLOOR_MS"));
  early = getenv("EARLY") && atoi(getenv("EARLY")) != 0;
  srt_startup();
  srt_setloglevel(LOG_ERR);
  srt_rcv_early(early);
  eid = srt_epoll_create();
  int ev = SRT_EPOLL_IN | SRT_EPOLL_ERR;
  if (listen_addr && *listen_addr) {
    const char *colon = strrchr(listen_addr, ':');
    int port = colon ? atoi(colon + 1) : atoi(listen_addr);
    char host[64] = "0.0.0.0";
    if (colon && colon != listen_addr) { size_t hl = (size_t)(colon - listen_addr); if (hl >= sizeof host) hl = sizeof host - 1; memcpy(host, listen_addr, hl); host[hl] = 0; }
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) { logf_("bad listen address %s", listen_addr); return -1; }
    SRTSOCKET ls = make_listener(&sa, -1);
    if (ls == SRT_INVALID_SOCK) return -1;
    listeners[nlisteners++] = ls;
    srt_epoll_add_usock(eid, ls, &ev);
    logf_("listening on %s:%d, gateway %s", host, port, gateway_path);
  }
  if (ext_fd >= 0) {
    SRTSOCKET ls = make_listener(NULL, ext_fd);
    if (ls == SRT_INVALID_SOCK) return -1;
    listeners[nlisteners++] = ls;
    ext_listener = ls;
    srt_epoll_add_usock(eid, ls, &ev);
    logf_("taking srtla groups in process, gateway %s", gateway_path);
  }
  write_count();
  return 0;
}

static void *serve(void *arg) {
  (void)arg;
  while (!stopping) {
    SRTSOCKET rd[4]; int rn = 4;
    if (srt_epoll_wait(eid, rd, &rn, NULL, NULL, 500, NULL, NULL, NULL, NULL) <= 0) continue;
    for (int i = 0; i < rn; i++) {
      struct sockaddr_in peer; int plen = sizeof peer;
      SRTSOCKET ns = srt_accept(rd[i], (struct sockaddr *)&peer, &plen);
      if (ns == SRT_INVALID_SOCK) { if (srt_getlasterror(NULL) == SRT_EASYNCRCV) continue; logf_("accept: %s", srt_getlasterror_str()); usleep(200000); continue; }
      int yes = 1; srt_setsockflag(ns, SRTO_RCVSYN, &yes, sizeof yes);
      on_accept(ns, &peer, rd[i] == ext_listener);
    }
  }
  srt_epoll_release(eid);
  pthread_mutex_lock(&lock);
  for (int i = 0; i < MAX_SESS; i++) if (sessions[i].used) { end_session(&sessions[i], "shutdown"); sessions[i].used = 0; }
  pthread_mutex_unlock(&lock);
  for (int i = 0; i < nlisteners; i++) srt_close(listeners[i]);
  unlink("/run/doink-srt/sessions");
  return NULL;
}

int doink_srt_start(const char *listen, int udp) {
  listen_addr = listen;
  ext_fd = udp;
  if (setup() != 0) return -1;
  return pthread_create(&runner, NULL, serve, NULL) == 0 ? 0 : -1;
}

int doink_srt_tag_for(unsigned peer, char *out) {
  int found = 0;
  pthread_mutex_lock(&lock);
  for (int i = 0; i < MAX_SESS && !found; i++)
    if (sessions[i].used && sessions[i].peer == peer) { memcpy(out, sessions[i].tag, sizeof sessions[i].tag); found = 1; }
  pthread_mutex_unlock(&lock);
  return found;
}

void doink_srt_stop(void) {
  stopping = 1;
  pthread_join(runner, NULL);
}

#ifdef DOINK_SRT_MAIN
static void on_signal(int sig) { (void)sig; stopping = 1; }

int main(int argc, char **argv) {
  if (getenv("LISTEN")) listen_addr = getenv("LISTEN");
  for (int i = 1; i < argc - 1; i++) if (!strcmp(argv[i], "--listen")) listen_addr = argv[++i];
  signal(SIGINT, on_signal); signal(SIGTERM, on_signal); signal(SIGPIPE, SIG_IGN);
  if (setup() != 0) return 1;
  serve(NULL);
  return 0;
}
#endif
