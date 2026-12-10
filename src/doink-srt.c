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

#define MAX_SESS 64
#define KEY_MAX 140

typedef struct {
  char key[KEY_MAX];
  char tag[11];
  SRTSOCKET sock;
  int gfd;
  SRTSOCKET fwd;
  int gen;
  int used;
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

static void write_count(void) {
  int n = 0;
  for (int i = 0; i < MAX_SESS; i++) if (sessions[i].used) n++;
  char tmp[] = "/run/doink-srt/sessions.tmp";
  FILE *f = fopen(tmp, "w");
  if (!f) return;
  fprintf(f, "%d\n", n); fclose(f);
  rename(tmp, "/run/doink-srt/sessions");
}

static int key_from_streamid(const char *sid, char *out, size_t n) {
  const char *k = NULL; size_t len = 0;
  if (!strncmp(sid, "publish:", 8)) { k = sid + 8; len = strlen(k); }
  else if (!strncmp(sid, "#!::", 4)) {
    for (const char *f = sid + 4; *f; ) {
      const char *e = strchr(f, ','); size_t fl = e ? (size_t)(e - f) : strlen(f);
      if (fl >= 2 && !strncmp(f, "m=", 2) && !(fl == 9 && !strncmp(f, "m=publish", 9))) return 0;
      if (fl > 2 && !strncmp(f, "r=", 2)) { k = f + 2; len = fl - 2; }
      f += fl; if (*f == ',') f++;
    }
    if (!k) return 0;
  } else if (!strncmp(sid, "read:", 5)) return 0;
  else { k = sid; len = strlen(k); }
  if (!len || len >= n) return 0;
  if (len < 35 || len > 131 || strncmp(k, "dk_", 3)) return 0;
  for (size_t i = 0; i < len; i++) { char c = k[i]; if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return 0; }
  memcpy(out, k, len); out[len] = 0; return 1;
}

static void end_session(sess_t *s, const char *why) {
  logf_("%s: %s", s->tag, why);
  if (s->sock != SRT_INVALID_SOCK) { srt_close(s->sock); s->sock = SRT_INVALID_SOCK; }
  if (s->gfd >= 0) { close(s->gfd); s->gfd = -1; }
  if (s->fwd != SRT_INVALID_SOCK) { srt_close(s->fwd); s->fwd = SRT_INVALID_SOCK; }
}

static int gateway_connect(const char *key) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
  strncpy(a.sun_path, gateway_path, sizeof a.sun_path - 1);
  int sz = 4 * 1024 * 1024; setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
  char line[KEY_MAX + 1]; int n = snprintf(line, sizeof line, "%s\n", key);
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

typedef struct { sess_t *s; int gen; SRTSOCKET sock; } thread_arg;

static void *session_thread(void *arg) {
  thread_arg a = *(thread_arg *)arg; free(arg);
  sess_t *s = a.s; int gen = a.gen; SRTSOCKET sock = a.sock;
  char buf[1500];
  static __thread char batch[65536];
  int batched = 0;
  struct timespec firstAt = {0};
  long dropped = 0, bytes = 0;
  int tmo = getenv("RCVTIMEO_MS") ? atoi(getenv("RCVTIMEO_MS")) : 250;
  srt_setsockflag(sock, SRTO_RCVTIMEO, &tmo, sizeof tmo);
  time_t checked = time(NULL), lastData = time(NULL);
  SRTSOCKET fwd = SRT_INVALID_SOCK;
  {
    char key[KEY_MAX];
    pthread_mutex_lock(&lock);
    int mine = s->used && s->gen == gen;
    if (mine) memcpy(key, s->key, sizeof key);
    pthread_mutex_unlock(&lock);
    if (!mine) return NULL;
    target_t r; int forwarded = forward_lookup(key, &r);
    int gfd = -1; const char *fail = NULL;
    if (forwarded) { fwd = forward_connect(&r); if (fwd == SRT_INVALID_SOCK) fail = "forward target unreachable, closing the publisher"; }
    else { gfd = gateway_connect(key); if (gfd < 0) fail = "gateway unreachable, closing the publisher"; }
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
        if (srt_bstats(sock, &st, 0) == 0) logf_("%s: stats recv %lld lost %d dropped %d belated %d", s->tag, (long long)st.pktRecvTotal, st.pktRcvLossTotal, st.pktRcvDropTotal, st.pktRcvBelated);
      }
      int gone = 0; const char *why = NULL;
      if (gfd >= 0) { struct pollfd pf = { gfd, POLLRDHUP, 0 }; if (poll(&pf, 1, 0) > 0 && (pf.revents & (POLLRDHUP | POLLHUP | POLLERR))) { gone = 1; why = "gateway ended the publish"; } }
      if (fwd != SRT_INVALID_SOCK && srt_getsockstate(fwd) != SRTS_CONNECTED) { gone = 1; why = "forward connection lost, closing the publisher"; }
      if (now - lastData > 30) { gone = 1; why = "no data for 30 s"; }
      if (gone) {
        pthread_mutex_lock(&lock);
        if (s->used && s->gen == gen) { end_session(s, why); s->used = 0; write_count(); }
        pthread_mutex_unlock(&lock);
        break;
      }
    }
    int n = srt_recvmsg(sock, buf, sizeof buf);
    if (batched) {
      struct timespec now2; clock_gettime(CLOCK_MONOTONIC, &now2);
      long waited = (now2.tv_sec - firstAt.tv_sec) * 1000 + (now2.tv_nsec - firstAt.tv_nsec) / 1000000;
      if (n == SRT_ERROR || n + batched > batch_max || waited >= 10) {
        int fail = 0;
        pthread_mutex_lock(&lock);
        if (s->used && s->gen == gen && s->gfd >= 0) {
          ssize_t w = write(s->gfd, batch, batched);
          if (w > 0) { memmove(batch, batch + w, batched - w); batched -= w; if (!batched) firstAt.tv_sec = 0; else clock_gettime(CLOCK_MONOTONIC, &firstAt); }
          else if (w < 0 && errno != EAGAIN) { end_session(s, "gateway ended the publish"); s->used = 0; write_count(); fail = 1; }
        } else fail = 1;
        pthread_mutex_unlock(&lock);
        if (fail) break;
      }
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
    if (fwd != SRT_INVALID_SOCK) { if (srt_sendmsg(fwd, buf, n, -1, 0) == SRT_ERROR) dropped++; }
    else {
      if (batched + n > (int)sizeof batch) { dropped++; continue; }
      if (!batched) clock_gettime(CLOCK_MONOTONIC, &firstAt);
      memcpy(batch + batched, buf, n); batched += n;
    }
  }
  return NULL;
}

static int listen_cb(void *opaq, SRTSOCKET ns, int hsversion, const struct sockaddr *peer, const char *streamid) {
  (void)opaq; (void)ns; (void)hsversion; (void)peer;
  char key[KEY_MAX];
  if (!streamid || !key_from_streamid(streamid, key, sizeof key)) { logf_("rejecting a streamid that names no publish key"); return -1; }
  return 0;
}

static void on_accept(SRTSOCKET ns, const struct sockaddr_in *peer) {
  char sid[512]; int len = sizeof sid;
  if (srt_getsockflag(ns, SRTO_STREAMID, sid, &len) == SRT_ERROR) { srt_close(ns); return; }
  sid[len < (int)sizeof sid ? len : (int)sizeof sid - 1] = 0;
  char key[KEY_MAX];
  if (!key_from_streamid(sid, key, sizeof key)) { srt_close(ns); return; }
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
  logf_("%s: publisher %s connected", tag, ip);
  write_count();
  pthread_t th;
  thread_arg *ta = malloc(sizeof *ta);
  if (ta) { ta->s = s; ta->gen = s->gen; ta->sock = s->sock; }
  if (ta && pthread_create(&th, NULL, session_thread, ta) == 0) pthread_detach(th);
  else { free(ta); end_session(s, "thread"); s->used = 0; }
  pthread_mutex_unlock(&lock);
}

static void on_signal(int sig) { (void)sig; stopping = 1; }

int main(int argc, char **argv) {
  const char *listen_addr = getenv("LISTEN") ? getenv("LISTEN") : ":8890";
  if (getenv("GATEWAY") && *getenv("GATEWAY")) gateway_path = getenv("GATEWAY");
  if (getenv("BATCH")) batch_max = atoi(getenv("BATCH"));
  if (batch_max > 65536) batch_max = 65536;
  if (getenv("STATS_EVERY")) stats_every = atoi(getenv("STATS_EVERY"));
  if (getenv("FORWARD_LATENCY_MS")) fwd_latency = atoi(getenv("FORWARD_LATENCY_MS"));
  for (int i = 1; i < argc - 1; i++) if (!strcmp(argv[i], "--listen")) listen_addr = argv[++i];
  const char *colon = strrchr(listen_addr, ':');
  int port = colon ? atoi(colon + 1) : atoi(listen_addr);
  char host[64] = "0.0.0.0";
  if (colon && colon != listen_addr) { size_t hl = (size_t)(colon - listen_addr); if (hl >= sizeof host) hl = sizeof host - 1; memcpy(host, listen_addr, hl); host[hl] = 0; }
  signal(SIGINT, on_signal); signal(SIGTERM, on_signal); signal(SIGPIPE, SIG_IGN);
  for (int i = 0; i < MAX_SESS; i++) { sessions[i].sock = SRT_INVALID_SOCK; sessions[i].gfd = -1; sessions[i].fwd = SRT_INVALID_SOCK; }
  srt_startup();
  srt_setloglevel(LOG_ERR);
  SRTSOCKET ls = srt_create_socket();
  if (ls == SRT_INVALID_SOCK) { logf_("socket: %s", srt_getlasterror_str()); return 1; }
  int yes = 1; srt_setsockflag(ls, SRTO_REUSEADDR, &yes, sizeof yes);
  int rcvbuf = 16 * 1024 * 1024; srt_setsockflag(ls, SRTO_RCVBUF, &rcvbuf, sizeof rcvbuf);
  int urcv = 16 * 1024 * 1024; srt_setsockflag(ls, SRTO_UDP_RCVBUF, &urcv, sizeof urcv);
  if (getenv("TSBPD")) { int t = atoi(getenv("TSBPD")); srt_setsockflag(ls, SRTO_TSBPDMODE, &t, sizeof t); }
  struct sockaddr_in sa; memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, host, &sa.sin_addr);
  if (srt_bind(ls, (struct sockaddr *)&sa, sizeof sa) == SRT_ERROR) { logf_("bind %s: %s", listen_addr, srt_getlasterror_str()); return 1; }
  srt_listen_callback(ls, listen_cb, NULL);
  if (srt_listen(ls, 16) == SRT_ERROR) { logf_("listen: %s", srt_getlasterror_str()); return 1; }
  logf_("listening on %s:%d, gateway %s", host, port, gateway_path);
  write_count();
  int nb = 0; srt_setsockflag(ls, SRTO_RCVSYN, &nb, sizeof nb);
  int eid = srt_epoll_create(); int ev = SRT_EPOLL_IN | SRT_EPOLL_ERR; srt_epoll_add_usock(eid, ls, &ev);
  while (!stopping) {
    SRTSOCKET rd[4]; int rn = 4;
    if (srt_epoll_wait(eid, rd, &rn, NULL, NULL, 500, NULL, NULL, NULL, NULL) <= 0) continue;
    struct sockaddr_in peer; int plen = sizeof peer;
    SRTSOCKET ns = srt_accept(ls, (struct sockaddr *)&peer, &plen);
    if (ns == SRT_INVALID_SOCK) { if (srt_getlasterror(NULL) == SRT_EASYNCRCV) continue; logf_("accept: %s", srt_getlasterror_str()); usleep(200000); continue; }
    int yes2 = 1; srt_setsockflag(ns, SRTO_RCVSYN, &yes2, sizeof yes2);
    on_accept(ns, &peer);
  }
  srt_epoll_release(eid);
  pthread_mutex_lock(&lock);
  for (int i = 0; i < MAX_SESS; i++) if (sessions[i].used) { end_session(&sessions[i], "shutdown"); sessions[i].used = 0; }
  pthread_mutex_unlock(&lock);
  srt_close(ls);
  unlink("/run/doink-srt/sessions");
  return 0;
}
