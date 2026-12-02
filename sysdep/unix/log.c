/*
 *	BIRD Library -- Logging Functions
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Logging
 *
 * The Logging module offers a simple set of functions for writing
 * messages to system logs and to the debug output. Message classes
 * used by this module are described in |birdlib.h| and also in the
 * user's manual.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <pthread.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

#include "nest/bird.h"
#include "nest/cli.h"
#include "conf/conf.h"
#include "lib/string.h"
#include "lib/lists.h"
#include "lib/socket.h"
#include "sysdep/unix/unix.h"

static int dbg_fd = -1;
static FILE *dbgf;
static list *current_log_list;
static char *log_time_format, *log_hostname;
static char *current_syslog_name; /* NULL -> syslog closed */


static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
static inline void log_lock(void) { pthread_mutex_lock(&log_mutex); }
static inline void log_unlock(void) { pthread_mutex_unlock(&log_mutex); }

static pthread_t main_thread;
static bool main_thread_ready;
void main_thread_init(void) { main_thread = pthread_self(); main_thread_ready = true; }
static int main_thread_self(void) { return !main_thread_ready || pthread_equal(pthread_self(), main_thread); }


#ifdef HAVE_SYSLOG_H
#include <sys/syslog.h>

static int syslog_priorities[L_MAX] = {
  LOG_DEBUG,
  LOG_DEBUG,
  LOG_DEBUG,
  LOG_INFO,
  LOG_ERR,
  LOG_WARNING,
  LOG_ERR,
  LOG_ERR,
  LOG_CRIT,
  LOG_CRIT
};
#endif

static char *class_names[L_MAX] = {
  "???",
  "DBG",
  "TRACE",
  "INFO",
  "RMT",
  "WARN",
  "ERR",
  "AUTH",
  "FATAL",
  "BUG"
};

#define LOG_QUEUE_SIZE (1024 * 1024)
#define LOG_QUEUE_RESERVE (64 * 1024)

struct log_sink {
  node n;
  FILE *file;
  char *filename, *backup, *syslog_name;
  off_t pos, limit;
  uint refs;
  bool owned;
  bool failed;
};

struct log_record {
  node n;
  struct log_sink *sink;
  size_t charge;
  int class;
  char text[];
};

static pthread_mutex_t writer_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t writer_wake = PTHREAD_COND_INITIALIZER;
static list STATIC_LIST_INIT(writer_records);
static list STATIC_LIST_INIT(writer_retired);
static size_t writer_bytes;
static uint writer_sinks;
static u64 writer_dropped;
static bool writer_started;
static struct log_sink debug_sink;

static void
log_sink_release(struct log_sink *s)
{
  if (!--s->refs)
  {
    add_tail(&writer_retired, &s->n);
    pthread_cond_signal(&writer_wake);
  }
}

static void
log_sink_retire(struct log_sink *s)
{
  pthread_mutex_lock(&writer_lock);
  log_sink_release(s);
  pthread_mutex_unlock(&writer_lock);
}

#ifdef HAVE_SYSLOG_H
static void
log_syslog_switch(const char *name)
{
  if (!bstrcmp(current_syslog_name, name))
    return;

  if (current_syslog_name)
  {
    closelog();
    xfree(current_syslog_name);
    current_syslog_name = NULL;
  }

  if (name)
  {
    current_syslog_name = xstrdup(name);
    openlog(current_syslog_name, LOG_CONS | LOG_NDELAY, LOG_DAEMON);
  }
}
#endif

static bool
log_write_record(struct log_record *r)
{
  struct log_sink *s = r->sink;

#ifdef HAVE_SYSLOG_H
  if (s->syslog_name)
  {
    log_syslog_switch(s->syslog_name);
    syslog(syslog_priorities[r->class], "%s", r->text);
    return true;
  }
#endif

  if (s->failed)
    return false;

  if (!s->file && s->filename)
    s->file = fopen(s->filename, "a");

  if (!s->file)
    return false;

  size_t len = strlen(r->text);
  if (s->limit)
  {
    if (s->pos < 0)
    {
      struct stat st;
      s->pos = (!fstat(fileno(s->file), &st) && S_ISREG(st.st_mode)) ? st.st_size : 0;
    }

    if (s->pos + (off_t) len > s->limit)
    {
      fclose(s->file);
      s->file = NULL;
      if ((rename(s->filename, s->backup) < 0) && (unlink(s->filename) < 0))
      {
        s->failed = true;
        return false;
      }
      s->file = fopen(s->filename, "a");
      if (!s->file)
        return false;
      s->pos = 0;
    }
    s->pos += len;
  }

  if (fwrite(r->text, 1, len, s->file) == len && !fflush(s->file))
    return true;

  clearerr(s->file);
  return false;
}

static void *
log_writer_main(void *unused UNUSED)
{
  pthread_mutex_lock(&writer_lock);
  for (;;)
  {
    if (!EMPTY_LIST(writer_retired))
    {
      struct log_sink *s = HEAD(writer_retired);
      rem_node(&s->n);
      pthread_mutex_unlock(&writer_lock);
      if (s->owned && s->file)
        fclose(s->file);
      xfree(s->filename);
      xfree(s->backup);
      xfree(s->syslog_name);
      xfree(s);
      pthread_mutex_lock(&writer_lock);
      writer_sinks--;
    }
    else if (!EMPTY_LIST(writer_records))
    {
      struct log_record *record = HEAD(writer_records);
      rem_node(&record->n);
      pthread_mutex_unlock(&writer_lock);
      bool written = log_write_record(record);
      pthread_mutex_lock(&writer_lock);
      writer_dropped += !written;
      writer_bytes -= record->charge;
      log_sink_release(record->sink);
      xfree(record);
    }
    else
      pthread_cond_wait(&writer_wake, &writer_lock);
  }

  return NULL;
}

void
log_writer_start(void)
{
  sigset_t all, previous;
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &previous);
  pthread_t thread;
  int error = pthread_create(&thread, NULL, log_writer_main, NULL);
  pthread_sigmask(SIG_SETMASK, &previous, NULL);
  if (error)
    die("Cannot start log writer: %M", error);

  debug_sink = (struct log_sink) { .file = dbgf, .refs = 1 };
  writer_started = true;
  pthread_detach(thread);
}

bool
log_writer_pending(void)
{
  pthread_mutex_lock(&writer_lock);
  bool pending = writer_bytes != 0;
  pthread_mutex_unlock(&writer_lock);
  return pending;
}

u64
log_writer_dropped(void)
{
  pthread_mutex_lock(&writer_lock);
  u64 dropped = writer_dropped;
  pthread_mutex_unlock(&writer_lock);
  return dropped;
}

static void
log_enqueue(struct log_sink *s, int class, const char *text)
{
  size_t limit = (class >= L_WARN[0]) ? LOG_QUEUE_SIZE : LOG_QUEUE_SIZE - LOG_QUEUE_RESERVE;
  size_t len = strlen(text) + 1;
  size_t charge = sizeof(struct log_record) + len;

  pthread_mutex_lock(&writer_lock);
  if (!s || writer_bytes + charge > limit)
    writer_dropped++;
  else
  {
    struct log_record *r = xmalloc(charge);
    *r = (struct log_record) { .sink = s, .charge = charge, .class = class };
    memcpy(r->text, text, len);
    s->refs++;
    writer_bytes += charge;
    add_tail(&writer_records, &r->n);
    pthread_cond_signal(&writer_wake);
  }
  pthread_mutex_unlock(&writer_lock);
}

static void
log_attach(struct log_config *l, const char *syslog_name)
{
  pthread_mutex_lock(&writer_lock);
  bool available = writer_sinks < 1024;
  if (available)
    writer_sinks++;
  else
    writer_dropped++;
  pthread_mutex_unlock(&writer_lock);
  if (!available)
    return;

  struct log_sink *s = xmalloc(sizeof(*s));
  *s = (struct log_sink) {
    .file = l->rf ? rf_take_file(l->rf) : l->fh,
    .owned = !!l->rf || !!l->filename,
    .filename = l->filename ? xstrdup(l->filename) : NULL,
    .backup = l->backup ? xstrdup(l->backup) : NULL,
    .syslog_name = syslog_name ? xstrdup(syslog_name) : NULL,
    .limit = l->limit,
    .pos = -1,
    .refs = 1,
  };
  l->rf = NULL;
  l->sink = s;
}

static void
log_open_udp(struct log_config *l, ip_addr addr)
{
  pool *p = config->pool;
  sock *sk = sk_new(p);
  sk->type = SK_UDP;
  sk->daddr = addr;
  sk->dport = l->port;
  sk->flags = SKF_CONNECT | SKF_THREAD;

  if (sk_open(sk) < 0)
  {
    log(L_WARN "Cannot open UDP log socket for %I:%u: %s%#m", addr, l->port, sk->err);
    goto done;
  }

  struct rfile *rf = rf_fdopen(p, sk->fd, "a");
  if (!rf)
  {
    log(L_WARN "Cannot open UDP log stream for %I:%u: %m", addr, l->port);
    goto done;
  }

  log_lock();
  l->rf = rf;
  l->fh = rf_file(rf);
  if (writer_started)
    log_attach(l, NULL);
  log_unlock();

  sk->fd = -1;
done:
  rfree(sk);
}

static void
log_hostname_resolved(void *data, ip_addr addr, const char *error)
{
  struct log_config *l = data;
  l->resolve_req = NULL;

  if (error)
    log(L_WARN "Cannot resolve UDP log hostname '%s': %s", l->host, error);
  else
    log_open_udp(l, addr);
}

static btime
log_real_time(void)
{
  if (main_thread_self())
    return current_real_time();

  struct timeloop clock = {};
  times_update_real_time(&clock);
  return clock.real_time;
}

/**
 * log_commit - commit a log message
 * @class: message class information (%L_DEBUG to %L_BUG, see |lib/birdlib.h|)
 * @buf: message to write
 *
 * This function writes a message prepared in the log buffer to the
 * log file (as specified in the configuration). The log buffer is
 * reset after that. The log message is a full line, log_commit()
 * terminates it.
 *
 * The message class is an integer, not a first char of a string like
 * in log(), so it should be written like *L_INFO.
 */
void
log_commit(int class, buffer *buf)
{
  struct log_config *l;

  if (buf->pos == buf->end)
    strcpy(buf->end - 100, " ... <too long>");

  log_lock();
  WALK_LIST(l, *current_log_list)
  {
    if (!(l->mask & (1 << class)) || (l->udp_flag && !l->fh))
      continue;

    if (!writer_started)
    {
      if (l->fh)
      {
        if (l->terminal_flag)
          fputs("bird: ", l->fh);
        fputs(buf->start, l->fh);
        fputc('\n', l->fh);
        fflush(l->fh);
      }
#ifdef HAVE_SYSLOG_H
      else
        syslog(syslog_priorities[class], "%s", buf->start);
#endif
      continue;
    }

    char line[LOG_BUFFER_SIZE + TM_DATETIME_BUFFER_SIZE + 256];
    if (l->udp_flag)
    {
#ifdef HAVE_SYSLOG_H
      int pri = LOG_DAEMON | syslog_priorities[class];
      char tbuf[TM_DATETIME_BUFFER_SIZE];
      const char *hostname = log_hostname ?: "<none>";
      if (!tm_format_real_time(tbuf, sizeof(tbuf), "%b %d %T.%6f", log_real_time()))
        strcpy(tbuf, "<error>");
      bsnprintf(line, sizeof(line), "<%d>%s %.100s %.80s: %s\n", pri, tbuf, hostname, bird_name, buf->start);
#else
      bsnprintf(line, sizeof(line), "%s\n", buf->start);
#endif
    }
    else if (l->terminal_flag)
      bsnprintf(line, sizeof(line), "bird: %s\n", buf->start);
    else if (l->filename || l->fh)
    {
      byte tbuf[TM_DATETIME_BUFFER_SIZE];
      const char *fmt = log_time_format ?: "%F %T.%3f";
      if (!tm_format_real_time(tbuf, sizeof(tbuf), fmt, log_real_time()))
        strcpy(tbuf, "<error>");
      bsnprintf(line, sizeof(line), "%s <%s> %s\n", tbuf, class_names[class], buf->start);
    }
    else
      bsnprintf(line, sizeof(line), "%s", buf->start);

    log_enqueue(l->sink, class, line);
  }
  log_unlock();

  /* cli_echo is not thread-safe, so call it just from the main thread */
  if (main_thread_self())
    cli_echo(class, buf->start);

  buf->pos = buf->start;
}

int buffer_vprint(buffer *buf, const char *fmt, va_list args);

void
vlog(int class, const char *msg, va_list args)
{
  buffer buf;
  LOG_BUFFER_INIT(buf);
  buffer_vprint(&buf, msg, args);
  log_commit(class, &buf);
}


/**
 * log - log a message
 * @msg: printf-like formatting string with message class information
 * prepended (%L_DEBUG to %L_BUG, see |lib/birdlib.h|)
 *
 * This function formats a message according to the format string @msg
 * and writes it to the corresponding log file (as specified in the
 * configuration). Please note that the message is automatically
 * formatted as a full line, no need to include |\n| inside.
 * It is essentially a sequence of log_reset(), logn() and log_commit().
 */
void
log_msg(const char *msg, ...)
{
  int class = 1;
  va_list args;

  va_start(args, msg);
  if (*msg >= 1 && *msg < L_MAX)
    class = *msg++;
  vlog(class, msg, args);
  va_end(args);
}

void
log_rl(struct tbf *f, const char *msg, ...)
{
  int class = 1;
  va_list args;

  /* Rate limiting is a bit tricky here as it also logs '...' during the first hit */
  if (tbf_limit(f) && (f->drop > 1))
    return;

  if (*msg >= 1 && *msg < L_MAX)
    class = *msg++;

  va_start(args, msg);
  vlog(class, (f->drop ? "..." : msg), args);
  va_end(args);
}

/**
 * bug - report an internal error
 * @msg: a printf-like error message
 *
 * This function logs an internal error and aborts execution
 * of the program.
 */
void
bug(const char *msg, ...)
{
  va_list args;

  va_start(args, msg);
  vlog(L_BUG[0], msg, args);
  va_end(args);
  abort();
}

/**
 * bug - report a fatal error
 * @msg: a printf-like error message
 *
 * This function logs a fatal error and aborts execution
 * of the program.
 */
void
die(const char *msg, ...)
{
  va_list args;

  va_start(args, msg);
  vlog(L_FATAL[0], msg, args);
  va_end(args);
  exit(1);
}

/**
 * debug - write to debug output
 * @msg: a printf-like message
 *
 * This function formats the message @msg and prints it out
 * to the debugging output. No newline character is appended.
 */
void
debug(const char *msg, ...)
{
#define MAX_DEBUG_BUFSIZE 16384
  va_list args;
  char buf[MAX_DEBUG_BUFSIZE];

  va_start(args, msg);
  if (dbgf)
    {
      if (bvsnprintf(buf, MAX_DEBUG_BUFSIZE, msg, args) < 0)
	bug("Extremely long debug output, split it.");

      if (writer_started)
        log_enqueue(&debug_sink, L_DEBUG[0], buf);
      else
        fputs(buf, dbgf);
    }
  va_end(args);
}

/**
 * debug_safe - async-safe write to debug output
 * @msg: a string message
 *
 * This function prints the message @msg to the debugging output in a
 * way that is async safe and can be used in signal handlers. No newline
 * character is appended.
 */
void
debug_safe(const char *msg)
{
  if (dbg_fd >= 0)
    write(dbg_fd, msg, strlen(msg));
}

static list *
default_log_list(int initial, const char **syslog_name)
{
  static list log_list;
  init_list(&log_list);
  *syslog_name = NULL;

#ifdef HAVE_SYSLOG_H
  if (!dbgf)
    {
      static struct log_config lc_syslog;
      lc_syslog = (struct log_config){
	.mask = ~0
      };

      add_tail(&log_list, &lc_syslog.n);
      *syslog_name = bird_name;
    }
#endif

  if (dbgf && (dbgf != stderr))
    {
      static struct log_config lc_debug;
      lc_debug = (struct log_config){
	.mask = ~0,
	.fh = dbgf
      };

      add_tail(&log_list, &lc_debug.n);
    }

  if (initial || (dbgf == stderr))
    {
      static struct log_config lc_stderr;
      lc_stderr = (struct log_config){
	.mask = ~0,
	.terminal_flag = 1,
	.fh = stderr
      };

      add_tail(&log_list, &lc_stderr.n);
    }

  return &log_list;
}

void
log_switch(int initial, list *logs, const char *new_syslog_name)
{
  struct log_config *l;

  log_lock();
  if (current_log_list)
    WALK_LIST(l, *current_log_list)
    {
      if (l->sink)
      {
        log_sink_retire(l->sink);
        l->sink = NULL;
        if (l->filename || l->udp_flag)
          l->fh = NULL;
      }

      rfree(l->resolve_req);
      l->resolve_req = NULL;
    }

  if (!logs || EMPTY_LIST(*logs))
    logs = default_log_list(initial, &new_syslog_name);

  if (writer_started)
    WALK_LIST(l, *logs)
    {
      if (!l->udp_flag || l->rf)
        log_attach(l, (l->filename || l->fh) ? NULL : new_syslog_name);
    }
#ifdef HAVE_SYSLOG_H
  else
    log_syslog_switch(new_syslog_name);
#endif

  xfree(log_time_format);
  xfree(log_hostname);
  log_time_format = config && config->tf_log.fmt1 ? xstrdup(config->tf_log.fmt1) : NULL;
  log_hostname = config && config->hostname ? xstrdup(config->hostname) : NULL;
  current_log_list = logs;
  log_unlock();

  WALK_LIST(l, *logs)
    if (l->udp_flag && !l->rf && !l->sink)
    {
      if (!l->host)
	log_open_udp(l, l->ip);
      else
      {
	l->resolve_req = resolve_hostname(config->pool, l->host, SK_UDP, log_hostname_resolved, l);
	if (!l->resolve_req)
	  log(L_WARN "Cannot start lookup for UDP log hostname '%s': %m", l->host);
      }
    }
}

void
log_init_debug(char *f)
{
  dbg_fd = -1;
  if (dbgf && dbgf != stderr)
    fclose(dbgf);

  if (!f)
    dbgf = NULL;
  else if (!*f)
    dbgf = stderr;
  else if (!(dbgf = fopen(f, "a")))
  {
    /* Cannot use die() nor log() here, logging is not yet initialized */
    fprintf(stderr, "bird: Unable to open debug file %s: %s\n", f, strerror(errno));
    exit(1);
  }

  if (dbgf)
  {
    setvbuf(dbgf, NULL, _IONBF, 0);
    dbg_fd = fileno(dbgf);
  }
}
