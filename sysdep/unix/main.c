/*
 *	BIRD Internet Routing Daemon -- Unix Entry Point
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#undef LOCAL_DEBUG

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <libgen.h>
#include <glob.h>
#include <poll.h>
#include <stdatomic.h>

#include "nest/bird.h"
#include "lib/lists.h"
#include "lib/resource.h"
#include "lib/socket.h"
#include "lib/event.h"
#include "lib/timer.h"
#include "lib/tlists.h"
#include "lib/string.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "nest/iface.h"
#include "nest/mpls.h"
#include "nest/cli.h"
#include "nest/locks.h"
#include "conf/conf.h"
#include "filter/filter.h"
#include "filter/data.h"

#include "unix.h"
#include "krt.h"

/*
 *	Debugging
 */

static void
async_dump_run(struct dump_request *dreq)
{
  static void (*const sections[])(struct dump_request *) = {
    resource_dump, sk_dump_all, if_dump_all, neigh_dump_all,
    rta_dump_all, rt_dump_all, protos_dump_all,
  };

  if (!dreq->phase && !dreq->cursor)
    RDUMP("ASYNC STATE DUMP\n");

  while (dreq->phase < ARRAY_SIZE(sections))
  {
    sections[dreq->phase](dreq);
    if (dreq->paused || dreq->error)
      return;
    dreq->phase++;

    if (dreq->phase < ARRAY_SIZE(sections) && dump_yield(dreq, current_time_now()))
      return;
  }
}

void
async_dump(void)
{
  dump_to_file("bird.dump", "async dump", async_dump_run);
}

/*
 *	Dropping privileges
 */

#ifdef CONFIG_RESTRICTED_PRIVILEGES
#include CONFIG_INCLUDE_SYSPRIV_H
#else

static inline void
drop_uid(uid_t uid UNUSED)
{
  die("Cannot change user on this platform");
}

#endif

static inline void
drop_gid(gid_t gid)
{
  if (setgid(gid) < 0)
    die("setgid: %m");

  if (setgroups(0, NULL) < 0)
    die("setgroups: %m");
}

/*
 *	Hostname
 */

char *
get_hostname(linpool *lp)
{
  struct utsname uts = {};

  if (uname(&uts) < 0)
      return NULL;

  return lp_strdup(lp, uts.nodename);
}

/*
 *	Reading the Configuration
 */

struct config_input {
  byte *data;
  size_t len;
};

#ifdef PATH_IPROUTE_DIR

static inline void
add_num_const(struct config *conf, char *name, int val, const char *file, const uint line)
{
  struct f_val *v = cfg_alloc(sizeof(struct f_val));
  *v = (struct f_val) { .type = T_INT, .val.i = val };
  struct symbol *sym = cf_get_symbol(conf, name);
  if (sym->class && cf_symbol_is_local(conf, sym))
    cf_error("Error reading value for %s from %s:%d: already defined", name, file, line);

  cf_define_symbol(conf, sym, SYM_CONSTANT | T_INT, val, v);
}

static const struct {
  const char *file, *prefix;
  uint max;
} iproute_tables[] = {
  { PATH_IPROUTE_DIR "/rt_protos", "ipp_", 255 },
  { PATH_IPROUTE_DIR "/rt_realms", "ipr_", 0xffffffff },
  { PATH_IPROUTE_DIR "/rt_scopes", "ips_", 255 },
  { PATH_IPROUTE_DIR "/rt_tables", "ipt_", 0xffffffff },
};
static const struct config_input *iproute_inputs;

/* The token handling follows rtnl_tab_initialize() from iproute2. */
static void
read_iproute_table(struct config *conf, uint table)
{
  char buf[512], namebuf[512];
  const char *file = iproute_tables[table].file;
  const char *prefix = iproute_tables[table].prefix;
  const struct config_input *input = iproute_inputs ? &iproute_inputs[table] : NULL;
  size_t pos = 0;
  FILE *fp = input ? NULL : fopen(file, "r");
  if (!fp && !input)
    return;

  strcpy(namebuf, prefix);
  char *name = namebuf + strlen(prefix);
  for (uint line = 1; ; line++)
  {
    if (input)
    {
      if (pos == input->len)
        break;
      size_t len = MIN(sizeof(buf) - 1, input->len - pos);
      const byte *end = memchr(input->data + pos, '\n', len);
      if (end)
        len = end - (input->data + pos) + 1;
      memcpy(buf, input->data + pos, len);
      buf[len] = 0;
      pos += len;
    }
    else if (!fgets(buf, sizeof(buf), fp))
      break;

    char *p = buf;
    while (*p == ' ' || *p == '\t')
      p++;
    if (*p == '#' || *p == '\n' || *p == 0)
      continue;

    uint val;
    if (sscanf(p, "0x%x %507s", &val, name) != 2 &&
        sscanf(p, "%u %507s", &val, name) != 2)
      continue;
    if (val > iproute_tables[table].max)
      continue;

    for (p = name; *p; p++)
      if ((*p < 'a' || *p > 'z') && (*p < 'A' || *p > 'Z') && (*p < '0' || *p > '9') && *p != '_')
        *p = '_';

    add_num_const(conf, namebuf, val, file, line);
  }

  if (fp)
    fclose(fp);
}

#endif // PATH_IPROUTE_DIR


static char *config_name = PATH_CONFIG_FILE;

static int
cf_read(byte *dest, uint len, int fd)
{
  int l = read(fd, dest, len);
  if (l < 0)
    cf_error("Read error");
  return l;
}

static void cli_preconfig(struct config *c);

void
sysdep_preconfig(struct config *c)
{
  init_list(&c->logfiles);

  c->latency_limit = UNIX_DEFAULT_LATENCY_LIMIT;
  c->watchdog_warning = UNIX_DEFAULT_WATCHDOG_WARNING;

#ifdef PATH_IPROUTE_DIR
  for (uint i = 0; i < ARRAY_SIZE(iproute_tables); i++)
    read_iproute_table(c, i);
#endif

  cli_preconfig(c);
}

static void cli_commit(struct config *new, struct config *old);

int
sysdep_commit(struct config *new, struct config *old)
{
  log_switch(0, &new->logfiles, new->syslog_name);
  cli_commit(new, old);
  return 0;
}

static int
unix_read_config(struct config **cp, const char *name)
{
  struct config *conf = config_alloc(name);
  int ret;

  *cp = conf;
  conf->file_fd = open(name, O_RDONLY);
  if (conf->file_fd < 0)
    return 0;
  cf_read_hook = cf_read;
  ret = config_parse(conf);
  close(conf->file_fd);
  return ret;
}

static struct config *
read_config(void)
{
  struct config *conf;

  if (!unix_read_config(&conf, config_name))
    {
      if (conf->err_msg)
	die("%s:%d:%d %s", conf->err_file_name, conf->err_lino, conf->err_chno, conf->err_msg);
      else
	die("Unable to open configuration file %s: %m", config_name);
    }

  return conf;
}

struct config_probe {
  node n;
  char *name;
  struct log_config *log;
  int fd;
  bool mrt;
#ifdef KRT_NEXTHOP_OBJECTS
  bool nexthop;
  struct krt_config kernel;
#endif
};

struct config_source_group {
  struct config_source_group *next;
  struct cf_source *files;
  char error[1024];
};

/* A job owns its buffers and descriptors until the worker returns, even
 * when the main loop has already cancelled and freed the load. */
struct config_job {
  struct io_job io;
  atomic_bool cancelled;
  char *name;
  bool wildcard;
  int error;
  const char *failed_probe;
  list probes;
  struct config_source_group *group;
  struct config_input input;
#ifdef PATH_IPROUTE_DIR
  struct config_input iproute[ARRAY_SIZE(iproute_tables)];
#endif
};

struct config_load {
  struct config_job *job;
  struct io_request *request;
  cli *client;
  struct config *prepared;
  struct cf_parse_context *parser;
  event *parse_event;
  timer *timer;
  btime deadline;
  struct cf_source root;
  struct config_source_group *includes;
  char *name;
#ifdef PATH_IPROUTE_DIR
  struct config_input iproute[ARRAY_SIZE(iproute_tables)];
#endif
  uint timeout;
  int type;
};

static struct config_load *pending_reconfiguration;

static int
config_job_status(struct config_job *job)
{
  if (atomic_load_explicit(&job->cancelled, memory_order_relaxed))
    return ECANCELED;
  if (current_time_now() >= job->io.deadline)
    return ETIMEDOUT;
  return 0;
}

static int
read_config_input(struct config_job *job, const char *path, struct config_input *input)
{
  int error = config_job_status(job);
  if (error)
    return error;

  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
    return errno;

  struct stat st;
  if (fstat(fd, &st) < 0)
  {
    error = errno;
    close(fd);
    return error;
  }

  bool fifo = S_ISFIFO(st.st_mode);
  bool fifo_connected = false;
  struct pollfd ready = { .fd = fd, .events = POLLIN };
  size_t size = 0;
  while (!(error = config_job_status(job)))
  {
    if (input->len == size)
    {
      if (size > SIZE_MAX / 2)
      {
        error = EFBIG;
        break;
      }

      size = size ? 2 * size : 32768;
      byte *buf = realloc(input->data, size);
      if (!buf)
      {
        error = ENOMEM;
        break;
      }
      input->data = buf;
    }

    ssize_t n = read(fd, input->data + input->len, MIN(size - input->len, 32768));
    if (n > 0)
    {
      input->len += n;
      fifo_connected = true;
    }
    else if (!n && (!fifo || fifo_connected))
      break;
    else if (fifo && (!n || errno == EAGAIN || errno == EWOULDBLOCK))
    {
      /* A nonblocking FIFO reports EOF while it is waiting for its first writer. */
      fifo_connected |= n < 0;
      if (poll(&ready, 1, 20) > 0)
        fifo_connected |= !!(ready.revents & POLLHUP);
    }
    else if (errno != EINTR)
    {
      error = errno;
      break;
    }
  }
  close(fd);
  return error;
}

static void
config_load_run(struct io_job *io)
{
  struct config_job *job = (void *) io;
  job->error = read_config_input(job, job->name, &job->input);

#ifdef PATH_IPROUTE_DIR
  if (!job->error)
    for (uint i = 0; i < ARRAY_SIZE(iproute_tables); i++)
    {
      struct config_input *input = &job->iproute[i];
      if (read_config_input(job, iproute_tables[i].file, input))
      {
        free(input->data);
        *input = (struct config_input) {};
      }
    }
#endif
}

static void
config_source_group_free(struct config_source_group *group)
{
  if (!group)
    return;

  while (group->files)
  {
    struct cf_source *file = group->files;
    group->files = file->next;
    free((void *) file->data);
    xfree(file);
  }
  xfree(group);
}

static bool
config_include_read(struct config_job *job, struct cf_source **tail, const char *name)
{
  struct config_source_group *group = job->group;
  if (job->wildcard)
  {
    struct stat st;
    if (stat(name, &st) < 0)
    {
      bsnprintf(group->error, sizeof(group->error),
                "Unable to stat included file %s: %m", name);
      return false;
    }
    if (S_ISDIR(st.st_mode))
      return true;
  }

  struct config_input input = {};
  int error = read_config_input(job, name, &input);
  if (error)
  {
    free(input.data);
    bsnprintf(group->error, sizeof(group->error),
              "Unable to read included file %s: %M", name, error);
    return false;
  }

  size_t name_size = strlen(name) + 1;
  struct cf_source *file = xmalloc(sizeof(*file) + name_size);
  char *file_name = (void *) (file + 1);
  memcpy(file_name, name, name_size);
  *file = (struct cf_source) { .name = file_name, .data = input.data, .len = input.len };
  *tail = file;
  return true;
}

static void
config_include_run(struct io_job *io)
{
  struct config_job *job = (void *) io;
  struct config_source_group *group = job->group;
  if (!job->wildcard)
  {
    config_include_read(job, &group->files, job->name);
    return;
  }

  glob_t matches = {};
  int result = glob(job->name, GLOB_ERR | GLOB_NOESCAPE, NULL, &matches);
  if (result && result != GLOB_NOMATCH)
    bsnprintf(group->error, sizeof(group->error), "Unable to match pattern %s: %M",
              job->name, result == GLOB_NOSPACE ? ENOMEM : errno);

  struct cf_source **tail = &group->files;
  for (size_t i = 0; i < matches.gl_pathc && !group->error[0]; i++)
  {
    if (config_job_status(job) || !config_include_read(job, tail, matches.gl_pathv[i]))
      break;
    if (*tail)
      tail = &(*tail)->next;
  }
  globfree(&matches);
}

static void
config_include_done(struct io_job *io, void *data)
{
  struct config_job *job = (void *) io;
  struct config_load *load = data;
  struct config_source_group *group = job->group;
  job->group = NULL;
  group->next = load->includes;
  load->includes = group;
  load->job = NULL;
  load->request = NULL;

  config_include_ready(load->parser, group->files, group->error[0] ? group->error : NULL);
  ev_schedule_work(load->parse_event);
}

static void
config_job_free(struct io_job *io)
{
  struct config_job *job = (void *) io;
  config_source_group_free(job->group);
  free(job->input.data);
#ifdef PATH_IPROUTE_DIR
  for (uint i = 0; i < ARRAY_SIZE(iproute_tables); i++)
    free(job->iproute[i].data);
#endif
  struct config_probe *probe;
  WALK_LIST_FIRST(probe, job->probes)
  {
    rem_node(&probe->n);
    if (probe->fd >= 0)
      close(probe->fd);
    xfree(probe->name);
    xfree(probe);
  }
  xfree(job->name);
  xfree(job);
}

static struct config_job *
config_job_new(const char *name, void (*run)(struct io_job *), void (*done)(struct io_job *, void *))
{
  struct config_job *job = xmalloc(sizeof(*job));
  *job = (struct config_job) {
    .io = { .run = run, .done = done, .free = config_job_free },
    .name = xstrdup(name),
  };
  atomic_init(&job->cancelled, false);
  init_list(&job->probes);
  return job;
}

static int
config_job_submit(struct config_load *load, struct config_job *job)
{
  job->io.deadline = load->deadline;
  load->request = io_submit_job(&root_pool, IO_QUEUE_CONFIG, &job->io, load);
  if (load->request)
  {
    load->job = job;
    return 0;
  }

  int error = errno;
  config_job_free(&job->io);
  return error;
}

static int
config_include_submit(struct config_load *load)
{
  bool wildcard;
  const char *pattern = config_include_path(load->parser, &wildcard);
  struct config_job *job = config_job_new(pattern, config_include_run, config_include_done);
  job->group = xmalloc(sizeof(*job->group));
  *job->group = (struct config_source_group) {};
  job->wildcard = wildcard;
  return config_job_submit(load, job);
}

static void
cmd_reconfig_msg(cli *c, int r)
{
  switch (r)
    {
    case CONF_DONE:	cli_printf(c,  3, "Reconfigured"); break;
    case CONF_PROGRESS: cli_printf(c,  4, "Reconfiguration in progress"); break;
    case CONF_QUEUED:	cli_printf(c,  5, "Reconfiguration already in progress, queueing new config"); break;
    case CONF_UNQUEUED:	cli_printf(c, 17, "Reconfiguration already in progress, removing queued config"); break;
    case CONF_CONFIRM:	cli_printf(c, 18, "Reconfiguration confirmed"); break;
    case CONF_SHUTDOWN:	cli_printf(c,  6, "Reconfiguration ignored, shutting down"); break;
    case CONF_NOTHING:	cli_printf(c, 19, "Nothing to do"); break;
    default:		break;
    }
}

/* Hack for scheduled undo notification */
cli *cmd_reconfig_stored_cli;

void
cmd_reconfig_undo_notify(void)
{
  if (cmd_reconfig_stored_cli)
    {
      cli *c = cmd_reconfig_stored_cli;
      cli_printf(c, CLI_ASYNC_CODE, "Config timeout expired, starting undo");
      cli_write_trigger(c);
    }
}

static int
config_preflight_open(struct config_job *job, const char *name)
{
  int error;
  while (!(error = config_job_status(job)))
  {
    int fd = open(name, O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_CLOEXEC, 0666);
    if (fd >= 0)
    {
      if (fcntl(fd, F_SETFL, O_APPEND) >= 0)
        return fd;

      error = errno;
      close(fd);
      break;
    }

    error = errno;
    struct stat st;
    if ((error != ENXIO) || (stat(name, &st) < 0) || !S_ISFIFO(st.st_mode))
      break;

    poll(NULL, 0, 20);
  }
  return -error;
}

static void
config_preflight_run(struct io_job *io)
{
  struct config_job *job = (void *) io;
  struct config_probe *probe;
  WALK_LIST(probe, job->probes)
  {
    if ((job->error = config_job_status(job)))
      return;

#ifdef KRT_NEXTHOP_OBJECTS
    if (probe->nexthop)
    {
      int err = krt_nh_check_config(&probe->kernel);
      if (!err)
        continue;
      job->error = -err;
    }
    else
#endif
    {
      int fd = config_preflight_open(job, probe->name);
      if (fd >= 0)
      {
        probe->fd = fd;
        continue;
      }
      job->error = -fd;
    }
    job->failed_probe = probe->name;
    return;
  }
}

static struct config_probe *
config_probe_add(struct config_job *job, const char *name)
{
  struct config_probe *probe = xmalloc(sizeof(*probe));
  *probe = (struct config_probe) { .name = xstrdup(name), .fd = -1 };
  add_tail(&job->probes, &probe->n);
  return probe;
}

static void config_preflight_done(struct io_job *io, void *data);

/* A zero return can mean either an empty preflight or a queued job. */
static int
config_preflight_start(struct config_load *load)
{
  struct config *conf = load->prepared;
  struct config_job *job = config_job_new(load->name, config_preflight_run, config_preflight_done);
  job->io.dispose_in_worker = true;

  struct log_config *l;
  WALK_LIST(l, conf->logfiles)
    if (l->filename)
      config_probe_add(job, l->filename)->log = l;

  if (conf->mrtdump_path)
    config_probe_add(job, conf->mrtdump_path)->mrt = true;

#ifdef KRT_NEXTHOP_OBJECTS
  struct proto_config *pc;
  WALK_LIST(pc, conf->protos)
    if (pc->protocol == &proto_unix_kernel)
    {
      struct krt_config *k = (void *) pc;
      if (k->sys.nh_first)
      {
        struct config_probe *probe = config_probe_add(job, pc->name);
        probe->nexthop = true;
        probe->kernel.sys = k->sys;
      }
    }
#endif

  if (EMPTY_LIST(job->probes))
  {
    config_job_free(&job->io);
    return 0;
  }

  return config_job_submit(load, job);
}

static void
config_preflight_adopt(struct config_job *job, struct config *conf)
{
  struct config_probe *probe;
  WALK_LIST(probe, job->probes)
  {
    if (probe->fd < 0)
      continue;
    struct rfile *f = rf_fdopen(conf->pool, probe->fd, "a");
    if (!f)
    {
      job->failed_probe = probe->name;
      job->error = errno;
      return;
    }
    if (probe->mrt)
      conf->mrtdump_file = probe->fd;
    else
    {
      probe->log->rf = f;
      probe->log->fh = rf_file(f);
    }
    probe->fd = -1;
  }
}

static void
config_load_release_parser(struct config_load *load)
{
  rfree(load->parse_event);
  load->parse_event = NULL;
  config_parse_release(load->parser);
  load->parser = NULL;

  while (load->includes)
  {
    struct config_source_group *group = load->includes;
    load->includes = group->next;
    config_source_group_free(group);
  }
  free((void *) load->root.data);
  load->root.data = NULL;
#ifdef PATH_IPROUTE_DIR
  for (uint i = 0; i < ARRAY_SIZE(iproute_tables); i++)
  {
    free(load->iproute[i].data);
    load->iproute[i].data = NULL;
  }
#endif
}

static void
config_load_finish(struct config_load *load, bool discard)
{
  cli *c = load->client;
  struct config *conf = load->prepared;

  if (pending_reconfiguration == load)
    pending_reconfiguration = NULL;
  if (load->job)
  {
    atomic_store_explicit(&load->job->cancelled, true, memory_order_relaxed);
    rfree(load->request);
  }
  rfree(load->timer);
  config_load_release_parser(load);

  if (c)
  {
    c->waiting = false;
    c->cleanup = NULL;
    c->rover = NULL;
  }

  if (!discard && load->type == RECONFIG_NONE)
  {
    if (c)
      cli_printf(c, 20, "Configuration OK");
    discard = true;
  }

  if (discard)
    config_free(conf);
  else
  {
    config_free_old();
    int r = config_commit(conf, load->type, load->timeout);
    if (c)
    {
      if (r >= 0 && load->timeout)
      {
        cmd_reconfig_stored_cli = c;
        cli_printf(c, -22, "Undo scheduled in %d s", load->timeout);
      }
      cmd_reconfig_msg(c, r);
    }
  }

  if (c)
    cli_write_trigger(c);

  xfree(load->name);
  xfree(load);
}

static void
config_load_error(struct config_load *load, const char *name, int error)
{
  if (load->client)
    cli_printf(load->client, 8002, "Unable to prepare %s: %M", name, error);
  else
    log(L_ERR "Unable to prepare %s: %M", name, error);
  config_load_finish(load, true);
}

static void
config_load_expired(timer *t)
{
  struct config_load *load = t->data;
  config_load_error(load, load->name, ETIMEDOUT);
}

static bool
config_load_check_deadline(struct config_load *load)
{
  if (current_time_now() < load->deadline)
    return true;
  config_load_expired(load->timer);
  return false;
}

static void
config_preflight_done(struct io_job *io, void *data)
{
  struct config_job *job = (void *) io;
  struct config_load *load = data;
  load->request = NULL;
  load->job = NULL;
  if (!config_load_check_deadline(load))
    return;

  if (!job->error)
    config_preflight_adopt(job, load->prepared);
  if (job->error)
    config_load_error(load, job->failed_probe ?: load->name, job->error);
  else
    config_load_finish(load, false);
}

static void
config_load_parse(void *data)
{
  struct config_load *load = data;
  struct config *conf = load->prepared;
  if (!config_load_check_deadline(load))
    return;

#ifdef PATH_IPROUTE_DIR
  iproute_inputs = load->iproute;
#endif
  enum cf_parse_result result = config_parse_step(load->parser);
#ifdef PATH_IPROUTE_DIR
  iproute_inputs = NULL;
#endif

  if (result == CF_PARSE_YIELD)
  {
    ev_schedule_work(load->parse_event);
    return;
  }

  if (result == CF_PARSE_INCLUDE)
  {
    int error = config_include_submit(load);
    if (error)
    {
      bool wildcard;
      const char *path = config_include_path(load->parser, &wildcard);
      config_load_error(load, path, error);
    }
    return;
  }

  if (result == CF_PARSE_ERROR)
  {
    if (load->client)
      cli_printf(load->client, 8002, "%s:%d:%d %s", conf->err_file_name, conf->err_lino, conf->err_chno, conf->err_msg);
    else
      log(L_ERR "%s:%d:%d %s", conf->err_file_name, conf->err_lino, conf->err_chno, conf->err_msg);
    config_load_finish(load, true);
    return;
  }

  if (!config_load_check_deadline(load))
    return;

  config_load_release_parser(load);
  int error = config_preflight_start(load);
  if (error)
    config_load_error(load, load->name, error);
  else if (!load->request)
    config_load_finish(load, false);
}

static void
config_load_done(struct io_job *io, void *data)
{
  struct config_job *job = (void *) io;
  struct config_load *load = data;
  load->request = NULL;
  load->job = NULL;
  if (!config_load_check_deadline(load))
    return;
  if (job->error)
  {
    config_load_error(load, load->name, job->error);
    return;
  }

  load->prepared = config_alloc(load->name);
  load->prepared->file_fd = -1;
  load->root = (struct cf_source) {
    .name = load->name, .data = job->input.data, .len = job->input.len,
  };
  job->input.data = NULL;
#ifdef PATH_IPROUTE_DIR
  memcpy(load->iproute, job->iproute, sizeof(load->iproute));
  memset(job->iproute, 0, sizeof(job->iproute));
#endif
  load->parser = config_parse_context(load->prepared, &load->root);
  load->parse_event = ev_new_init(&root_pool, config_load_parse, load);
  ev_schedule_work(load->parse_event);
}

static void
config_load_disconnect(cli *c)
{
  struct config_load *load = c->rover;
  load->client = NULL;
  if (load->type == RECONFIG_NONE)
    config_load_finish(load, true);
}

/* This bounds runtime file loading independently of the requested undo timer. */
#define CONFIG_LOAD_TIMEOUT (30 S)

static void
config_load_submit(cli *c, const char *name, int type, uint timeout)
{
  name = name ?: config_name;
  struct config_load *load = xmalloc(sizeof(*load));
  *load = (struct config_load) {
    .client = c,
    .name = xstrdup(name),
    .type = type,
    .timeout = timeout,
    .deadline = current_time_now() + CONFIG_LOAD_TIMEOUT,
  };

  struct config_job *job = config_job_new(name, config_load_run, config_load_done);
  int error = config_job_submit(load, job);
  if (error)
  {
    if (c)
      cli_printf(c, 8002, "Unable to queue configuration %s: %M", name, error);
    else
      log(L_ERR "Unable to queue configuration %s: %M", name, error);
    xfree(load->name);
    xfree(load);
    return;
  }

  load->timer = tm_new_init(&root_pool, config_load_expired, load, 0, 0);
  tm_set(load->timer, load->deadline);
  if (type != RECONFIG_NONE)
  {
    struct config_load *old = pending_reconfiguration;
    if (old)
    {
      if (old->client)
        cli_printf(old->client, 8002, "Reconfiguration superseded by a newer request");
      config_load_finish(old, true);
    }
    pending_reconfiguration = load;
  }
  if (c)
  {
    c->waiting = true;
    c->cleanup = config_load_disconnect;
    c->rover = load;
    cli_printf(c, -2, "Reading configuration from %s", name);
  }
}

void
async_config(void)
{
  log(L_INFO "Reconfiguration requested by SIGHUP");
  config_load_submit(NULL, config_name, RECONFIG_HARD, 0);
}

void
cmd_check_config(const char *name)
{
  if (!cli_access_restricted())
    config_load_submit(this_cli, name, RECONFIG_NONE, 0);
}

void
cmd_reconfig(const char *name, int type, uint timeout)
{
  if (!cli_access_restricted())
    config_load_submit(this_cli, name, type, timeout);
}

void
cmd_reconfig_confirm(void)
{
  if (cli_access_restricted())
    return;

  int r = config_confirm();
  cmd_reconfig_msg(this_cli, r);
}

void
cmd_reconfig_undo(void)
{
  if (cli_access_restricted())
    return;

  cli_msg(-21, "Undo requested");

  int r = config_undo();
  cmd_reconfig_msg(this_cli, r);
}

void
cmd_reconfig_status(void)
{
  int s = config_status();
  btime t = config_timer_status();

  switch (s)
  {
  case CONF_DONE:	cli_msg(-3, "Daemon is up and running"); break;
  case CONF_PROGRESS:	cli_msg(-4, "Reconfiguration in progress"); break;
  case CONF_QUEUED:	cli_msg(-5, "Reconfiguration in progress, next one enqueued"); break;
  case CONF_SHUTDOWN:	cli_msg(-6, "Shutdown in progress"); break;
  default:		break;
  }

  if (t >= 0)
    cli_msg(-22, "Configuration unconfirmed, undo in %t s", t);

  cli_msg(0, "");
}


/*
 *	Command-Line Interface
 */

static struct cli_config initial_control_socket_config = {
  .name = PATH_CONTROL_SOCKET,
  .mode = 0660,
};
#define path_control_socket initial_control_socket_config.name

static struct cli_config *main_control_socket_config = NULL;

#define TLIST_PREFIX cli_listener
#define TLIST_TYPE struct cli_listener
#define TLIST_ITEM n
#define TLIST_WANT_ADD_TAIL
#define TLIST_WANT_WALK
static struct cli_listener {
  TLIST_DEFAULT_NODE;
  sock *s;
  struct cli_config *config;
} *main_control_socket = NULL;

#include "lib/tlists.h"

static TLIST_LIST(cli_listener) cli_listeners;

static void
cli_write(cli *c)
{
  sock *s = c->priv;

  while (c->tx_pos)
    {
      struct cli_out *o = c->tx_pos;

      int len = o->wpos - o->outpos;
      s->tbuf = o->outpos;
      o->outpos = o->wpos;

      if (sk_send(s, len) <= 0)
	return;

      c->tx_pos = o->next;
    }

  /* Everything is written */
  s->tbuf = NULL;
  cli_written(c);
}

void
cli_write_trigger(cli *c)
{
  sock *s = c->priv;

  if (s->tbuf == NULL)
    cli_write(c);
}

static void
cli_tx(sock *s)
{
  cli_write(s->data);
}

int
cli_get_command(cli *c)
{
  sock *s = c->priv;
  byte *t = s->rbuf;
  byte *tend = s->rpos;
  byte *d = c->rx_pos;
  byte *dend = c->rx_buf + CLI_RX_BUF_SIZE - 2;

  while (t < tend)
    {
      if (*t == '\r')
	t++;
      else if (*t == '\n')
	{
	  *d = 0;
	  t++;

	  /* Move remaining data and reset pointers */
	  uint rest = (t < tend) ? (tend - t) : 0;
	  memmove(s->rbuf, t, rest);
	  s->rpos = s->rbuf + rest;
	  c->rx_pos = c->rx_buf;

	  return (d < dend) ? 1 : -1;
	}
      else if (d < dend)
	*d++ = *t++;
    }

  s->rpos = s->rbuf;
  c->rx_pos = d;
  return 0;
}

static int
cli_rx(sock *s, uint size UNUSED)
{
  cli_kick(s->data);
  return 0;
}

static void
cli_err(sock *s, int err)
{
  if (config->cli_debug)
    {
      if (err)
	log(L_INFO "CLI connection dropped: %s", strerror(err));
      else
	log(L_INFO "CLI connection closed");
    }
  cli_free(s->data);
}

static void
cli_connect_err(sock *s UNUSED, int err)
{
  ASSERT_DIE(err);
  if (config->cli_debug)
    log(L_INFO "Failed to accept CLI connection: %s", strerror(err));
}

static int
cli_connect(sock *s, uint size UNUSED)
{
  cli *c;

  if (config->cli_debug)
    log(L_INFO "CLI connect");
  s->rx_hook = cli_rx;
  s->tx_hook = cli_tx;
  s->err_hook = cli_err;
  s->data = c = cli_new(s, ((struct cli_listener *) s->data)->config);
  s->pool = c->pool;		/* We need to have all the socket buffers allocated in the cli pool */
  s->fast_rx = 1;
  c->rx_pos = c->rx_buf;
  rmove(s, c->pool);
  return 1;
}

static struct cli_listener *
cli_listen(struct cli_config *cf)
{
  struct cli_listener *l = mb_allocz(cli_pool, sizeof *l);
  l->config = cf;
  sock *s = l->s = sk_new(cli_pool);
  s->type = SK_UNIX_PASSIVE;
  s->rx_hook = cli_connect;
  s->err_hook = cli_connect_err;
  s->data = l;
  s->rbsize = 1024;
  s->fast_rx = 1;

  /* Return value intentionally ignored */
  unlink(cf->name);

  if (sk_open_unix(s, cf->name) < 0)
  {
    log(L_ERR "Cannot create control socket %s: %m", cf->name);
    goto err;
  }

  if (cf->uid || cf->gid)
    if (chown(cf->name, cf->uid, cf->gid) < 0)
    {
      log(L_ERR "Cannot chown control socket %s: %m", cf->name);
      goto err;
    }

  if (chmod(cf->name, cf->mode) < 0)
  {
    log(L_ERR "Cannot chmod control socket %s: %m", cf->name);
    goto err;
  }

  cli_listener_add_tail(&cli_listeners, l);

  return l;

err:
  rfree(s);
  mb_free(l);
  return NULL;
}

static void
cli_deafen(struct cli_listener *l)
{
  rfree(l->s);
  unlink(l->config->name);
  cli_listener_rem_node(&cli_listeners, l);
  mb_free(l);
}

static void
cli_init_unix(uid_t use_uid, gid_t use_gid)
{
  ASSERT_DIE(main_control_socket_config == NULL);

  main_control_socket_config = &initial_control_socket_config;
  main_control_socket_config->uid = use_uid;
  main_control_socket_config->gid = use_gid;

  ASSERT_DIE(main_control_socket == NULL);
  main_control_socket = cli_listen(main_control_socket_config);
  if (!main_control_socket)
    die("Won't run without control socket");
}

static void
cli_preconfig(struct config *c)
{
  if (!main_control_socket_config)
    return;

  struct cli_config *ccf = lp_alloc(c->mem, sizeof *ccf);
  memcpy(ccf, main_control_socket_config, sizeof *ccf);
  ccf->n = (struct cli_config_node) {};
  ccf->config = c;
  cli_config_add_tail(&c->cli, ccf);
}

static void
cli_commit(struct config *new, struct config *old)
{
  if (new->shutdown)
  {
    /* Keep the main CLI throughout the shutdown */
    initial_control_socket_config.config = new;
    main_control_socket->config = &initial_control_socket_config;
  }

  WALK_TLIST(cli_config, c, &new->cli)
  {
    _Bool seen = 0;
    WALK_TLIST(cli_listener, l, &cli_listeners)
      if (l->config->config != new)
	if (!strcmp(l->config->name, c->name))
	{
	  ASSERT_DIE(l->config->config == old);
	  l->config = c;
	  seen = 1;
	  break;
	}

    if (!seen)
      cli_listen(c);
  }

  WALK_TLIST_DELSAFE(cli_listener, l, &cli_listeners)
    if (l->config->config != new)
      cli_deafen(l);
}


/*
 *	PID file
 */

static char *pid_file;
static int pid_fd;

static inline void
open_pid_file(void)
{
  if (!pid_file)
    return;

  pid_fd = open(pid_file, O_WRONLY|O_CREAT, 0664);
  if (pid_fd < 0)
    die("Cannot create PID file %s: %m", pid_file);
}

static inline void
write_pid_file(void)
{
  int pl, rv;
  char ps[24];

  if (!pid_file)
    return;

  /* We don't use PID file for uniqueness, so no need for locking */

  pl = bsnprintf(ps, sizeof(ps), "%ld\n", (s64) getpid());
  if (pl < 0)
    bug("PID buffer too small");

  rv = ftruncate(pid_fd, 0);
  if (rv < 0)
    die("fruncate: %m");

  rv = write(pid_fd, ps, pl);
  if(rv < 0)
    die("write: %m");

  close(pid_fd);
}

static inline void
unlink_pid_file(void)
{
  if (pid_file)
    unlink(pid_file);
}


/*
 *	Shutdown
 */

void
cmd_shutdown(void)
{
  if (cli_access_restricted())
    return;

  cli_msg(7, "Shutdown requested");
  order_shutdown(0);
}

void
async_shutdown(void)
{
  DBG("Shutting down...\n");
  order_shutdown(0);
}

static void
shutdown_wait_for_log(timer *t)
{
  btime *deadline = t->data;
  if (log_writer_pending() && current_time_now() < *deadline)
  {
    tm_start(t, 10 MS);
    return;
  }

  exit(0);
}

void
sysdep_shutdown_done(void)
{
  static btime log_deadline;

  unlink_pid_file();
  cli_deafen(main_control_socket);
  log_msg(L_FATAL "Shutdown completed");
  log_deadline = current_time_now() + 500 MS;
  timer *wait = tm_new_init(&root_pool, shutdown_wait_for_log, &log_deadline, 0, 0);
  shutdown_wait_for_log(wait);
}

void
cmd_graceful_restart(void)
{
  if (cli_access_restricted())
    return;

  cli_msg(25, "Graceful restart requested");
  order_shutdown(1);
}


/*
 *	Signals
 */

volatile sig_atomic_t async_config_flag;
volatile sig_atomic_t async_dump_flag;
volatile sig_atomic_t async_shutdown_flag;

static void
handle_sighup(int sig UNUSED)
{
  DBG("Caught SIGHUP...\n");
  async_config_flag = 1;
}

static void
handle_sigusr(int sig UNUSED)
{
  DBG("Caught SIGUSR...\n");
  async_dump_flag = 1;
}

static void
handle_sigterm(int sig UNUSED)
{
  DBG("Caught SIGTERM...\n");
  async_shutdown_flag = 1;
}

void watchdog_sigalrm(int sig UNUSED);

static void
signal_init(void)
{
  struct sigaction sa;

  bzero(&sa, sizeof(sa));
  sa.sa_handler = handle_sigusr;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGUSR1, &sa, NULL);
  sa.sa_handler = handle_sighup;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGHUP, &sa, NULL);
  sa.sa_handler = handle_sigterm;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGTERM, &sa, NULL);
  sa.sa_handler = watchdog_sigalrm;
  sa.sa_flags = 0;
  sigaction(SIGALRM, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
}

/*
 *	Parsing of command-line arguments
 */

static char *opt_list = "bc:dD:ps:P:u:g:flRh";
int parse_and_exit;
char *bird_name;
static char *use_user;
static char *use_group;
static int run_in_foreground = 0;

static void
display_usage(void)
{
  fprintf(stderr, "Usage: %s [--version] [--help] [-c <config-file>] [OPTIONS]\n", bird_name);
}

static void
display_help(void)
{
  display_usage();

  fprintf(stderr,
    "\n"
    "Options: \n"
    "  -c <config-file>     Use given configuration file instead of\n"
    "                       "  PATH_CONFIG_FILE "\n"
    "  -d                   Enable debug messages and run bird in foreground\n"
    "  -D <debug-file>      Log debug messages to given file instead of stderr\n"
    "  -f                   Run bird in foreground\n"
    "  -g <group>           Use given group ID\n"
    "  -h, --help           Display this information\n"
    "  -l                   Look for a configuration file and a control socket\n"
    "                       in the current working directory\n"
    "  -p                   Test configuration file and exit without start\n"
    "  -P <pid-file>        Create a PID file with given filename\n"
    "  -R                   Apply graceful restart recovery after start\n"
    "  -s <control-socket>  Use given filename for a control socket\n"
    "  -u <user>            Drop privileges and use given user ID\n"
    "  --version            Display version of BIRD\n");

  exit(0);
}

static void
display_version(void)
{
  fprintf(stderr, "BIRD version " BIRD_VERSION "\n");
  exit(0);
}

static inline char *
get_bird_name(char *s, char *def)
{
  char *t;
  if (!s)
    return def;
  t = strrchr(s, '/');
  if (!t)
    return s;
  if (!t[1])
    return def;
  return t+1;
}

static inline uid_t
get_uid(const char *s)
{
  struct passwd *pw;
  char *endptr;
  long int rv;

  if (!s)
    return 0;

  errno = 0;
  rv = strtol(s, &endptr, 10);

  if (!errno && !*endptr)
    return rv;

  pw = getpwnam(s);
  if (!pw)
    die("Cannot find user '%s'", s);

  return pw->pw_uid;
}

static inline gid_t
get_gid(const char *s)
{
  struct group *gr;
  char *endptr;
  long int rv;

  if (!s)
    return 0;

  errno = 0;
  rv = strtol(s, &endptr, 10);

  if (!errno && !*endptr)
    return rv;

  gr = getgrnam(s);
  if (!gr)
    die("Cannot find group '%s'", s);

  return gr->gr_gid;
}

static void
parse_args(int argc, char **argv)
{
  int config_changed = 0;
  int socket_changed = 0;
  int c;

  bird_name = get_bird_name(argv[0], "bird");
  if (argc == 2)
    {
      if (!strcmp(argv[1], "--version"))
	display_version();
      if (!strcmp(argv[1], "--help"))
	display_help();
    }
  while ((c = getopt(argc, argv, opt_list)) >= 0)
    switch (c)
      {
      case 'c':
	config_name = optarg;
	config_changed = 1;
	break;
      case 'd':
	log_init_debug("");
	run_in_foreground = 1;
	break;
      case 'D':
	log_init_debug(optarg);
	break;
      case 'p':
	parse_and_exit = 1;
	break;
      case 's':
	path_control_socket = optarg;
	socket_changed = 1;
	break;
      case 'P':
	pid_file = optarg;
	break;
      case 'u':
	use_user = optarg;
	break;
      case 'g':
	use_group = optarg;
	break;
      case 'f':
	run_in_foreground = 1;
	break;
      case 'l':
	if (!config_changed)
	  config_name = xbasename(config_name);
	if (!socket_changed)
	  path_control_socket = xbasename(path_control_socket);
	break;
      case 'R':
	graceful_restart_recovery();
	break;
      case 'h':
	display_help();
	break;
      default:
	fputc('\n', stderr);
	display_usage();
	exit(1);
      }
  if (optind < argc)
   {
     display_usage();
     exit(1);
   }
}

/*
 *	Hic Est main()
 */

int
main(int argc, char **argv)
{
#ifdef HAVE_LIBDMALLOC
  if (!getenv("DMALLOC_OPTIONS"))
    dmalloc_debug(0x2f03d00);
#endif

  parse_args(argc, argv);
  log_switch(1, NULL, NULL);

  random_init();
  random_init_thread();
  resource_init();
  timer_init();
  olock_init();
  io_init();
  rt_init();
  if_init();
  mpls_init();
//  roa_init();
  config_init();

  uid_t use_uid = get_uid(use_user);
  gid_t use_gid = get_gid(use_group);

  cli_init();

  if (!parse_and_exit)
  {
    test_old_bird(path_control_socket);
    cli_init_unix(use_uid, use_gid);
  }

  if (use_gid)
    drop_gid(use_gid);

  if (use_uid)
    drop_uid(use_uid);

  if (!parse_and_exit)
    open_pid_file();

  protos_build();

  struct config *conf = read_config();

  if (parse_and_exit)
    exit(0);

  if (!run_in_foreground)
    {
      pid_t pid = fork();
      if (pid < 0)
	die("fork: %m");
      if (pid)
	return 0;
      setsid();
      close(0);
      if (open("/dev/null", O_RDWR) < 0)
	die("Cannot open /dev/null: %m");
      dup2(0, 1);
      dup2(0, 2);
    }

  main_thread_init();

  write_pid_file();

  signal_init();
  log_writer_start();

  config_commit(conf, RECONFIG_HARD, 0);

  graceful_restart_init();

#ifdef LOCAL_DEBUG
  async_dump_flag = 1;
#endif

  log(L_INFO "Started");
  DBG("Entering I/O loop.\n");

  io_loop();
  bug("I/O loop died");
}
