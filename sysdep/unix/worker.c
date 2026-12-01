/*
 *	BIRD -- Worker threads for blocking I/O
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "nest/bird.h"
#include "lib/resource.h"
#include "lib/socket.h"
#include "sysdep/unix/unix.h"

#define IO_MAX_WORKERS 4

struct io_request {
  resource r;
  struct io_job *job;
  void *data;
};

static pthread_mutex_t worker_lock = PTHREAD_MUTEX_INITIALIZER;
static list STATIC_LIST_INIT(worker_pending);
static list STATIC_LIST_INIT(worker_done);
static uint worker_count;
static int worker_notify = -1;

static void *
io_worker(void *unused UNUSED)
{
  pthread_mutex_lock(&worker_lock);

  while (!EMPTY_LIST(worker_pending))
  {
    struct io_job *job = HEAD(worker_pending);
    rem_node(&job->n);
    pthread_mutex_unlock(&worker_lock);

    job->run(job);

    pthread_mutex_lock(&worker_lock);
    if (!job->request)
    {
      pthread_mutex_unlock(&worker_lock);
      job->free(job);
      pthread_mutex_lock(&worker_lock);
      continue;
    }

    add_tail(&worker_done, &job->n);

    /* A full pipe already has a notification waiting. */
    while ((write(worker_notify, "", 1) < 0) && (errno == EINTR))
      ;
  }

  worker_count--;
  pthread_mutex_unlock(&worker_lock);
  return NULL;
}

static void
io_request_free(resource *r)
{
  struct io_request *request = (void *) r;
  struct io_job *job = request->job;

  if (!job)
    return;

  pthread_mutex_lock(&worker_lock);
  if (job->n.next)
  {
    rem_node(&job->n);
    pthread_mutex_unlock(&worker_lock);
    job->free(job);
    return;
  }

  /* A running job owns its memory until it returns. */
  job->request = NULL;
  pthread_mutex_unlock(&worker_lock);
}

static const struct resclass io_request_class = {
  .name = "Background I/O request",
  .size = sizeof(struct io_request),
  .free = io_request_free,
};

static int
worker_rx(sock *sk, uint size UNUSED)
{
  char buf[256];
  ssize_t len;
  do
    len = read(sk->fd, buf, sizeof(buf));
  while (len < 0 && errno == EINTR);

  /* Dispatch only completions already available on this pass through I/O. */
  list done;
  init_list(&done);
  pthread_mutex_lock(&worker_lock);
  if (!EMPTY_LIST(worker_done))
  {
    add_tail_list(&done, &worker_done);
    init_list(&worker_done);
  }
  pthread_mutex_unlock(&worker_lock);

  struct io_job *job;
  WALK_LIST_FIRST(job, done)
  {
    rem_node(&job->n);
    struct io_request *request = job->request;
    request->job = NULL;
    void *data = request->data;
    rfree(request);

    job->done(job, data);
    job->free(job);
  }

  return 0;
}

static void
worker_err(sock *sk UNUSED, int err)
{
  die("Background I/O pipe: %M", err ? err : EPIPE);
}

static int
worker_init(void)
{
  int fds[2];
  if (pipe(fds) < 0)
    return -1;

  if ((fcntl(fds[0], F_SETFD, FD_CLOEXEC) < 0) ||
      (fcntl(fds[1], F_SETFD, FD_CLOEXEC) < 0) ||
      (fcntl(fds[1], F_SETFL, O_NONBLOCK) < 0))
  {
    int err = errno;
    close(fds[0]);
    close(fds[1]);
    errno = err;
    return -1;
  }

  sock *sk = sk_new(&root_pool);
  sk->fd = fds[0];
  sk->type = SK_MAGIC;
  sk->rx_hook = worker_rx;
  sk->err_hook = worker_err;
  if (sk_open(sk) < 0)
  {
    int err = errno;
    rfree(sk);
    close(fds[1]);
    errno = err;
    return -1;
  }

  worker_notify = fds[1];
  return 0;
}

/* On success the queue owns the job. The done hook runs in the main loop
 * after the request is freed. Freeing the request earlier cancels that hook.
 * The run and free hooks must be safe to call in a worker. */
struct io_request *
io_submit_job(pool *p, struct io_job *job, void *data)
{
  if ((worker_notify < 0) && (worker_init() < 0))
    return NULL;

  struct io_request *request = ralloc(p, &io_request_class);
  request->job = job;
  request->data = data;
  job->request = request;

  pthread_mutex_lock(&worker_lock);
  add_tail(&worker_pending, &job->n);

  int err = 0;
  if (worker_count < IO_MAX_WORKERS)
  {
    /* Keep daemon signals on threads that run an event loop. */
    sigset_t all, prev;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &prev);

    pthread_t thread;
    err = pthread_create(&thread, NULL, io_worker, NULL);
    pthread_sigmask(SIG_SETMASK, &prev, NULL);
    if (!err)
    {
      worker_count++;
      pthread_detach(thread);
    }
  }

  if (!worker_count)
  {
    rem_node(&job->n);
    job->request = NULL;
    request->job = NULL;
    rfree(request);
    request = NULL;
    errno = err;
  }

  pthread_mutex_unlock(&worker_lock);
  return request;
}

struct hostname_job {
  struct io_job job;
  void (*hook)(void *, ip_addr, const char *);
  int socktype;
  ip_addr addr;
  int error;
  int sys_error;
  char host[];
};

static void
hostname_run(struct io_job *io)
{
  struct hostname_job *job = (void *) io;
  const struct addrinfo hints = {
    .ai_family = AF_UNSPEC,
    .ai_socktype = job->socktype,
    .ai_flags = AI_ADDRCONFIG,
  };
  struct addrinfo *res;

  job->error = getaddrinfo(job->host, NULL, &hints, &res);
  job->sys_error = errno;
  if (job->error)
    return;

  job->addr = ipa_from_sa((sockaddr *) res->ai_addr);
  freeaddrinfo(res);
  if (ipa_zero(job->addr))
    job->error = EAI_NONAME;
}

static void
hostname_done(struct io_job *io, void *data)
{
  struct hostname_job *job = (void *) io;
  const char *error = NULL;
  if (job->error == EAI_SYSTEM)
    error = strerror(job->sys_error);
  else if (job->error)
    error = gai_strerror(job->error);

  job->hook(data, job->addr, error);
}

static void
hostname_free(struct io_job *job)
{
  xfree(job);
}

struct io_request *
resolve_hostname(pool *p, const char *host, int type,
		 void (*hook)(void *, ip_addr, const char *), void *data)
{
  size_t host_len = strlen(host) + 1;
  struct hostname_job *job = xmalloc(sizeof(*job) + host_len);
  *job = (struct hostname_job) {
    .job = { .run = hostname_run, .done = hostname_done, .free = hostname_free },
    .hook = hook,
    .socktype = (type == SK_UDP) ? SOCK_DGRAM : SOCK_STREAM,
  };
  memcpy(job->host, host, host_len);

  struct io_request *request = io_submit_job(p, &job->job, data);
  if (!request)
  {
    int err = errno;
    xfree(job);
    errno = err;
  }

  return request;
}
