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
#include "conf/conf.h"
#include "lib/event.h"
#include "lib/resource.h"
#include "lib/socket.h"
#include "lib/timer.h"
#include "sysdep/unix/unix.h"

#define IO_MAX_PENDING 1024

struct io_request {
  resource r;
  struct io_job *job;
  void *data;
};

static pthread_mutex_t worker_lock = PTHREAD_MUTEX_INITIALIZER;
static list STATIC_LIST_INIT(worker_done);
static list STATIC_LIST_INIT(worker_ready);
static struct worker_queue {
  list pending;
  uint count;
  uint workers;
  uint limit;
} worker_queues[IO_QUEUE_COUNT] = {
  [IO_QUEUE_DNS] = { .limit = 4 },
  [IO_QUEUE_KERNEL] = { .limit = 2 },
  [IO_QUEUE_KERNEL_WRITE] = { .limit = 1 },
  [IO_QUEUE_CONFIG] = { .limit = 2 },
  [IO_QUEUE_OUTPUT] = { .limit = 2 },
  [IO_QUEUE_DUMP] = { .limit = 2 },
  [IO_QUEUE_MRT] = { .limit = 1 },
  [IO_QUEUE_SSH] = { .limit = 4 },
  [IO_QUEUE_BFD] = { .limit = 2 },
};
static event *worker_event;
static int worker_notify = -1;

static void *
io_worker(void *arg)
{
  struct worker_queue *queue = arg;
  pthread_mutex_lock(&worker_lock);

  while (!EMPTY_LIST(queue->pending))
  {
    struct io_job *job = HEAD(queue->pending);
    rem_node(&job->n);
    job->pending = false;
    queue->count--;
    bool run = job->request != NULL;
    pthread_mutex_unlock(&worker_lock);

    if (run)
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
    pthread_mutex_unlock(&worker_lock);

    /* A full pipe already has a notification waiting. */
    while ((write(worker_notify, "", 1) < 0) && (errno == EINTR))
      ;

    pthread_mutex_lock(&worker_lock);
  }

  queue->workers--;
  pthread_mutex_unlock(&worker_lock);
  return NULL;
}

/* Called with worker_lock held. */
static int
io_start_worker(struct worker_queue *queue)
{
  sigset_t all, prev;
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &prev);

  pthread_t thread;
  int err = pthread_create(&thread, NULL, io_worker, queue);
  pthread_sigmask(SIG_SETMASK, &prev, NULL);
  if (!err)
  {
    queue->workers++;
    pthread_detach(thread);
  }
  return err;
}

static void
io_request_free(resource *r)
{
  struct io_request *request = (void *) r;
  struct io_job *job = request->job;

  if (!job)
    return;

  pthread_mutex_lock(&worker_lock);
  job->request = NULL;
  if (job->n.next)
  {
    rem_node(&job->n);
    struct worker_queue *queue = &worker_queues[job->queue];
    if (job->pending)
      queue->count--;

    /* The free hook may own a descriptor or a libssh session. */
    if (queue->workers || !io_start_worker(queue))
    {
      job->pending = true;
      add_head(&queue->pending, &job->n);
      queue->count++;
      pthread_mutex_unlock(&worker_lock);
      return;
    }

    pthread_mutex_unlock(&worker_lock);
    job->free(job);
    return;
  }

  /* A running job owns its memory until it returns. */
  pthread_mutex_unlock(&worker_lock);
}

static const struct resclass io_request_class = {
  .name = "Background I/O request",
  .size = sizeof(struct io_request),
  .free = io_request_free,
};

static void
worker_dispatch(void *unused UNUSED)
{
  btime deadline = current_time_now() + 5 MS;
  uint count = 0;
  struct io_job *job;
  WALK_LIST_FIRST(job, worker_ready)
  {
    rem_node(&job->n);
    struct io_request *request = job->request;
    request->job = NULL;
    void *data = request->data;
    rfree(request);

    job->done(job, data);
    if (job->dispose_in_worker)
    {
      job->request = NULL;
      io_dispose_job(job->queue, job);
    }
    else
      job->free(job);
    tmp_flush();

    if (++count == 256 || current_time_now() >= deadline)
      break;
  }

  if (!EMPTY_LIST(worker_ready))
    ev_schedule_work(worker_event);
}

static int
worker_rx(sock *sk, uint size UNUSED)
{
  char buf[256];
  ssize_t len;
  do
    len = read(sk->fd, buf, sizeof(buf));
  while (len < 0 && errno == EINTR);

  pthread_mutex_lock(&worker_lock);
  if (!EMPTY_LIST(worker_done))
  {
    add_tail_list(&worker_ready, &worker_done);
    init_list(&worker_done);
  }
  pthread_mutex_unlock(&worker_lock);

  ev_schedule_work(worker_event);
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

  for (uint i = 0; i < IO_QUEUE_COUNT; i++)
    init_list(&worker_queues[i].pending);

  worker_event = ev_new_init(&root_pool, worker_dispatch, NULL);
  worker_notify = fds[1];
  return 0;
}

/* Submission and replacement run on the main thread. A caller can supply an
 * earlier deadline shared with other stages of the same operation. */
static void
io_stamp_job(struct io_job *job, enum io_queue queue)
{
  static u64 serial;
  job->id = ++serial;
  job->generation = config_generation;
  if (!job->deadline && (queue == IO_QUEUE_KERNEL || queue == IO_QUEUE_KERNEL_WRITE))
    job->deadline = current_time_now() + ((queue == IO_QUEUE_KERNEL) ? 30 S : 3 S);
}

/* On success the queue owns the job. The done hook runs in the main loop
 * after the request is freed. Freeing the request earlier cancels that hook.
 * The run and free hooks must be safe to call in a worker. */
struct io_request *
io_submit_job(pool *p, enum io_queue id, struct io_job *job, void *data)
{
  if ((worker_notify < 0) && (worker_init() < 0))
    return NULL;

  struct io_request *request = ralloc(p, &io_request_class);
  request->job = job;
  request->data = data;
  job->request = request;

  pthread_mutex_lock(&worker_lock);
  struct worker_queue *queue = &worker_queues[id];
  int err = EAGAIN;
  if (queue->count >= IO_MAX_PENDING)
    goto fail;

  if (queue->workers < queue->limit)
    err = io_start_worker(queue);

  if (!queue->workers)
    goto fail;

  io_stamp_job(job, id);
  job->queue = id;
  job->pending = true;
  add_tail(&queue->pending, &job->n);
  queue->count++;
  pthread_mutex_unlock(&worker_lock);
  return request;

fail:
  pthread_mutex_unlock(&worker_lock);
  request->job = NULL;
  job->request = NULL;
  rfree(request);
  errno = err;
  return NULL;
}

bool
io_job_cancelled(struct io_job *job)
{
  pthread_mutex_lock(&worker_lock);
  bool cancelled = job->request == NULL;
  pthread_mutex_unlock(&worker_lock);
  return cancelled;
}

void
io_dispose_job(enum io_queue id, struct io_job *job)
{
  if (worker_notify >= 0 || worker_init() == 0)
  {
    pthread_mutex_lock(&worker_lock);
    struct worker_queue *queue = &worker_queues[id];
    if (queue->workers || !io_start_worker(queue))
    {
      job->queue = id;
      job->pending = true;
      add_head(&queue->pending, &job->n);
      queue->count++;
      pthread_mutex_unlock(&worker_lock);
      return;
    }
    pthread_mutex_unlock(&worker_lock);
  }
  job->free(job);
}

/* Replace only a job the worker has yet to start. The merge hook moves
 * already allocated data and runs while the worker cannot take either job. */
bool
io_replace_pending(struct io_request *request, struct io_job *job,
		   void (*merge)(struct io_job *, struct io_job *))
{
  pthread_mutex_lock(&worker_lock);
  struct io_job *old = request->job;
  if (!old->pending)
  {
    pthread_mutex_unlock(&worker_lock);
    return false;
  }

  io_stamp_job(job, old->queue);
  merge(job, old);
  insert_node(&job->n, old->n.prev);
  rem_node(&old->n);
  old->request = NULL;
  old->pending = false;
  job->request = request;
  job->queue = old->queue;
  job->pending = true;
  request->job = job;
  pthread_mutex_unlock(&worker_lock);
  return true;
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

  struct io_request *request = io_submit_job(p, IO_QUEUE_DNS, &job->job, data);
  if (!request)
  {
    int err = errno;
    xfree(job);
    errno = err;
  }

  return request;
}
