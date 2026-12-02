/*
 *	BIRD -- Configuration Lexer
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Lexical analyzer
 *
 * The lexical analyzer used for configuration files and CLI commands
 * is generated using the |flex| tool accompanied by a couple of
 * functions maintaining the hash tables containing information about
 * symbols and keywords.
 *
 * Each symbol is represented by a &symbol structure containing name
 * of the symbol, its lexical scope, symbol class (%SYM_PROTO for a
 * name of a protocol, %SYM_CONSTANT for a constant etc.) and class
 * dependent data.  When an unknown symbol is encountered, it's
 * automatically added to the symbol table with class %SYM_VOID.
 *
 * The keyword tables are generated from the grammar templates
 * using the |gen_keywords.m4| script.
 */

%{
#undef REJECT     /* Avoid name clashes */

#include <errno.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <unistd.h>
#include <libgen.h>
#include <glob.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

#define PARSER 1

#include "nest/bird.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "filter/filter.h"
#include "filter/f-inst.h"
#include "conf/conf.h"
#include "conf/cf-parse.tab.h"
#include "lib/string.h"
#include "lib/hash.h"
#include "lib/timer.h"

#include "conf/keywords.h"

/* Could be defined by Bison in cf-parse.tab.h, inteferes with SYM hash */
#ifdef SYM
#undef SYM
#endif


static uint cf_hash(const byte *c);

#define SYM_KEY(n)		n->name
#define SYM_NEXT(n)		n->next
#define SYM_EQ(a,b)		!strcmp(a,b)
#define SYM_FN(k)		cf_hash(k)
#define SYM_ORDER		4 /* Initial */

#define SYM_REHASH		sym_rehash
#define SYM_PARAMS		/8, *1, 2, 2, 4, 20


HASH_DEFINE_REHASH_FN(SYM, struct symbol)

struct sym_scope *global_root_scope;
pool *global_root_scope_pool;
linpool *global_root_scope_linpool;

linpool *cfg_mem;

int (*cf_read_hook)(byte *buf, unsigned int max, int fd);
struct include_file_stack *ifs;
char *cf_text;

#define QUOTED_BUFFER_SIZE  4096
struct cf_lexer {
  void *scanner;
  struct include_file_stack *head, *current;
  const char *include_path;
  const char *include_error;
  const struct cf_source *include_files;
  bool include_wildcard;
  btime deadline;
  uint actions;
  BUFFER_(char) quoted;
  char quoted_data[QUOTED_BUFFER_SIZE];
};
#define quoted_buffer (yyextra->quoted)
#define quoted_buffer_data (yyextra->quoted_data)
#define quoted_buffer_init() do { \
  quoted_buffer.used = 0; \
  quoted_buffer.size = QUOTED_BUFFER_SIZE; \
  quoted_buffer.data = quoted_buffer_data; \
} while (0)

#define MAX_INCLUDE_DEPTH 8

#define YY_EXTRA_TYPE struct cf_lexer *
#define YY_DECL static int cf_scan(YYSTYPE *value, yyscan_t yyscanner)
#define cf_lval (*value)
#define YY_INPUT(buf,result,max) result = cf_input(buf, max);
#define YY_NO_UNPUT
#define YY_FATAL_ERROR(msg) cf_error(msg)
#define YY_USER_ACTION \
  if (yyextra->deadline && (++yyextra->actions == 256)) { \
    yyextra->actions = 0; \
    if (current_time_now() >= yyextra->deadline) { yyless(0); return CF_LEX_YIELD; } \
  } \
  ifs->chno += yyleng; ifs->toklen = yyleng;

static int cf_include(char *arg, int alen, void *scanner);
static int check_eof(void *scanner);
static int cf_input(void *buf, uint max);

static enum yytokentype cf_lex_symbol(const char *data, YYSTYPE *value);

%}

%option noyywrap
%option noinput
%option nounput
%option noreject
%option reentrant

%x COMMENT CCOMM CLI QUOTED APOSTROPHED INCLUDE

ALPHA [a-zA-Z_]
DIGIT [0-9]
XIGIT [0-9a-fA-F]
ALNUM [a-zA-Z_0-9]
WHITE [ \t]

%%
^{WHITE}*include{WHITE}*\" {
  if (!ifs->depth)
    cf_error("Include not allowed in CLI");

  BEGIN(INCLUDE);
}

<INCLUDE>[^"\n]+["]{WHITE}*; {
  char *start, *end;

  start = yytext;

  end = strchr(start, '"');
  *end = 0;

  if (start == end)
    cf_error("Include with empty argument");

  BEGIN(INITIAL);
  if (cf_include(start, end-start, yyscanner))
    return CF_LEX_INCLUDE;
}

<INCLUDE>["]	        cf_error("Include with empty argument");
<INCLUDE>.		cf_error("Unterminated include");
<INCLUDE>\n		cf_error("Unterminated include");
<INCLUDE><<EOF>>	cf_error("Unterminated include");


{DIGIT}+:{DIGIT}+ {
  uint len1 UNUSED, len2;
  u64 l, v;
  char *e;

  errno = 0;
  l = bstrtoul10(yytext, &e);
  if (!e || (*e != ':') || (errno == ERANGE) || (l >> 32))
    cf_error("ASN out of range");

  if (l >> 16)
  {
    len1 = 32;
    len2 = 16;
    v = (2ULL << 48) | (((u64) l) << len2);
  }
  else
  {
    len1 = 16;
    len2 = 32;
    v = 0 | (((u64) l) << len2);
  }

  errno = 0;
  l = bstrtoul10(e+1, &e);
  if (!e || *e || (errno == ERANGE) || (l >> len2))
    cf_error("Number out of range");
  v |= l;

  cf_lval.rd = rd_from_u64(v);
  return VPN_RD;
}

[02]:{DIGIT}+:{DIGIT}+ {
  uint len1, len2;
  u64 l, v;
  char *e;

  if (yytext[0] == '0')
  {
    len1 = 16;
    len2 = 32;
    v = 0;
  }
  else
  {
    len1 = 32;
    len2 = 16;
    v = 2ULL << 48;
  }

  errno = 0;
  l = bstrtoul10(yytext+2, &e);
  if (!e || (*e != ':') || (errno == ERANGE) || (l >> len1))
    cf_error("ASN out of range");
  v |= ((u64) l) << len2;

  errno = 0;
  l = bstrtoul10(e+1, &e);
  if (!e || *e || (errno == ERANGE) || (l >> len2))
    cf_error("Number out of range");
  v |= l;

  cf_lval.rd = rd_from_u64(v);
  return VPN_RD;
}

{DIGIT}+\.{DIGIT}+\.{DIGIT}+\.{DIGIT}+:{DIGIT}+ {
  unsigned long int l;
  ip4_addr ip4;
  u64 v;
  char *e;

  v = 1ULL << 48;

  e = strchr(yytext, ':');
  *e++ = '\0';
  if (!ip4_pton(yytext, &ip4))
    cf_error("Invalid IPv4 address %s in Route Distinguisher", yytext);
  v |= ((u64) ip4_to_u32(ip4)) << 16;

  errno = 0;
  l = bstrtoul10(e, &e);
  if (!e || *e || (errno == ERANGE) || (l >> 16))
    cf_error("Number out of range");
  v |= l;

  cf_lval.rd = rd_from_u64(v);
  return VPN_RD;
}

{DIGIT}+\.{DIGIT}+\.{DIGIT}+\.{DIGIT}+ {
  if (!ip4_pton(yytext, &cf_lval.ip4))
    cf_error("Invalid IPv4 address %s", yytext);
  return IP4;
}

{XIGIT}{2}(:{XIGIT}{2}){5} {
  mac_addr mac;
  char *s = yytext;

  int len = bstrhextobin(s, mac.addr);
  if (len != 6)
    cf_error("Invalid MAC address");

  cf_lval.mac = mac;
  return MAC_;
}

({XIGIT}{2}){10,}|{XIGIT}{2}(:{XIGIT}{2}){9,}|hex:({XIGIT}{2}*|{XIGIT}{2}(:{XIGIT}{2})*) {
  char *s = yytext;
  struct adata *bs;

  /* Skip 'hex:' prefix */
  if (s[0] == 'h' && s[1] == 'e' && s[2] == 'x' && s[3] == ':')
    s += 4;

  int len = bstrhextobin(s, NULL);
  if (len < 0)
    cf_error("Invalid hex string");

  bs = cfg_allocz(sizeof(struct adata) + len);
  bs->length = bstrhextobin(s, bs->data);
  ASSERT(bs->length == len);

  cf_lval.bs = bs;
  return BYTETEXT;
}

({XIGIT}*::|({XIGIT}*:){3,})({XIGIT}*|{DIGIT}+\.{DIGIT}+\.{DIGIT}+\.{DIGIT}+) {
  if (!ip6_pton(yytext, &cf_lval.ip6))
    cf_error("Invalid IPv6 address %s", yytext);
  return IP6;
}

0x{XIGIT}+ {
  char *e;
  unsigned long int l;
  errno = 0;
  l = bstrtoul16(yytext+2, &e);
  if (!e || *e || errno == ERANGE || (unsigned long int)(unsigned int) l != l)
    cf_error("Number out of range");
  cf_lval.i = l;
  return NUM;
}

{DIGIT}+ {
  char *e;
  unsigned long int l;
  errno = 0;
  l = bstrtoul10(yytext, &e);
  if (!e || *e || errno == ERANGE || (unsigned long int)(unsigned int) l != l)
    cf_error("Number out of range");
  cf_lval.i = l;
  return NUM;
}

else: {
  /* Hack to distinguish if..else from else: in case */
  return ELSECOL;
}

['] {
  BEGIN(APOSTROPHED);
  quoted_buffer_init();
}

<APOSTROPHED>{ALNUM}|[-]|[.:]	BUFFER_PUSH(quoted_buffer) = yytext[0];
<APOSTROPHED>\n			cf_error("Unterminated symbol");
<APOSTROPHED><<EOF>>		cf_error("Unterminated symbol");
<APOSTROPHED>['] {
  BEGIN(INITIAL);
  BUFFER_PUSH(quoted_buffer) = 0;
  return cf_lex_symbol(quoted_buffer_data, value);
}
<APOSTROPHED>.			cf_error("Invalid character in apostrophed symbol");

({ALPHA}{ALNUM}*) {
  return cf_lex_symbol(yytext, value);
}

<CLI>(.|\n) {
  BEGIN(INITIAL);
  return CLI_MARKER;
}

\.\. {
  return DDOT;
}

[={}:;,.()+*/%<>~\[\]?!\|-] {
  return yytext[0];
}

["] {
  BEGIN(QUOTED);
  quoted_buffer_init();
}

<QUOTED>\n	cf_error("Unterminated string");
<QUOTED><<EOF>> cf_error("Unterminated string");
<QUOTED>["]	{
  BEGIN(INITIAL);
  BUFFER_PUSH(quoted_buffer) = 0;
  cf_lval.t = cfg_strdup(quoted_buffer_data);
  return TEXT;
}

<QUOTED>.	BUFFER_PUSH(quoted_buffer) = yytext[0];

<INITIAL,COMMENT><<EOF>>	{ if (check_eof(yyscanner)) return END; BEGIN(INITIAL); }

{WHITE}+

\n	ifs->lino++; ifs->chno = 0;

#	BEGIN(COMMENT);

\/\*	BEGIN(CCOMM);

.	cf_error("Unknown character");

<COMMENT>\n {
  ifs->lino++;
  ifs->chno = 0;
  BEGIN(INITIAL);
}

<COMMENT>.

<CCOMM>\*\/	BEGIN(INITIAL);
<CCOMM>\n	ifs->lino++; ifs->chno = 0;
<CCOMM>\/\*	cf_error("Comment nesting not supported");
<CCOMM><<EOF>>	cf_error("Unterminated comment");
<CCOMM>.

\!\= return NEQ;
\!\~ return NMA;
\<\= return LEQ;
\>\= return GEQ;
\&\& return AND;
\|\| return OR;
\-\> return IMP;
\+\+ return PP;

\[\= return PO;
\=\] return PC;

%%

static uint
cf_hash(const byte *c)
{
  uint h = 13 << 24;

  while (*c)
    h = h + (h >> 2) + (h >> 5) + ((uint) *c++ << 24);
  return h;
}

/*
 * IFS stack - it contains structures needed for recursive processing
 * of include in config files. On the top of the stack is a structure
 * for currently processed file. Other structures are either for
 * active files interrupted because of include directive (these have
 * fd and flex buffer) or for inactive files scheduled to be processed
 * later (when parent requested including of several files by wildcard
 * match - these do not have fd and flex buffer yet).
 *
 * FIXME: Most of these ifs and include functions are really sysdep/unix.
 */

static struct include_file_stack *
push_ifs(struct include_file_stack *old)
{
  struct include_file_stack *ret;
  ret = cfg_allocz(sizeof(struct include_file_stack));
  ret->lino = 1;
  ret->fd = -1;
  ret->prev = old;
  return ret;
}

static int
cf_input(void *buf, uint max)
{
  if (!ifs->source)
    return cf_read_hook(buf, max, ifs->fd);

  size_t len = ifs->source->len - ifs->input_pos;
  if (len > max)
    len = max;
  if (len)
  {
    memcpy(buf, ifs->source->data + ifs->input_pos, len);
    ifs->input_pos += len;
  }
  return len;
}

static void
close_ifs(struct include_file_stack *file, yyscan_t yyscanner)
{
  if (file->buffer)
    yy_delete_buffer(file->buffer, yyscanner);
  if ((file->fd >= 0) && file->up)
    close(file->fd);
}

static void
enter_ifs(struct include_file_stack *file, yyscan_t yyscanner)
{
  if (!file->buffer)
  {
    if (!file->source)
    {
      file->fd = open(file->file_name, O_RDONLY);
      if (file->fd < 0)
      {
        ifs = file->up;
        cf_error("Unable to open included file %s: %m", file->file_name);
      }
    }

    file->buffer = yy_create_buffer(NULL, YY_BUF_SIZE, yyscanner);
  }

  yy_switch_to_buffer(file->buffer, yyscanner);
}

static void
enter_source(struct include_file_stack *parent, const struct cf_source *source, yyscan_t yyscanner)
{
  ifs = push_ifs(parent);
  ifs->file_name = cfg_strdup(source->name);
  ifs->depth = parent->depth + 1;
  ifs->up = parent;
  ifs->source = source;
  enter_ifs(ifs, yyscanner);
}

void
cf_lex_free(struct cf_lexer *lexer)
{
  if (!lexer)
    return;

  for (struct include_file_stack *file = lexer->current; file; file = file->prev)
    close_ifs(file, lexer->scanner);

  yylex_destroy(lexer->scanner);
}

static int
cf_include(char *arg, int alen, yyscan_t yyscanner)
{
  struct cf_lexer *lexer = yyget_extra(yyscanner);
  struct include_file_stack *base = ifs;
  int depth = ifs->depth + 1;
  const char *pattern = arg;
  bool wildcard = strpbrk(arg, "?*[") != NULL;

  if (depth > MAX_INCLUDE_DEPTH)
    cf_error("Max include depth reached");

  if (*arg != '/')
  {
    size_t dlen = strlen(ifs->file_name);
    char *dir = tmp_allocu(dlen + 1);
    memcpy(dir, ifs->file_name, dlen + 1);
    const char *parent = dirname(dir);
    if (!parent)
      cf_error("Unable to resolve included file %s: %m", arg);

    char *combined = tmp_allocu((wildcard ? 3 : 1) * strlen(parent) + alen + 2);
    char *end = combined;
    for (; *parent; parent++)
    {
      /* Preserve literal parent directory characters in a glob pattern. */
      if (wildcard && strchr("?*[", *parent))
      {
        *end++ = '[';
        *end++ = *parent;
        *end++ = ']';
      }
      else
        *end++ = *parent;
    }
    *end++ = '/';
    memcpy(end, arg, alen + 1);
    pattern = combined;
  }

  if (lexer->head->source)
  {
    lexer->include_path = cfg_strdup(pattern);
    lexer->include_wildcard = wildcard;
    return 1;
  }

  if (!wildcard)
  {
    ifs = push_ifs(ifs);
    ifs->file_name = cfg_strdup(pattern);
    ifs->depth = depth;
    ifs->up = base;
    enter_ifs(ifs, yyscanner);
    return 0;
  }

  glob_t matches = {};
  int result = glob(pattern, GLOB_ERR | GLOB_NOESCAPE, NULL, &matches);
  if (result && result != GLOB_NOMATCH)
  {
    int error = result == GLOB_NOSPACE ? ENOMEM : errno;
    globfree(&matches);
    cf_error("Unable to match pattern %s: %M", pattern, error);
  }

  for (size_t i = matches.gl_pathc; i > 0; i--)
  {
    const char *name = matches.gl_pathv[i - 1];
    struct stat st;

    if (stat(name, &st) < 0)
    {
      int error = errno;
      const char *saved_name = cfg_strdup(name);
      globfree(&matches);
      ifs = base;
      cf_error("Unable to stat included file %s: %M", saved_name, error);
    }
    if (S_ISDIR(st.st_mode))
      continue;

    ifs = push_ifs(ifs);
    ifs->file_name = cfg_strdup(name);
    ifs->depth = depth;
    ifs->up = base;
  }

  globfree(&matches);
  if (ifs != base)
    enter_ifs(ifs, yyscanner);
  return 0;
}

static int
check_eof(yyscan_t yyscanner)
{
  struct cf_lexer *lexer = yyget_extra(yyscanner);
  if (ifs == lexer->head)
  {
    ifs->lino = 1;
    return 1;
  }

  struct include_file_stack *file = ifs;
  const struct cf_source *next = file->source ? file->source->next : NULL;
  ifs = file->prev;
  close_ifs(file, yyscanner);
  if (next)
    enter_source(ifs, next, yyscanner);
  else
    enter_ifs(ifs, yyscanner);
  return 0;
}

const char *
cf_lex_include_path(struct cf_lexer *lexer, bool *wildcard)
{
  *wildcard = lexer->include_wildcard;
  return lexer->include_path;
}

void
cf_lex_include_ready(struct cf_lexer *lexer, const struct cf_source *files, const char *error)
{
  lexer->include_path = NULL;
  lexer->include_files = files;
  lexer->include_error = error;
}

void
cf_lex_activate(struct cf_lexer *lexer, btime deadline)
{
  lexer->deadline = deadline;
  ifs = lexer->current;
}

void
cf_lex_suspend(struct cf_lexer *lexer)
{
  lexer->current = ifs;
  ifs = NULL;
  cf_text = NULL;
}

int
cf_lex_next(struct cf_lexer *lexer, YYSTYPE *value)
{
  if (lexer->include_error)
    cf_error("%s", lexer->include_error);

  if (lexer->include_files)
  {
    enter_source(ifs, lexer->include_files, lexer->scanner);
    lexer->include_files = NULL;
  }

  int token = cf_scan(value, lexer->scanner);
  cf_text = yyget_text(lexer->scanner);
  return token;
}

static inline void cf_swap_soft_scope(struct config *conf);

struct symbol *
cf_new_symbol(struct sym_scope *scope, pool *p, struct linpool *lp, const byte *c)
{
  if (scope->readonly)
    cf_error("Unknown symbol %s", c);

  struct symbol *s;

  uint l = strlen(c);
  if (l > SYM_MAX_LEN)
    cf_error("Symbol too long");

  s = lp_alloc(lp, sizeof(struct symbol) + l + 1);
  *s = (struct symbol) { .scope = scope, .class = SYM_VOID, };
  strcpy(s->name, c);

  if (!scope->hash.data)
    HASH_INIT(scope->hash, p, SYM_ORDER);

  HASH_INSERT2(scope->hash, SYM, p, s);

  if (new_config && (scope == new_config->root_scope))
    add_tail(&(new_config->symbols), &(s->n));

  return s;
}

/**
 * cf_find_symbol_scope - find a symbol by name
 * @scope: config scope
 * @c: symbol name
 *
 * This functions searches the symbol table in the scope @scope for a symbol of
 * given name. First it examines the current scope, then the underlying one
 * and so on until it either finds the symbol and returns a pointer to its
 * &symbol structure or reaches the end of the scope chain and returns %NULL to
 * signify no match.
 */
struct symbol *
cf_find_symbol_scope(const struct sym_scope *scope, const byte *c)
{
  struct symbol *s;

  /* Find the symbol here or anywhere below */
  while (scope)
    if (scope->hash.data && (s = HASH_FIND(scope->hash, SYM, c)))
      return s;
    else
      scope = scope->next;

  return NULL;
}

/**
 * cf_get_symbol - get a symbol by name
 * @c: symbol name
 *
 * This functions searches the symbol table of the currently parsed config
 * (@new_config) for a symbol of given name. It returns either the already
 * existing symbol or a newly allocated undefined (%SYM_VOID) symbol if no
 * existing symbol is found.
 */
struct symbol *
cf_get_symbol(struct config *conf, const byte *c)
{
  return cf_find_symbol_scope(conf->current_scope, c) ?: (
      cf_swap_soft_scope(conf),
      cf_new_symbol(conf->current_scope, conf->pool, conf->mem, c)
      );
}

/**
 * cf_localize_symbol - get the local instance of given symbol
 * @sym: the symbol to localize
 *
 * This functions finds the symbol that is local to current scope
 * for purposes of cf_define_symbol().
 */
struct symbol *
cf_localize_symbol(struct config *conf, struct symbol *sym)
{
  /* If the symbol type is void, it has been recently allocated just in this scope. */
  if (!sym->class)
    return sym;

  /* If the scope is the current, it is already defined in this scope. */
  if (cf_symbol_is_local(conf, sym))
    cf_error("Symbol '%s' already defined", sym->name);

  if (sym->class == SYM_KEYWORD)
    cf_warn("Symbol '%s' overrides existing keyword", sym->name);

  /* Not allocated here yet, doing it now. */
  cf_swap_soft_scope(conf);
  return cf_new_symbol(conf->current_scope, conf->pool, conf->mem, sym->name);
}

struct symbol *
cf_default_name(struct config *conf, char *template, int *counter)
{
  char buf[SYM_MAX_LEN];
  struct symbol *s;
  char *perc = strchr(template, '%');

  for(;;)
    {
      bsprintf(buf, template, ++(*counter));
      s = cf_get_symbol(conf, buf);
      if (s->class == SYM_VOID)
	return s;
      if (!perc)
	break;
    }
  cf_error("Unable to generate default name");
}

static enum yytokentype
cf_lex_symbol(const char *data, YYSTYPE *value)
{
  /* Have we defined such a symbol? */
  struct symbol *sym = cf_get_symbol(new_config, data);
  cf_lval.s = sym;

  switch (sym->class)
  {
    case SYM_KEYWORD:
    {
      int val = sym->keyword->value;
      if (val > 0) return val;
      cf_lval.i = -val;
      return ENUM_TOKEN;
    }
    case SYM_METHOD:
      return (sym->method->arg_num > 1) ? CF_SYM_METHOD_ARGS : CF_SYM_METHOD_BARE;
    case SYM_VOID:
      return CF_SYM_UNDEFINED;
    default:
      return CF_SYM_KNOWN;
  }
}

void f_type_methods_register(void);

/**
 * cf_lex_create - create a lexer for a configuration or CLI command
 * @is_cli: true if we're going to parse CLI command, false for configuration
 * @c: configuration structure
 * @source: previously read configuration data, or NULL for synchronous input
 */
struct cf_lexer *
cf_lex_create(int is_cli, struct config *c, const struct cf_source *source)
{
  if (!global_root_scope_pool)
  {
    global_root_scope_pool = rp_new(&root_pool, "Keywords pool");
    global_root_scope_linpool = lp_new(global_root_scope_pool);
    global_root_scope = lp_allocz(global_root_scope_linpool, sizeof(*global_root_scope));

    for (const struct keyword *k = keyword_list; k->name; k++)
    {
      struct symbol *sym = cf_new_symbol(global_root_scope, global_root_scope_pool, global_root_scope_linpool, k->name);
      sym->class = SYM_KEYWORD;
      sym->keyword = k;
    }

    global_root_scope->readonly = 1;

    f_type_methods_register();
  }

  struct cf_lexer *lexer = cfg_allocz(sizeof(*lexer));
  ifs = lexer->head = lexer->current = push_ifs(NULL);
  yyscan_t yyscanner;
  if (yylex_init_extra(lexer, &yyscanner))
    die("Cannot allocate configuration lexer: %m");
  lexer->scanner = yyscanner;
  struct yyguts_t *yyg = (struct yyguts_t *) yyscanner;
  if (!is_cli)
    {
      ifs->file_name = c->file_name;
      ifs->fd = c->file_fd;
      ifs->depth = 1;
      ifs->source = source;
    }

  yyrestart(NULL, yyscanner);
  ifs->buffer = YY_CURRENT_BUFFER;

  if (is_cli)
    BEGIN(CLI);
  else
    BEGIN(INITIAL);

  c->root_scope = c->current_scope = cfg_allocz(sizeof(struct sym_scope));
  c->root_scope->active = 1;

  if (is_cli)
    c->current_scope->next = config->root_scope;
  else
    c->current_scope->next = global_root_scope;

  return lexer;
}

/**
 * cf_push_scope - enter new scope
 * @sym: symbol representing scope name
 *
 * If we want to enter a new scope to process declarations inside
 * a nested block, we can just call cf_push_scope() to push a new
 * scope onto the scope stack which will cause all new symbols to be
 * defined in this scope and all existing symbols to be sought for
 * in all scopes stored on the stack.
 */
void
cf_push_scope(struct config *conf, struct symbol *sym)
{
  struct sym_scope *s = cfg_allocz(sizeof(struct sym_scope));

  s->next = conf->current_scope;
  conf->current_scope = s;
  s->active = 1;
  s->name = sym;
  s->slots = 0;
}

/**
 * cf_pop_scope - leave a scope
 *
 * cf_pop_scope() pops the topmost scope from the scope stack,
 * leaving all its symbols in the symbol table, but making them
 * invisible to the rest of the config.
 */
void
cf_pop_scope(struct config *conf)
{
  ASSERT(!conf->current_scope->soft_scopes);

  conf->current_scope->active = 0;
  conf->current_scope = conf->current_scope->next;

  ASSERT(conf->current_scope);
}

/**
 * cf_push_soft_scope - enter new soft scope
 *
 * If we want to enter a new anonymous scope that most likely will not contain
 * any symbols, we can use cf_push_soft_scope() insteas of cf_push_scope().
 * Such scope will be converted to a regular scope on first use.
 */
void
cf_push_soft_scope(struct config *conf)
{
  if (conf->current_scope->soft_scopes < 0xfe)
    conf->current_scope->soft_scopes++;
  else
    cf_push_block_scope(conf);
}

/**
 * cf_pop_soft_scope - leave a soft scope
 *
 * Leave a soft scope entered by cf_push_soft_scope().
 */
void
cf_pop_soft_scope(struct config *conf)
{
  if (conf->current_scope->soft_scopes)
    conf->current_scope->soft_scopes--;
  else
    cf_pop_block_scope(conf);
}

/**
 * cf_swap_soft_scope - convert soft scope to regular scope
 *
 * Soft scopes cannot hold symbols, so they must be converted to regular scopes
 * on first use. It is done automatically by cf_new_symbol().
 */
static inline void
cf_swap_soft_scope(struct config *conf)
{
  if (conf->current_scope->soft_scopes)
  {
    conf->current_scope->soft_scopes--;
    cf_push_block_scope(conf);
  }
}

/**
 * cf_symbol_class_name - get name of a symbol class
 * @sym: symbol
 *
 * This function returns a string representing the class
 * of the given symbol.
 */
char *
cf_symbol_class_name(struct symbol *sym)
{
  switch (sym->class)
    {
    case SYM_VOID:
      return "undefined";
    case SYM_PROTO:
      return "protocol";
    case SYM_TEMPLATE:
      return "protocol template";
    case SYM_FUNCTION:
      return "function";
    case SYM_FILTER:
      return "filter";
    case SYM_TABLE:
      return "routing table";
    case SYM_ATTRIBUTE:
      return "custom attribute";
    case SYM_MPLS_DOMAIN:
      return "MPLS domain";
    case SYM_MPLS_RANGE:
      return "MPLS label range";
    case SYM_CONSTANT_RANGE:
      return "constant";
    case SYM_VARIABLE_RANGE:
      return "variable";
    default:
      return "unknown type";
    }
}


/**
 * DOC: Parser
 *
 * Both the configuration and CLI commands are analyzed using a syntax
 * driven parser generated by the |bison| tool from a grammar which
 * is constructed from information gathered from grammar snippets by
 * the |gen_parser.m4| script.
 *
 * Grammar snippets are files (usually with extension |.Y|) contributed
 * by various BIRD modules in order to provide information about syntax of their
 * configuration and their CLI commands. Each snipped consists of several
 * sections, each of them starting with a special keyword: |CF_HDR| for
 * a list of |#include| directives needed by the C code, |CF_DEFINES|
 * for a list of C declarations, |CF_DECLS| for |bison| declarations
 * including keyword definitions specified as |CF_KEYWORDS|, |CF_GRAMMAR|
 * for the grammar rules, |CF_CODE| for auxiliary C code and finally
 * |CF_END| at the end of the snippet.
 *
 * To create references between the snippets, it's possible to define
 * multi-part rules by utilizing the |CF_ADDTO| macro which adds a new
 * alternative to a multi-part rule.
 *
 * CLI commands are defined using a |CF_CLI| macro. Its parameters are:
 * the list of keywords determining the command, the list of parameters,
 * help text for the parameters and help text for the command.
 *
 * Values of |enum| filter types can be defined using |CF_ENUM| with
 * the following parameters: name of filter type, prefix common for all
 * literals of this type and names of all the possible values.
 */
