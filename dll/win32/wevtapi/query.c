/*
 * PROJECT:     LiberNT Windows Event Log API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Queries, rendering and metadata over the classic event logs
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "windef.h"
#include "winbase.h"
#include "winreg.h"
#include "winnls.h"
#include "sddl.h"
#include "winevt.h"
#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(wevtapi);

#define EVENTLOG_KEY L"System\\CurrentControlSet\\Services\\EventLog"
#define EVT_OBJECT_MAGIC 0x4c547645
#define CLASSIC_KEYWORD        0x0080000000000000ULL
#define AUDIT_SUCCESS_KEYWORD  0x0020000000000000ULL
#define AUDIT_FAILURE_KEYWORD  0x0010000000000000ULL
#define MAX_INSERTS 99

enum evt_object_type
{
    EVT_OBJECT_QUERY = 1,
    EVT_OBJECT_EVENT,
    EVT_OBJECT_RENDER_CONTEXT,
    EVT_OBJECT_CHANNEL_ENUM,
    EVT_OBJECT_CHANNEL_CONFIG,
    EVT_OBJECT_PUBLISHER,
};

struct evt_object
{
    DWORD magic;
    enum evt_object_type type;
};

struct xnode
{
    const WCHAR *name;
    WCHAR *text;
    struct xnode *attrs;
    struct xnode *children;
    struct xnode *last_child;
    struct xnode *next;
};

enum xp_type { XP_OR, XP_AND, XP_CMP, XP_NUM, XP_STR, XP_PATH, XP_FUNC };
enum xp_op { XP_EQ, XP_NE, XP_LT, XP_LE, XP_GT, XP_GE };
enum xp_func { XP_FUNC_BAND, XP_FUNC_TIMEDIFF };

struct xp_step
{
    WCHAR *name;
    BOOL attr;
    struct xp_expr *pred;
    struct xp_step *next;
};

struct xp_expr
{
    enum xp_type type;
    enum xp_op op;
    enum xp_func func;
    struct xp_expr *left, *right;
    double num;
    WCHAR *str;
    struct xp_step *steps;
};

struct query_select
{
    WCHAR *path;
    BOOL file;
    BOOL suppress;
    UINT query_id;
    struct xp_expr *filter;
};

struct query
{
    struct evt_object obj;
    struct query_select *selects;
    UINT count, current;
    BOOL reverse;
    HANDLE log;
    BYTE *buf;
    DWORD buf_size, buf_used, buf_pos;
};

struct event
{
    struct evt_object obj;
    WCHAR *channel;
    UINT query_id;
    EVENTLOGRECORD *rec;
};

struct render_context
{
    struct evt_object obj;
    DWORD flags;
    UINT count;
    struct xp_expr **paths;
};

struct channel_enum
{
    struct evt_object obj;
    WCHAR **names;
    UINT count, pos;
};

struct channel_config
{
    struct evt_object obj;
    WCHAR *name;
};

struct publisher
{
    struct evt_object obj;
    WCHAR *name;
    WCHAR *event_files;
    WCHAR *category_files;
    WCHAR *parameter_files;
};

static void *alloc_object( enum evt_object_type type, SIZE_T size )
{
    struct evt_object *obj = calloc( 1, size );

    if (!obj)
    {
        SetLastError( ERROR_OUTOFMEMORY );
        return NULL;
    }
    obj->magic = EVT_OBJECT_MAGIC;
    obj->type = type;
    return obj;
}

static void *get_object( EVT_HANDLE handle, enum evt_object_type type )
{
    struct evt_object *obj = handle;

    if (!obj || obj->magic != EVT_OBJECT_MAGIC || (type && obj->type != type))
    {
        SetLastError( ERROR_INVALID_HANDLE );
        return NULL;
    }
    return obj;
}

static WCHAR *strdupW( const WCHAR *str )
{
    WCHAR *ret;
    SIZE_T len;

    if (!str) return NULL;
    len = (wcslen( str ) + 1) * sizeof(WCHAR);
    if ((ret = malloc( len ))) memcpy( ret, str, len );
    return ret;
}

static WCHAR *strndupW( const WCHAR *str, SIZE_T len )
{
    WCHAR *ret = malloc( (len + 1) * sizeof(WCHAR) );

    if (!ret) return NULL;
    memcpy( ret, str, len * sizeof(WCHAR) );
    ret[len] = 0;
    return ret;
}

/* Registry access to the classic logs */

static UINT enum_channels( WCHAR ***names )
{
    WCHAR name[256], **list = NULL, **tmp;
    UINT count = 0, i;
    DWORD len;
    HKEY key;

    *names = NULL;
    if (RegOpenKeyExW( HKEY_LOCAL_MACHINE, EVENTLOG_KEY, 0, KEY_READ, &key )) return 0;
    for (i = 0;; i++)
    {
        len = ARRAY_SIZE(name);
        if (RegEnumKeyExW( key, i, name, &len, NULL, NULL, NULL, NULL )) break;
        if (!(tmp = realloc( list, (count + 1) * sizeof(*list) ))) break;
        list = tmp;
        if (!(list[count] = strdupW( name ))) break;
        count++;
    }
    RegCloseKey( key );
    *names = list;
    return count;
}

static void free_names( WCHAR **names, UINT count )
{
    UINT i;

    for (i = 0; i < count; i++) free( names[i] );
    free( names );
}

static WCHAR *find_channel( const WCHAR *path )
{
    WCHAR **names, *ret = NULL;
    UINT count, i;

    count = enum_channels( &names );
    for (i = 0; i < count; i++)
    {
        if (!_wcsicmp( names[i], path ))
        {
            ret = strdupW( names[i] );
            break;
        }
    }
    free_names( names, count );
    return ret;
}

static HKEY open_channel_key( const WCHAR *channel )
{
    WCHAR path[MAX_PATH];
    HKEY key;

    swprintf( path, ARRAY_SIZE(path), EVENTLOG_KEY L"\\%s", channel );
    if (RegOpenKeyExW( HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key )) return NULL;
    return key;
}

static WCHAR *get_reg_string( HKEY key, const WCHAR *value, BOOL expand )
{
    DWORD type, size = 0, len;
    WCHAR *data, *ret;

    if (RegQueryValueExW( key, value, NULL, &type, NULL, &size ) || (type != REG_SZ && type != REG_EXPAND_SZ))
        return NULL;
    if (!(data = calloc( 1, size + sizeof(WCHAR) ))) return NULL;
    if (RegQueryValueExW( key, value, NULL, NULL, (BYTE *)data, &size ))
    {
        free( data );
        return NULL;
    }
    if (!expand || type != REG_EXPAND_SZ) return data;
    len = ExpandEnvironmentStringsW( data, NULL, 0 );
    if (len && (ret = malloc( len * sizeof(WCHAR) )) && ExpandEnvironmentStringsW( data, ret, len ))
    {
        free( data );
        return ret;
    }
    return data;
}

static BOOL get_reg_dword( HKEY key, const WCHAR *value, DWORD *ret )
{
    DWORD type, size = sizeof(*ret);

    return !RegQueryValueExW( key, value, NULL, &type, (BYTE *)ret, &size ) && type == REG_DWORD;
}

/* Event tree */

static struct xnode *xnode_add( struct xnode *parent, const WCHAR *name, const WCHAR *text )
{
    struct xnode *node = calloc( 1, sizeof(*node) );

    if (!node) return NULL;
    node->name = name;
    if (text && !(node->text = strdupW( text )))
    {
        free( node );
        return NULL;
    }
    if (parent)
    {
        if (parent->last_child) parent->last_child->next = node;
        else parent->children = node;
        parent->last_child = node;
    }
    return node;
}

static BOOL xnode_add_attr( struct xnode *node, const WCHAR *name, const WCHAR *text )
{
    struct xnode *attr, **tail;

    if (!node || !(attr = xnode_add( NULL, name, text ))) return FALSE;
    for (tail = &node->attrs; *tail; tail = &(*tail)->next) ;
    *tail = attr;
    return TRUE;
}

static void xnode_free( struct xnode *node )
{
    struct xnode *next;

    while (node)
    {
        next = node->next;
        xnode_free( node->attrs );
        xnode_free( node->children );
        free( node->text );
        free( node );
        node = next;
    }
}

static ULONGLONG record_filetime( const EVENTLOGRECORD *rec )
{
    return (ULONGLONG)rec->TimeGenerated * 10000000 + 116444736000000000ULL;
}

static BYTE record_level( const EVENTLOGRECORD *rec )
{
    switch (rec->EventType)
    {
    case EVENTLOG_ERROR_TYPE:         return 2;
    case EVENTLOG_WARNING_TYPE:       return 3;
    case EVENTLOG_AUDIT_SUCCESS:
    case EVENTLOG_AUDIT_FAILURE:      return 0;
    default:                          return 4;
    }
}

static ULONGLONG record_keywords( const EVENTLOGRECORD *rec )
{
    ULONGLONG ret = CLASSIC_KEYWORD;

    if (rec->EventType == EVENTLOG_AUDIT_SUCCESS) ret |= AUDIT_SUCCESS_KEYWORD;
    else if (rec->EventType == EVENTLOG_AUDIT_FAILURE) ret |= AUDIT_FAILURE_KEYWORD;
    return ret;
}

static const WCHAR *record_source( const EVENTLOGRECORD *rec )
{
    return (const WCHAR *)(rec + 1);
}

static const WCHAR *record_computer( const EVENTLOGRECORD *rec )
{
    const WCHAR *source = record_source( rec );
    return source + wcslen( source ) + 1;
}

static void format_systemtime( ULONGLONG time, WCHAR *buf, SIZE_T len )
{
    FILETIME ft;
    SYSTEMTIME st;

    ft.dwLowDateTime = (DWORD)time;
    ft.dwHighDateTime = (DWORD)(time >> 32);
    FileTimeToSystemTime( &ft, &st );
    swprintf( buf, len, L"%04u-%02u-%02uT%02u:%02u:%02u.%07uZ", st.wYear, st.wMonth, st.wDay,
              st.wHour, st.wMinute, st.wSecond, (UINT)(time % 10000000) );
}

static struct xnode *build_event_tree( const struct event *event )
{
    const EVENTLOGRECORD *rec = event->rec;
    struct xnode *doc, *root, *system, *node, *data;
    const WCHAR *str;
    WCHAR buf[64], *sid, *hex;
    const BYTE *bytes;
    DWORD i;
    BOOL ok = TRUE;

    if (!(doc = xnode_add( NULL, NULL, NULL ))) return NULL;
    if (!(root = xnode_add( doc, L"Event", NULL )) || !(system = xnode_add( root, L"System", NULL )))
        goto fail;

    ok &= xnode_add_attr( xnode_add( system, L"Provider", NULL ), L"Name", record_source( rec ) );
    swprintf( buf, ARRAY_SIZE(buf), L"%u", LOWORD(rec->EventID) );
    node = xnode_add( system, L"EventID", buf );
    swprintf( buf, ARRAY_SIZE(buf), L"%u", HIWORD(rec->EventID) );
    ok &= xnode_add_attr( node, L"Qualifiers", buf );
    ok &= xnode_add( system, L"Version", L"0" ) != NULL;
    swprintf( buf, ARRAY_SIZE(buf), L"%u", record_level( rec ) );
    ok &= xnode_add( system, L"Level", buf ) != NULL;
    swprintf( buf, ARRAY_SIZE(buf), L"%u", rec->EventCategory );
    ok &= xnode_add( system, L"Task", buf ) != NULL;
    ok &= xnode_add( system, L"Opcode", L"0" ) != NULL;
    swprintf( buf, ARRAY_SIZE(buf), L"0x%I64x", record_keywords( rec ) );
    ok &= xnode_add( system, L"Keywords", buf ) != NULL;
    format_systemtime( record_filetime( rec ), buf, ARRAY_SIZE(buf) );
    ok &= xnode_add_attr( xnode_add( system, L"TimeCreated", NULL ), L"SystemTime", buf );
    swprintf( buf, ARRAY_SIZE(buf), L"%u", rec->RecordNumber );
    ok &= xnode_add( system, L"EventRecordID", buf ) != NULL;
    ok &= xnode_add( system, L"Correlation", NULL ) != NULL;
    ok &= xnode_add( system, L"Execution", NULL ) != NULL;
    ok &= xnode_add( system, L"Channel", event->channel ) != NULL;
    ok &= xnode_add( system, L"Computer", record_computer( rec ) ) != NULL;
    if (!(node = xnode_add( system, L"Security", NULL ))) goto fail;
    if (rec->UserSidLength && ConvertSidToStringSidW( (PSID)((const BYTE *)rec + rec->UserSidOffset), &sid ))
    {
        ok &= xnode_add_attr( node, L"UserID", sid );
        LocalFree( sid );
    }

    if (!(data = xnode_add( root, L"EventData", NULL ))) goto fail;
    str = (const WCHAR *)((const BYTE *)rec + rec->StringOffset);
    for (i = 0; i < rec->NumStrings; i++)
    {
        ok &= xnode_add( data, L"Data", str ) != NULL;
        str += wcslen( str ) + 1;
    }
    if (rec->DataLength)
    {
        if (!(hex = malloc( (rec->DataLength * 2 + 1) * sizeof(WCHAR) ))) goto fail;
        bytes = (const BYTE *)rec + rec->DataOffset;
        for (i = 0; i < rec->DataLength; i++) swprintf( hex + i * 2, 3, L"%02X", bytes[i] );
        hex[rec->DataLength * 2] = 0;
        ok &= xnode_add( data, L"Binary", hex ) != NULL;
        free( hex );
    }
    if (ok) return doc;

fail:
    xnode_free( doc );
    return NULL;
}

/* Growable string */

struct strbuf
{
    WCHAR *buf;
    SIZE_T len, size;
    BOOL error;
};

static void strbuf_append( struct strbuf *sb, const WCHAR *str, SIZE_T len )
{
    WCHAR *tmp;
    SIZE_T size;

    if (sb->error) return;
    if (sb->len + len + 1 > sb->size)
    {
        size = max( sb->size * 2, sb->len + len + 1 );
        if (size < 256) size = 256;
        if (!(tmp = realloc( sb->buf, size * sizeof(WCHAR) )))
        {
            sb->error = TRUE;
            return;
        }
        sb->buf = tmp;
        sb->size = size;
    }
    memcpy( sb->buf + sb->len, str, len * sizeof(WCHAR) );
    sb->len += len;
    sb->buf[sb->len] = 0;
}

static void strbuf_puts( struct strbuf *sb, const WCHAR *str )
{
    strbuf_append( sb, str, wcslen( str ) );
}

static void strbuf_escape( struct strbuf *sb, const WCHAR *str )
{
    for (; *str; str++)
    {
        switch (*str)
        {
        case '&':  strbuf_puts( sb, L"&amp;" ); break;
        case '<':  strbuf_puts( sb, L"&lt;" ); break;
        case '>':  strbuf_puts( sb, L"&gt;" ); break;
        case '\'': strbuf_puts( sb, L"&apos;" ); break;
        case '"':  strbuf_puts( sb, L"&quot;" ); break;
        default:   strbuf_append( sb, str, 1 ); break;
        }
    }
}

static void write_xml( struct strbuf *sb, const struct xnode *node, BOOL root )
{
    const struct xnode *attr, *child;

    strbuf_puts( sb, L"<" );
    strbuf_puts( sb, node->name );
    if (root) strbuf_puts( sb, L" xmlns='http://schemas.microsoft.com/win/2004/08/events/event'" );
    for (attr = node->attrs; attr; attr = attr->next)
    {
        strbuf_puts( sb, L" " );
        strbuf_puts( sb, attr->name );
        strbuf_puts( sb, L"='" );
        strbuf_escape( sb, attr->text ? attr->text : L"" );
        strbuf_puts( sb, L"'" );
    }
    if (!node->children && !node->text)
    {
        strbuf_puts( sb, L"/>" );
        return;
    }
    strbuf_puts( sb, L">" );
    if (node->text) strbuf_escape( sb, node->text );
    for (child = node->children; child; child = child->next) write_xml( sb, child, FALSE );
    strbuf_puts( sb, L"</" );
    strbuf_puts( sb, node->name );
    strbuf_puts( sb, L">" );
}

/* XPath subset used by event queries */

struct xp_parser
{
    const WCHAR *p;
    BOOL error;
};

static void xp_free( struct xp_expr *expr );

static void xp_free_steps( struct xp_step *step )
{
    struct xp_step *next;

    while (step)
    {
        next = step->next;
        xp_free( step->pred );
        free( step->name );
        free( step );
        step = next;
    }
}

static void xp_free( struct xp_expr *expr )
{
    if (!expr) return;
    xp_free( expr->left );
    xp_free( expr->right );
    xp_free_steps( expr->steps );
    free( expr->str );
    free( expr );
}

static struct xp_expr *xp_new( struct xp_parser *parser, enum xp_type type )
{
    struct xp_expr *expr = calloc( 1, sizeof(*expr) );

    if (!expr) parser->error = TRUE;
    else expr->type = type;
    return expr;
}

static void xp_skip_ws( struct xp_parser *parser )
{
    while (*parser->p == ' ' || *parser->p == '\t' || *parser->p == '\r' || *parser->p == '\n') parser->p++;
}

static BOOL xp_is_name_char( WCHAR c )
{
    return iswalnum( c ) || c == '_' || c == '-' || c == '.' || c == ':';
}

static BOOL xp_match_word( struct xp_parser *parser, const WCHAR *word )
{
    SIZE_T len = wcslen( word );

    xp_skip_ws( parser );
    if (wcsncmp( parser->p, word, len ) || xp_is_name_char( parser->p[len] )) return FALSE;
    parser->p += len;
    return TRUE;
}

static BOOL xp_match( struct xp_parser *parser, WCHAR c )
{
    xp_skip_ws( parser );
    if (*parser->p != c) return FALSE;
    parser->p++;
    return TRUE;
}

static struct xp_expr *xp_parse_or( struct xp_parser *parser );

static WCHAR *xp_parse_name( struct xp_parser *parser )
{
    const WCHAR *start = parser->p;

    if (*parser->p == '*')
    {
        parser->p++;
        return strdupW( L"*" );
    }
    if (!iswalpha( *parser->p ) && *parser->p != '_') return NULL;
    while (xp_is_name_char( *parser->p )) parser->p++;
    return strndupW( start, parser->p - start );
}

static struct xp_expr *xp_parse_path( struct xp_parser *parser )
{
    struct xp_expr *expr, *pred, *and;
    struct xp_step **tail, *step = NULL;

    if (!(expr = xp_new( parser, XP_PATH ))) return NULL;
    tail = &expr->steps;
    do
    {
        xp_skip_ws( parser );
        if (!(step = calloc( 1, sizeof(*step) )))
        {
            parser->error = TRUE;
            break;
        }
        *tail = step;
        tail = &step->next;
        if (*parser->p == '@')
        {
            step->attr = TRUE;
            parser->p++;
        }
        if (!(step->name = xp_parse_name( parser )))
        {
            parser->error = TRUE;
            break;
        }
        while (!step->attr && xp_match( parser, '[' ))
        {
            pred = xp_parse_or( parser );
            if (!xp_match( parser, ']' )) parser->error = TRUE;
            if (parser->error)
            {
                xp_free( pred );
                break;
            }
            if (!step->pred) step->pred = pred;
            else if ((and = xp_new( parser, XP_AND )))
            {
                and->left = step->pred;
                and->right = pred;
                step->pred = and;
            }
            else xp_free( pred );
        }
    } while (!parser->error && !step->attr && xp_match( parser, '/' ));
    return expr;
}

static struct xp_expr *xp_parse_primary( struct xp_parser *parser )
{
    struct xp_expr *expr;
    const WCHAR *start;
    WCHAR quote, *end;

    xp_skip_ws( parser );
    if (*parser->p == '(')
    {
        parser->p++;
        expr = xp_parse_or( parser );
        if (!xp_match( parser, ')' )) parser->error = TRUE;
        return expr;
    }
    if (iswdigit( *parser->p ) || (*parser->p == '-' && iswdigit( parser->p[1] )))
    {
        if (!(expr = xp_new( parser, XP_NUM ))) return NULL;
        if (parser->p[0] == '0' && (parser->p[1] == 'x' || parser->p[1] == 'X'))
            expr->num = (double)_wcstoui64( parser->p, &end, 16 );
        else
            expr->num = wcstod( parser->p, &end );
        parser->p = end;
        return expr;
    }
    if (*parser->p == '\'' || *parser->p == '"')
    {
        quote = *parser->p++;
        start = parser->p;
        while (*parser->p && *parser->p != quote) parser->p++;
        if (!*parser->p)
        {
            parser->error = TRUE;
            return NULL;
        }
        if ((expr = xp_new( parser, XP_STR )) && !(expr->str = strndupW( start, parser->p - start )))
            parser->error = TRUE;
        parser->p++;
        return expr;
    }
    start = parser->p;
    if (iswalpha( *parser->p ))
    {
        while (xp_is_name_char( *parser->p )) parser->p++;
        end = (WCHAR *)parser->p;
        xp_skip_ws( parser );
        if (*parser->p == '(')
        {
            parser->p++;
            if (!(expr = xp_new( parser, XP_FUNC ))) return NULL;
            if (end - start == 4 && !wcsncmp( start, L"band", 4 ))
            {
                expr->func = XP_FUNC_BAND;
                expr->left = xp_parse_or( parser );
                if (!xp_match( parser, ',' )) parser->error = TRUE;
                else expr->right = xp_parse_or( parser );
            }
            else if (end - start == 8 && !wcsncmp( start, L"timediff", 8 ))
            {
                expr->func = XP_FUNC_TIMEDIFF;
                expr->left = xp_parse_or( parser );
            }
            else parser->error = TRUE;
            if (!xp_match( parser, ')' )) parser->error = TRUE;
            return expr;
        }
        parser->p = start;
    }
    if (*parser->p == '*' || *parser->p == '@' || iswalpha( *parser->p ) || *parser->p == '_')
        return xp_parse_path( parser );
    parser->error = TRUE;
    return NULL;
}

static struct xp_expr *xp_parse_cmp( struct xp_parser *parser )
{
    struct xp_expr *left, *expr;
    enum xp_op op;

    left = xp_parse_primary( parser );
    if (parser->error) return left;
    xp_skip_ws( parser );
    if (parser->p[0] == '!' && parser->p[1] == '=') { op = XP_NE; parser->p += 2; }
    else if (parser->p[0] == '<' && parser->p[1] == '=') { op = XP_LE; parser->p += 2; }
    else if (parser->p[0] == '>' && parser->p[1] == '=') { op = XP_GE; parser->p += 2; }
    else if (parser->p[0] == '=') { op = XP_EQ; parser->p++; }
    else if (parser->p[0] == '<') { op = XP_LT; parser->p++; }
    else if (parser->p[0] == '>') { op = XP_GT; parser->p++; }
    else return left;

    if (!(expr = xp_new( parser, XP_CMP ))) return left;
    expr->op = op;
    expr->left = left;
    expr->right = xp_parse_primary( parser );
    return expr;
}

static struct xp_expr *xp_parse_and( struct xp_parser *parser )
{
    struct xp_expr *left = xp_parse_cmp( parser ), *expr;

    while (!parser->error && xp_match_word( parser, L"and" ))
    {
        if (!(expr = xp_new( parser, XP_AND ))) break;
        expr->left = left;
        expr->right = xp_parse_cmp( parser );
        left = expr;
    }
    return left;
}

static struct xp_expr *xp_parse_or( struct xp_parser *parser )
{
    struct xp_expr *left = xp_parse_and( parser ), *expr;

    while (!parser->error && xp_match_word( parser, L"or" ))
    {
        if (!(expr = xp_new( parser, XP_OR ))) break;
        expr->left = left;
        expr->right = xp_parse_and( parser );
        left = expr;
    }
    return left;
}

static struct xp_expr *xp_parse( const WCHAR *str )
{
    struct xp_parser parser;
    struct xp_expr *expr;

    parser.p = str;
    parser.error = FALSE;
    expr = xp_parse_path( &parser );
    xp_skip_ws( &parser );
    if (parser.error || *parser.p)
    {
        WARN( "unsupported query %s at %s\n", debugstr_w(str), debugstr_w(parser.p) );
        xp_free( expr );
        return NULL;
    }
    return expr;
}

struct xp_value
{
    BOOL is_num;
    double num;
    struct xnode **nodes;
    UINT count;
    const WCHAR *str;
};

static BOOL xp_eval_bool( const struct xp_expr *expr, struct xnode *ctx );

static BOOL xp_nodes_add( struct xp_value *val, struct xnode *node )
{
    struct xnode **tmp;

    if (!(tmp = realloc( val->nodes, (val->count + 1) * sizeof(*tmp) ))) return FALSE;
    val->nodes = tmp;
    val->nodes[val->count++] = node;
    return TRUE;
}

static void xp_eval_path( const struct xp_step *step, struct xnode *ctx, struct xp_value *val )
{
    struct xnode *node;

    for (node = step->attr ? ctx->attrs : ctx->children; node; node = node->next)
    {
        if (wcscmp( step->name, L"*" ) && wcscmp( step->name, node->name )) continue;
        if (step->pred && !xp_eval_bool( step->pred, node )) continue;
        if (step->next) xp_eval_path( step->next, node, val );
        else xp_nodes_add( val, node );
    }
}

static BOOL xp_parse_number( const WCHAR *str, double *num )
{
    WCHAR *end;

    if (!str) return FALSE;
    while (*str == ' ') str++;
    if (!*str) return FALSE;
    if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) *num = (double)_wcstoui64( str, &end, 16 );
    else *num = wcstod( str, &end );
    return !*end;
}

static ULONGLONG xp_to_u64( const WCHAR *str )
{
    if (!str) return 0;
    if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) return _wcstoui64( str, NULL, 16 );
    return _wcstoui64( str, NULL, 10 );
}

static BOOL xp_parse_time( const WCHAR *str, ULONGLONG *ret )
{
    SYSTEMTIME st = {0};
    FILETIME ft;
    UINT year, month, day, hour, minute, second;
    double fraction = 0.0;
    const WCHAR *p;

    if (!str || swscanf( str, L"%u-%u-%uT%u:%u:%u", &year, &month, &day, &hour, &minute, &second ) != 6)
        return FALSE;
    st.wYear = year;
    st.wMonth = month;
    st.wDay = day;
    st.wHour = hour;
    st.wMinute = minute;
    st.wSecond = second;
    if (!SystemTimeToFileTime( &st, &ft )) return FALSE;
    if ((p = wcschr( str, '.' ))) fraction = wcstod( p, NULL );
    *ret = ((ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime) + (ULONGLONG)(fraction * 10000000.0);
    return TRUE;
}

static void xp_eval_value( const struct xp_expr *expr, struct xnode *ctx, struct xp_value *val )
{
    struct xp_value arg1 = {0}, arg2 = {0};
    ULONGLONG a, b, now, time;
    FILETIME ft;

    memset( val, 0, sizeof(*val) );
    switch (expr->type)
    {
    case XP_NUM:
        val->is_num = TRUE;
        val->num = expr->num;
        break;
    case XP_STR:
        val->str = expr->str;
        break;
    case XP_PATH:
        xp_eval_path( expr->steps, ctx, val );
        break;
    case XP_FUNC:
        val->is_num = TRUE;
        xp_eval_value( expr->left, ctx, &arg1 );
        if (expr->func == XP_FUNC_BAND)
        {
            xp_eval_value( expr->right, ctx, &arg2 );
            a = arg1.is_num ? (ULONGLONG)arg1.num : xp_to_u64( arg1.count ? arg1.nodes[0]->text : arg1.str );
            b = arg2.is_num ? (ULONGLONG)arg2.num : xp_to_u64( arg2.count ? arg2.nodes[0]->text : arg2.str );
            val->num = (double)(a & b);
        }
        else
        {
            GetSystemTimeAsFileTime( &ft );
            now = (ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
            if (xp_parse_time( arg1.count ? arg1.nodes[0]->text : arg1.str, &time ) && now >= time)
                val->num = (double)((now - time) / 10000);
            else
                val->num = 0;
        }
        free( arg1.nodes );
        free( arg2.nodes );
        break;
    default:
        val->is_num = TRUE;
        val->num = xp_eval_bool( expr, ctx ) ? 1 : 0;
        break;
    }
}

static BOOL xp_compare_num( double a, double b, enum xp_op op )
{
    switch (op)
    {
    case XP_EQ: return a == b;
    case XP_NE: return a != b;
    case XP_LT: return a < b;
    case XP_LE: return a <= b;
    case XP_GT: return a > b;
    default:    return a >= b;
    }
}

static UINT xp_item_count( const struct xp_value *val )
{
    if (val->is_num || val->str) return 1;
    return val->count;
}

static const WCHAR *xp_item( const struct xp_value *val, UINT index )
{
    const WCHAR *str = val->str ? val->str : val->nodes[index]->text;
    return str ? str : L"";
}

static BOOL xp_compare_items( const struct xp_value *left, UINT i, const struct xp_value *right, UINT j, enum xp_op op )
{
    double a, b;
    BOOL left_num, right_num;

    if (left->is_num) { a = left->num; left_num = TRUE; }
    else left_num = xp_parse_number( xp_item( left, i ), &a );
    if (right->is_num) { b = right->num; right_num = TRUE; }
    else right_num = xp_parse_number( xp_item( right, j ), &b );

    if (left->is_num || right->is_num || (op != XP_EQ && op != XP_NE && left_num && right_num))
    {
        if (!left_num || !right_num) return op == XP_NE;
        return xp_compare_num( a, b, op );
    }
    return xp_compare_num( wcscmp( xp_item( left, i ), xp_item( right, j ) ), 0, op );
}

static BOOL xp_compare( const struct xp_value *left, const struct xp_value *right, enum xp_op op )
{
    UINT i, j, lcount = xp_item_count( left ), rcount = xp_item_count( right );

    for (i = 0; i < lcount; i++)
        for (j = 0; j < rcount; j++)
            if (xp_compare_items( left, i, right, j, op )) return TRUE;
    return FALSE;
}

static BOOL xp_eval_bool( const struct xp_expr *expr, struct xnode *ctx )
{
    struct xp_value left, right;
    BOOL ret;

    switch (expr->type)
    {
    case XP_OR:
        return xp_eval_bool( expr->left, ctx ) || xp_eval_bool( expr->right, ctx );
    case XP_AND:
        return xp_eval_bool( expr->left, ctx ) && xp_eval_bool( expr->right, ctx );
    case XP_CMP:
        xp_eval_value( expr->left, ctx, &left );
        xp_eval_value( expr->right, ctx, &right );
        ret = xp_compare( &left, &right, expr->op );
        free( left.nodes );
        free( right.nodes );
        return ret;
    default:
        xp_eval_value( expr, ctx, &left );
        if (left.is_num) ret = left.num != 0;
        else if (left.str) ret = left.str[0] != 0;
        else ret = left.count != 0;
        free( left.nodes );
        return ret;
    }
}

/* Structured queries */

static WCHAR *xml_unescape( const WCHAR *str, SIZE_T len )
{
    static const struct { const WCHAR *name; WCHAR c; } entities[] =
    {
        { L"&lt;", '<' }, { L"&gt;", '>' }, { L"&amp;", '&' }, { L"&apos;", '\'' }, { L"&quot;", '"' },
    };
    WCHAR *ret = malloc( (len + 1) * sizeof(WCHAR) ), *dst = ret;
    const WCHAR *end = str + len;
    UINT i;

    if (!ret) return NULL;
    while (str < end)
    {
        if (*str == '&')
        {
            for (i = 0; i < ARRAY_SIZE(entities); i++)
            {
                SIZE_T elen = wcslen( entities[i].name );
                if (end - str >= elen && !wcsncmp( str, entities[i].name, elen ))
                {
                    *dst++ = entities[i].c;
                    str += elen;
                    break;
                }
            }
            if (i < ARRAY_SIZE(entities)) continue;
        }
        *dst++ = *str++;
    }
    *dst = 0;
    return ret;
}

static WCHAR *xml_get_attr( const WCHAR *tag, const WCHAR *tag_end, const WCHAR *name )
{
    SIZE_T len = wcslen( name );
    const WCHAR *p, *start;
    WCHAR quote;

    for (p = tag; p + len < tag_end; p++)
    {
        if ((p[-1] != ' ' && p[-1] != '\t' && p[-1] != '\r' && p[-1] != '\n') || wcsncmp( p, name, len )) continue;
        start = p + len;
        while (*start == ' ') start++;
        if (*start++ != '=') continue;
        while (*start == ' ') start++;
        if (*start != '"' && *start != '\'') continue;
        quote = *start++;
        for (p = start; p < tag_end && *p != quote; p++) ;
        return xml_unescape( start, p - start );
    }
    return NULL;
}

static BOOL is_file_path( const WCHAR **path )
{
    if (_wcsnicmp( *path, L"file://", 7 )) return FALSE;
    *path += 7;
    return TRUE;
}

static DWORD query_add_select( struct query *query, const WCHAR *path, BOOL file, const WCHAR *xpath,
                               BOOL suppress, UINT query_id )
{
    struct query_select *tmp, *select;
    WCHAR *canonical;

    if (!(tmp = realloc( query->selects, (query->count + 1) * sizeof(*tmp) ))) return ERROR_OUTOFMEMORY;
    query->selects = tmp;
    select = &query->selects[query->count];
    memset( select, 0, sizeof(*select) );

    if (!path) return ERROR_EVT_INVALID_QUERY;
    if (!file && is_file_path( &path )) file = TRUE;
    if (file) canonical = strdupW( path );
    else if (!(canonical = find_channel( path ))) return ERROR_EVT_CHANNEL_NOT_FOUND;
    if (!canonical) return ERROR_OUTOFMEMORY;
    select->path = canonical;
    if (!(select->filter = xp_parse( xpath ? xpath : L"*" )))
    {
        free( canonical );
        return ERROR_EVT_INVALID_QUERY;
    }
    select->file = file;
    select->suppress = suppress;
    select->query_id = query_id;
    query->count++;
    return ERROR_SUCCESS;
}

static DWORD parse_structured_query( struct query *query, const WCHAR *xml, BOOL file )
{
    const WCHAR *p = xml, *tag, *tag_end, *text, *close;
    WCHAR *query_path = NULL, *path, *xpath, *id;
    UINT query_id = 0;
    DWORD ret = ERROR_SUCCESS;
    BOOL suppress;

    while (!ret && (p = wcschr( p, '<' )))
    {
        tag = p + 1;
        if (!(tag_end = wcschr( tag, '>' ))) return ERROR_EVT_MALFORMED_XML_TEXT;
        p = tag_end + 1;
        if (!wcsncmp( tag, L"Query", 5 ) && !xp_is_name_char( tag[5] ))
        {
            free( query_path );
            query_path = xml_get_attr( tag, tag_end, L"Path" );
            query_id = (id = xml_get_attr( tag, tag_end, L"Id" )) ? wcstoul( id, NULL, 10 ) : 0;
            free( id );
        }
        else if ((!wcsncmp( tag, L"Select", 6 ) && !xp_is_name_char( tag[6] )) ||
                 (!wcsncmp( tag, L"Suppress", 8 ) && !xp_is_name_char( tag[8] )))
        {
            suppress = tag[1] == 'u';
            text = p;
            if (!(close = wcsstr( text, suppress ? L"</Suppress" : L"</Select" ))) return ERROR_EVT_MALFORMED_XML_TEXT;
            p = close;
            path = xml_get_attr( tag, tag_end, L"Path" );
            xpath = xml_unescape( text, close - text );
            ret = query_add_select( query, path ? path : query_path, file, xpath, suppress, query_id );
            free( path );
            free( xpath );
        }
    }
    free( query_path );
    if (!ret && !query->count) ret = ERROR_EVT_INVALID_QUERY;
    return ret;
}

static void close_query_log( struct query *query )
{
    if (query->log) CloseEventLog( query->log );
    query->log = NULL;
    query->buf_used = query->buf_pos = 0;
}

static BOOL is_suppressed( struct query *query, const WCHAR *path, struct xnode *tree )
{
    UINT i;

    for (i = 0; i < query->count; i++)
    {
        if (!query->selects[i].suppress || _wcsicmp( query->selects[i].path, path )) continue;
        if (xp_eval_bool( query->selects[i].filter, tree )) return TRUE;
    }
    return FALSE;
}

static DWORD query_next_event( struct query *query, struct event **ret )
{
    struct query_select *select;
    EVENTLOGRECORD *rec;
    struct xnode *tree;
    struct event *event;
    DWORD read, needed, err;
    BYTE *tmp;
    BOOL match;

    for (;;)
    {
        while (query->current < query->count && query->selects[query->current].suppress) query->current++;
        if (query->current >= query->count) return ERROR_NO_MORE_ITEMS;
        select = &query->selects[query->current];

        if (!query->log)
        {
            query->log = select->file ? OpenBackupEventLogW( NULL, select->path ) : OpenEventLogW( NULL, select->path );
            if (!query->log) return GetLastError();
        }
        if (query->buf_pos >= query->buf_used)
        {
            if (!ReadEventLogW( query->log, EVENTLOG_SEQUENTIAL_READ |
                                (query->reverse ? EVENTLOG_BACKWARDS_READ : EVENTLOG_FORWARDS_READ),
                                0, query->buf, query->buf_size, &read, &needed ))
            {
                err = GetLastError();
                if (err == ERROR_INSUFFICIENT_BUFFER && needed > query->buf_size)
                {
                    if (!(tmp = realloc( query->buf, needed ))) return ERROR_OUTOFMEMORY;
                    query->buf = tmp;
                    query->buf_size = needed;
                    continue;
                }
                if (err != ERROR_HANDLE_EOF) return err;
                close_query_log( query );
                query->current++;
                continue;
            }
            query->buf_used = read;
            query->buf_pos = 0;
            if (!read)
            {
                close_query_log( query );
                query->current++;
                continue;
            }
        }

        rec = (EVENTLOGRECORD *)(query->buf + query->buf_pos);
        if (rec->Length < sizeof(*rec) || rec->Length > query->buf_used - query->buf_pos)
        {
            query->buf_pos = query->buf_used;
            continue;
        }
        query->buf_pos += rec->Length;

        if (!(event = alloc_object( EVT_OBJECT_EVENT, sizeof(*event) ))) return ERROR_OUTOFMEMORY;
        event->query_id = select->query_id;
        if (!(event->channel = strdupW( select->path )) || !(event->rec = malloc( rec->Length )))
        {
            free( event->channel );
            free( event );
            return ERROR_OUTOFMEMORY;
        }
        memcpy( event->rec, rec, rec->Length );

        if (!(tree = build_event_tree( event )))
        {
            free( event->rec );
            free( event->channel );
            free( event );
            return ERROR_OUTOFMEMORY;
        }
        match = xp_eval_bool( select->filter, tree ) && !is_suppressed( query, select->path, tree );
        xnode_free( tree );
        if (match)
        {
            *ret = event;
            return ERROR_SUCCESS;
        }
        event->obj.magic = 0;
        free( event->rec );
        free( event->channel );
        free( event );
    }
}

static void free_query( struct query *query )
{
    UINT i;

    close_query_log( query );
    for (i = 0; i < query->count; i++)
    {
        free( query->selects[i].path );
        xp_free( query->selects[i].filter );
    }
    free( query->selects );
    free( query->buf );
}

EVT_HANDLE WINAPI EvtQuery( EVT_HANDLE session, const WCHAR *path, const WCHAR *query_str, DWORD flags )
{
    struct query *query;
    const WCHAR *p;
    BOOL file;
    DWORD err;

    TRACE( "(%p %s %s %#lx)\n", session, debugstr_w(path), debugstr_w(query_str), flags );

    if (session) FIXME( "remote sessions not supported\n" );
    if ((flags & (EvtQueryChannelPath | EvtQueryFilePath)) == (EvtQueryChannelPath | EvtQueryFilePath) ||
        (flags & (EvtQueryForwardDirection | EvtQueryReverseDirection)) ==
            (EvtQueryForwardDirection | EvtQueryReverseDirection))
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return NULL;
    }
    file = (flags & EvtQueryFilePath) != 0;

    if (!(query = alloc_object( EVT_OBJECT_QUERY, sizeof(*query) ))) return NULL;
    query->reverse = (flags & EvtQueryReverseDirection) != 0;
    query->buf_size = 0x10000;
    if (!(query->buf = malloc( query->buf_size )))
    {
        free( query );
        SetLastError( ERROR_OUTOFMEMORY );
        return NULL;
    }

    for (p = query_str; p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'); p++) ;
    if (p && *p == '<') err = parse_structured_query( query, p, file );
    else if (!path) err = ERROR_EVT_INVALID_QUERY;
    else err = query_add_select( query, path, file, query_str, FALSE, 0 );

    if (err)
    {
        free_query( query );
        free( query );
        SetLastError( err );
        return NULL;
    }
    return query;
}

BOOL WINAPI EvtNext( EVT_HANDLE result_set, DWORD size, EVT_HANDLE *array, DWORD timeout, DWORD flags,
                     DWORD *ret_count )
{
    struct query *query;
    struct event *event;
    DWORD count = 0, err = ERROR_SUCCESS;

    TRACE( "(%p %lu %p %lu %#lx %p)\n", result_set, size, array, timeout, flags, ret_count );

    if (!(query = get_object( result_set, EVT_OBJECT_QUERY ))) return FALSE;
    if (!array || !ret_count || flags)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    while (count < size && !(err = query_next_event( query, &event ))) array[count++] = event;
    *ret_count = count;
    if (count) return TRUE;
    SetLastError( err ? err : ERROR_NO_MORE_ITEMS );
    return FALSE;
}

BOOL WINAPI EvtGetEventInfo( EVT_HANDLE handle, EVT_EVENT_PROPERTY_ID id, DWORD size, EVT_VARIANT *buffer,
                             DWORD *used )
{
    struct event *event;
    DWORD needed;

    TRACE( "(%p %u %lu %p %p)\n", handle, id, size, buffer, used );

    if (!(event = get_object( handle, EVT_OBJECT_EVENT ))) return FALSE;
    if (!used)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    switch (id)
    {
    case EvtEventQueryIDs:
        *used = needed = sizeof(EVT_VARIANT) + sizeof(INT32);
        if (size < needed || !buffer) break;
        buffer->Int32Arr = (INT32 *)(buffer + 1);
        buffer->Int32Arr[0] = event->query_id;
        buffer->Count = 1;
        buffer->Type = EvtVarTypeInt32 | EVT_VARIANT_TYPE_ARRAY;
        return TRUE;
    case EvtEventPath:
        *used = needed = sizeof(EVT_VARIANT) + (wcslen( event->channel ) + 1) * sizeof(WCHAR);
        if (size < needed || !buffer) break;
        wcscpy( (WCHAR *)(buffer + 1), event->channel );
        buffer->StringVal = (WCHAR *)(buffer + 1);
        buffer->Count = 0;
        buffer->Type = EvtVarTypeString;
        return TRUE;
    default:
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    SetLastError( ERROR_INSUFFICIENT_BUFFER );
    return FALSE;
}

/* Rendering */

struct variant_builder
{
    EVT_VARIANT *vars;
    UINT count;
    BYTE *data;
    DWORD data_len;
    BOOL error;
};

static EVT_VARIANT *builder_add( struct variant_builder *vb, DWORD type )
{
    EVT_VARIANT *tmp;

    if (vb->error) return NULL;
    if (!(tmp = realloc( vb->vars, (vb->count + 1) * sizeof(*tmp) )))
    {
        vb->error = TRUE;
        return NULL;
    }
    vb->vars = tmp;
    memset( &vb->vars[vb->count], 0, sizeof(*vb->vars) );
    vb->vars[vb->count].Type = type;
    return &vb->vars[vb->count++];
}

static void builder_add_data( struct variant_builder *vb, DWORD type, const void *data, DWORD len, DWORD count )
{
    EVT_VARIANT *var;
    DWORD offset = (vb->data_len + 7) & ~7;
    BYTE *tmp;

    if (!(var = builder_add( vb, type ))) return;
    if (!(tmp = realloc( vb->data, offset + len )))
    {
        vb->error = TRUE;
        return;
    }
    vb->data = tmp;
    memset( vb->data + vb->data_len, 0, offset - vb->data_len );
    memcpy( vb->data + offset, data, len );
    vb->data_len = offset + len;
    var->SizeTVal = offset;
    var->Count = count;
}

static void builder_add_string( struct variant_builder *vb, const WCHAR *str )
{
    if (!str) builder_add( vb, EvtVarTypeNull );
    else builder_add_data( vb, EvtVarTypeString, str, (wcslen( str ) + 1) * sizeof(WCHAR), 0 );
}

static BOOL builder_finish( struct variant_builder *vb, DWORD size, void *buffer, DWORD *used, DWORD *count )
{
    DWORD vars_size = vb->count * sizeof(EVT_VARIANT), total = vars_size + vb->data_len;
    EVT_VARIANT *vars = buffer;
    UINT i;

    if (vb->error)
    {
        SetLastError( ERROR_OUTOFMEMORY );
        return FALSE;
    }
    *used = total;
    *count = vb->count;
    if (size < total || !buffer)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    memcpy( vars, vb->vars, vars_size );
    memcpy( (BYTE *)buffer + vars_size, vb->data, vb->data_len );
    for (i = 0; i < vb->count; i++)
    {
        switch (vars[i].Type & EVT_VARIANT_TYPE_MASK)
        {
        case EvtVarTypeString:
        case EvtVarTypeBinary:
        case EvtVarTypeGuid:
        case EvtVarTypeSid:
            vars[i].BinaryVal = (BYTE *)buffer + vars_size + vars[i].SizeTVal;
            break;
        }
    }
    return TRUE;
}

static void render_system( struct variant_builder *vb, const struct event *event )
{
    const EVENTLOGRECORD *rec = event->rec;
    EVT_VARIANT *var;
    PSID sid;

    builder_add_string( vb, record_source( rec ) );
    builder_add( vb, EvtVarTypeNull );
    if ((var = builder_add( vb, EvtVarTypeUInt16 ))) var->UInt16Val = LOWORD(rec->EventID);
    if ((var = builder_add( vb, EvtVarTypeUInt16 ))) var->UInt16Val = HIWORD(rec->EventID);
    if ((var = builder_add( vb, EvtVarTypeByte ))) var->ByteVal = record_level( rec );
    if ((var = builder_add( vb, EvtVarTypeUInt16 ))) var->UInt16Val = rec->EventCategory;
    if ((var = builder_add( vb, EvtVarTypeByte ))) var->ByteVal = 0;
    if ((var = builder_add( vb, EvtVarTypeHexInt64 ))) var->UInt64Val = record_keywords( rec );
    if ((var = builder_add( vb, EvtVarTypeFileTime ))) var->FileTimeVal = record_filetime( rec );
    if ((var = builder_add( vb, EvtVarTypeUInt64 ))) var->UInt64Val = rec->RecordNumber;
    builder_add( vb, EvtVarTypeNull );
    builder_add( vb, EvtVarTypeNull );
    builder_add( vb, EvtVarTypeNull );
    builder_add( vb, EvtVarTypeNull );
    builder_add_string( vb, event->channel );
    builder_add_string( vb, record_computer( rec ) );
    sid = (PSID)((const BYTE *)rec + rec->UserSidOffset);
    if (rec->UserSidLength && IsValidSid( sid ))
        builder_add_data( vb, EvtVarTypeSid, sid, GetLengthSid( sid ), 0 );
    else
        builder_add( vb, EvtVarTypeNull );
    if ((var = builder_add( vb, EvtVarTypeByte ))) var->ByteVal = 0;
}

static void render_user( struct variant_builder *vb, const struct event *event )
{
    const EVENTLOGRECORD *rec = event->rec;
    const WCHAR *str = (const WCHAR *)((const BYTE *)rec + rec->StringOffset);
    DWORD i;

    for (i = 0; i < rec->NumStrings; i++)
    {
        builder_add_string( vb, str );
        str += wcslen( str ) + 1;
    }
    if (rec->DataLength)
        builder_add_data( vb, EvtVarTypeBinary, (const BYTE *)rec + rec->DataOffset, rec->DataLength,
                          rec->DataLength );
}

static void render_values( struct variant_builder *vb, const struct render_context *context, const struct event *event )
{
    struct xnode *tree = build_event_tree( event );
    struct xp_value val;
    UINT i;

    if (!tree)
    {
        vb->error = TRUE;
        return;
    }
    for (i = 0; i < context->count; i++)
    {
        xp_eval_value( context->paths[i], tree, &val );
        builder_add_string( vb, val.count ? val.nodes[0]->text : NULL );
        free( val.nodes );
    }
    xnode_free( tree );
}

static BOOL render_string( const WCHAR *str, DWORD size, void *buffer, DWORD *used, DWORD *count )
{
    DWORD needed = (wcslen( str ) + 1) * sizeof(WCHAR);

    *used = needed;
    *count = 0;
    if (size < needed || !buffer)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    memcpy( buffer, str, needed );
    return TRUE;
}

EVT_HANDLE WINAPI EvtCreateRenderContext( DWORD count, const WCHAR **paths, DWORD flags )
{
    struct render_context *context;
    UINT i;

    TRACE( "(%lu %p %#lx)\n", count, paths, flags );

    if (flags > EvtRenderContextUser || (flags == EvtRenderContextValues && count && !paths) ||
        (flags != EvtRenderContextValues && count))
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return NULL;
    }
    if (!(context = alloc_object( EVT_OBJECT_RENDER_CONTEXT, sizeof(*context) ))) return NULL;
    context->flags = flags;
    if (count && !(context->paths = calloc( count, sizeof(*context->paths) )))
    {
        free( context );
        SetLastError( ERROR_OUTOFMEMORY );
        return NULL;
    }
    for (i = 0; i < count; i++)
    {
        if (!paths[i] || !(context->paths[i] = xp_parse( paths[i] )))
        {
            context->count = i;
            EvtClose( context );
            SetLastError( ERROR_EVT_INVALID_QUERY );
            return NULL;
        }
    }
    context->count = count;
    return context;
}

BOOL WINAPI EvtRender( EVT_HANDLE handle, EVT_HANDLE fragment, DWORD flags, DWORD size, void *buffer,
                       DWORD *used, DWORD *count )
{
    struct variant_builder vb = {0};
    struct render_context *context;
    struct event *event;
    struct xnode *tree;
    struct strbuf sb = {0};
    WCHAR bookmark[128];
    BOOL ret;

    TRACE( "(%p %p %#lx %lu %p %p %p)\n", handle, fragment, flags, size, buffer, used, count );

    if (!used || !count)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    if (!(event = get_object( fragment, EVT_OBJECT_EVENT ))) return FALSE;

    switch (flags)
    {
    case EvtRenderEventValues:
        if (!(context = get_object( handle, EVT_OBJECT_RENDER_CONTEXT )))
        {
            SetLastError( ERROR_INVALID_PARAMETER );
            return FALSE;
        }
        if (context->flags == EvtRenderContextSystem) render_system( &vb, event );
        else if (context->flags == EvtRenderContextUser) render_user( &vb, event );
        else render_values( &vb, context, event );
        ret = builder_finish( &vb, size, buffer, used, count );
        free( vb.vars );
        free( vb.data );
        return ret;

    case EvtRenderEventXml:
        if (handle || !(tree = build_event_tree( event )))
        {
            SetLastError( handle ? ERROR_INVALID_PARAMETER : ERROR_OUTOFMEMORY );
            return FALSE;
        }
        write_xml( &sb, tree->children, TRUE );
        xnode_free( tree );
        if (sb.error)
        {
            free( sb.buf );
            SetLastError( ERROR_OUTOFMEMORY );
            return FALSE;
        }
        ret = render_string( sb.buf, size, buffer, used, count );
        free( sb.buf );
        return ret;

    case EvtRenderBookmark:
        swprintf( bookmark, ARRAY_SIZE(bookmark),
                  L"<BookmarkList>\r\n  <Bookmark Channel='%s' RecordId='%u' IsCurrent='true'/>\r\n</BookmarkList>",
                  event->channel, event->rec->RecordNumber );
        return render_string( bookmark, size, buffer, used, count );

    default:
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
}

/* Channels */

EVT_HANDLE WINAPI EvtOpenChannelEnum( EVT_HANDLE session, DWORD flags )
{
    struct channel_enum *channels;

    TRACE( "(%p %#lx)\n", session, flags );

    if (flags)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return NULL;
    }
    if (!(channels = alloc_object( EVT_OBJECT_CHANNEL_ENUM, sizeof(*channels) ))) return NULL;
    channels->count = enum_channels( &channels->names );
    return channels;
}

BOOL WINAPI EvtNextChannelPath( EVT_HANDLE handle, DWORD size, WCHAR *buffer, DWORD *used )
{
    struct channel_enum *channels;
    DWORD len;

    TRACE( "(%p %lu %p %p)\n", handle, size, buffer, used );

    if (!(channels = get_object( handle, EVT_OBJECT_CHANNEL_ENUM ))) return FALSE;
    if (!used)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    if (channels->pos >= channels->count)
    {
        SetLastError( ERROR_NO_MORE_ITEMS );
        return FALSE;
    }
    len = wcslen( channels->names[channels->pos] ) + 1;
    *used = len;
    if (size < len || !buffer)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    memcpy( buffer, channels->names[channels->pos++], len * sizeof(WCHAR) );
    return TRUE;
}

EVT_HANDLE WINAPI EvtOpenChannelConfig( EVT_HANDLE session, const WCHAR *path, DWORD flags )
{
    struct channel_config *config;
    WCHAR *name;

    TRACE( "(%p %s %#lx)\n", session, debugstr_w(path), flags );

    if (!path || flags)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return NULL;
    }
    if (!(name = find_channel( path )))
    {
        SetLastError( ERROR_EVT_CHANNEL_NOT_FOUND );
        return NULL;
    }
    if (!(config = alloc_object( EVT_OBJECT_CHANNEL_CONFIG, sizeof(*config) )))
    {
        free( name );
        return NULL;
    }
    config->name = name;
    return config;
}

BOOL WINAPI EvtGetChannelConfigProperty( EVT_HANDLE handle, EVT_CHANNEL_CONFIG_PROPERTY_ID id, DWORD flags,
                                         DWORD size, EVT_VARIANT *buffer, DWORD *used )
{
    struct variant_builder vb = {0};
    struct channel_config *config;
    EVT_VARIANT *var;
    WCHAR *str, **sources;
    UINT source_count, i;
    DWORD value, count;
    HKEY key;
    BOOL ret;

    TRACE( "(%p %u %#lx %lu %p %p)\n", handle, id, flags, size, buffer, used );

    if (!(config = get_object( handle, EVT_OBJECT_CHANNEL_CONFIG ))) return FALSE;
    if (!used || flags || id >= EvtChannelConfigPropertyIdEND)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    key = open_channel_key( config->name );

    switch (id)
    {
    case EvtChannelConfigEnabled:
    case EvtChannelConfigClassicEventlog:
        if ((var = builder_add( &vb, EvtVarTypeBoolean ))) var->BooleanVal = TRUE;
        break;
    case EvtChannelConfigIsolation:
        if ((var = builder_add( &vb, EvtVarTypeUInt32 )))
        {
            if (!_wcsicmp( config->name, L"System" )) var->UInt32Val = EvtChannelIsolationTypeSystem;
            else if (!_wcsicmp( config->name, L"Security" )) var->UInt32Val = EvtChannelIsolationTypeCustom;
            else var->UInt32Val = EvtChannelIsolationTypeApplication;
        }
        break;
    case EvtChannelConfigType:
        if ((var = builder_add( &vb, EvtVarTypeUInt32 ))) var->UInt32Val = EvtChannelTypeAdmin;
        break;
    case EvtChannelConfigOwningPublisher:
        builder_add_string( &vb, L"" );
        break;
    case EvtChannelConfigAccess:
        str = key ? get_reg_string( key, L"CustomSD", FALSE ) : NULL;
        builder_add_string( &vb, str );
        free( str );
        break;
    case EvtChannelLoggingConfigRetention:
        if ((var = builder_add( &vb, EvtVarTypeBoolean )))
            var->BooleanVal = key && get_reg_dword( key, L"Retention", &value ) && value;
        break;
    case EvtChannelLoggingConfigAutoBackup:
        if ((var = builder_add( &vb, EvtVarTypeBoolean )))
            var->BooleanVal = key && get_reg_dword( key, L"AutoBackupLogFiles", &value ) && value;
        break;
    case EvtChannelLoggingConfigMaxSize:
        if ((var = builder_add( &vb, EvtVarTypeUInt64 )))
            var->UInt64Val = (key && get_reg_dword( key, L"MaxSize", &value )) ? value : 0x80000;
        break;
    case EvtChannelLoggingConfigLogFilePath:
        str = key ? get_reg_string( key, L"File", FALSE ) : NULL;
        builder_add_string( &vb, str );
        free( str );
        break;
    case EvtChannelPublisherList:
        source_count = 0;
        sources = NULL;
        if (key)
        {
            WCHAR name[256], **tmp;
            for (i = 0;; i++)
            {
                count = ARRAY_SIZE(name);
                if (RegEnumKeyExW( key, i, name, &count, NULL, NULL, NULL, NULL )) break;
                if (!(tmp = realloc( sources, (source_count + 1) * sizeof(*tmp) ))) break;
                sources = tmp;
                if (!(sources[source_count] = strdupW( name ))) break;
                source_count++;
            }
        }
        {
            SIZE_T total = source_count * sizeof(WCHAR *), offset;
            BYTE *data;

            for (i = 0; i < source_count; i++) total += (wcslen( sources[i] ) + 1) * sizeof(WCHAR);
            if ((data = calloc( 1, total ? total : 1 )))
            {
                offset = source_count * sizeof(WCHAR *);
                for (i = 0; i < source_count; i++)
                {
                    ((SIZE_T *)data)[i] = offset;
                    wcscpy( (WCHAR *)(data + offset), sources[i] );
                    offset += (wcslen( sources[i] ) + 1) * sizeof(WCHAR);
                }
                builder_add_data( &vb, EvtVarTypeString | EVT_VARIANT_TYPE_ARRAY, data, total, source_count );
                free( data );
            }
            else vb.error = TRUE;
        }
        free_names( sources, source_count );
        break;
    default:
        builder_add( &vb, EvtVarTypeNull );
        break;
    }
    if (key) RegCloseKey( key );

    ret = builder_finish( &vb, size, buffer, used, &count );
    if (ret && id == EvtChannelPublisherList)
    {
        WCHAR **array = buffer->StringArr;
        for (i = 0; i < buffer->Count; i++) array[i] = (WCHAR *)((BYTE *)array + (SIZE_T)array[i]);
    }
    free( vb.vars );
    free( vb.data );
    return ret;
}

/* Publisher metadata and message formatting */

EVT_HANDLE WINAPI EvtOpenPublisherMetadata( EVT_HANDLE session, const WCHAR *id, const WCHAR *log_path,
                                            LCID locale, DWORD flags )
{
    struct publisher *publisher;
    WCHAR **names, path[MAX_PATH];
    UINT count, i;
    HKEY key = NULL;

    TRACE( "(%p %s %s %#lx %#lx)\n", session, debugstr_w(id), debugstr_w(log_path), locale, flags );

    if (!id || flags)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return NULL;
    }
    if (log_path) FIXME( "log file metadata not supported\n" );

    count = enum_channels( &names );
    for (i = 0; i < count && !key; i++)
    {
        swprintf( path, ARRAY_SIZE(path), EVENTLOG_KEY L"\\%s\\%s", names[i], id );
        if (RegOpenKeyExW( HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key )) key = NULL;
    }
    free_names( names, count );
    if (!key)
    {
        SetLastError( ERROR_FILE_NOT_FOUND );
        return NULL;
    }
    if (!(publisher = alloc_object( EVT_OBJECT_PUBLISHER, sizeof(*publisher) )))
    {
        RegCloseKey( key );
        return NULL;
    }
    publisher->name = strdupW( id );
    publisher->event_files = get_reg_string( key, L"EventMessageFile", TRUE );
    publisher->category_files = get_reg_string( key, L"CategoryMessageFile", TRUE );
    publisher->parameter_files = get_reg_string( key, L"ParameterMessageFile", TRUE );
    RegCloseKey( key );
    if (!publisher->name)
    {
        EvtClose( publisher );
        SetLastError( ERROR_OUTOFMEMORY );
        return NULL;
    }
    return publisher;
}

static void trim_message( WCHAR *str )
{
    SIZE_T len = wcslen( str );

    while (len && (str[len - 1] == '\r' || str[len - 1] == '\n' || str[len - 1] == ' ')) str[--len] = 0;
}

static WCHAR *load_message( const WCHAR *files, DWORD id, const DWORD_PTR *args )
{
    DWORD flags = FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ALLOCATE_BUFFER;
    WCHAR *list, *file, *next, *msg, *ret = NULL;
    HMODULE module;

    if (!files || !(list = strdupW( files ))) return NULL;
    flags |= args ? FORMAT_MESSAGE_ARGUMENT_ARRAY : FORMAT_MESSAGE_IGNORE_INSERTS;
    for (file = list; file && !ret; file = next)
    {
        if ((next = wcschr( file, ';' ))) *next++ = 0;
        while (*file == ' ') file++;
        if (!*file) continue;
        if (!(module = LoadLibraryExW( file, NULL, LOAD_LIBRARY_AS_DATAFILE ))) continue;
        msg = NULL;
        if (FormatMessageW( flags, module, id, 0, (WCHAR *)&msg, 0, (va_list *)args ) && msg)
        {
            ret = strdupW( msg );
            trim_message( ret );
        }
        LocalFree( msg );
        FreeLibrary( module );
    }
    free( list );
    return ret;
}

static WCHAR *insert_parameters( WCHAR *msg, const struct publisher *publisher )
{
    struct strbuf sb = {0};
    const WCHAR *p = msg, *digits;
    WCHAR *param, *sys;
    DWORD id;

    if (!wcsstr( msg, L"%%" )) return msg;
    while (*p)
    {
        if (p[0] == '%' && p[1] == '%' && iswdigit( p[2] ))
        {
            for (digits = p + 2; iswdigit( *digits ); digits++) ;
            id = wcstoul( p + 2, NULL, 10 );
            param = load_message( publisher->parameter_files, id, NULL );
            if (!param)
            {
                sys = NULL;
                if (FormatMessageW( FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER |
                                    FORMAT_MESSAGE_IGNORE_INSERTS, NULL, id, 0, (WCHAR *)&sys, 0, NULL ) && sys)
                {
                    param = strdupW( sys );
                    trim_message( param );
                }
                LocalFree( sys );
            }
            if (param)
            {
                strbuf_puts( &sb, param );
                free( param );
                p = digits;
                continue;
            }
            strbuf_append( &sb, p, digits - p );
            p = digits;
            continue;
        }
        strbuf_append( &sb, p++, 1 );
    }
    if (sb.error)
    {
        free( sb.buf );
        return msg;
    }
    free( msg );
    return sb.buf;
}

static WCHAR *format_event_message( const struct publisher *publisher, const struct event *event, DWORD count,
                                    const EVT_VARIANT *values )
{
    WCHAR placeholders[MAX_INSERTS][4];
    const EVENTLOGRECORD *rec = event->rec;
    const WCHAR *str = (const WCHAR *)((const BYTE *)rec + rec->StringOffset);
    DWORD_PTR args[MAX_INSERTS];
    WCHAR *msg;
    DWORD i;

    for (i = 0; i < MAX_INSERTS; i++)
    {
        swprintf( placeholders[i], ARRAY_SIZE(placeholders[i]), L"%%%u", i + 1 );
        args[i] = (DWORD_PTR)placeholders[i];
    }
    if (values)
    {
        for (i = 0; i < count && i < MAX_INSERTS; i++)
            if (values[i].Type == EvtVarTypeString && values[i].StringVal) args[i] = (DWORD_PTR)values[i].StringVal;
    }
    else
    {
        for (i = 0; i < rec->NumStrings; i++)
        {
            if (i < MAX_INSERTS) args[i] = (DWORD_PTR)str;
            str += wcslen( str ) + 1;
        }
    }
    if (!(msg = load_message( publisher->event_files, rec->EventID, args ))) return NULL;
    return insert_parameters( msg, publisher );
}

static BOOL return_message( const WCHAR *msg, BOOL multi, DWORD size, WCHAR *buffer, DWORD *used )
{
    DWORD len = wcslen( msg ) + (multi ? 2 : 1);

    *used = len;
    if (size < len || !buffer)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    memcpy( buffer, msg, (len - (multi ? 1 : 0)) * sizeof(WCHAR) );
    if (multi) buffer[len - 1] = 0;
    return TRUE;
}

BOOL WINAPI EvtFormatMessage( EVT_HANDLE metadata, EVT_HANDLE handle, DWORD id, DWORD count, EVT_VARIANT *values,
                              DWORD flags, DWORD size, WCHAR *buffer, DWORD *used )
{
    struct publisher *publisher = NULL, *opened = NULL;
    struct event *event = NULL;
    WCHAR *msg = NULL, keywords[64], *p;
    DWORD err = ERROR_SUCCESS;
    ULONGLONG mask;
    BOOL ret;

    TRACE( "(%p %p %lu %lu %p %lu %lu %p %p)\n", metadata, handle, id, count, values, flags, size, buffer, used );

    if (!used)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    *used = 0;
    if (metadata && !(publisher = get_object( metadata, EVT_OBJECT_PUBLISHER ))) return FALSE;
    if (flags != EvtFormatMessageId && !(event = get_object( handle, EVT_OBJECT_EVENT ))) return FALSE;
    if (!publisher && event)
        publisher = opened = EvtOpenPublisherMetadata( NULL, record_source( event->rec ), NULL, 0, 0 );

    switch (flags)
    {
    case EvtFormatMessageEvent:
        if (!publisher || !(msg = format_event_message( publisher, event, count, values )))
            err = ERROR_EVT_MESSAGE_NOT_FOUND;
        break;
    case EvtFormatMessageLevel:
        switch (record_level( event->rec ))
        {
        case 1:  msg = strdupW( L"Critical" ); break;
        case 2:  msg = strdupW( L"Error" ); break;
        case 3:  msg = strdupW( L"Warning" ); break;
        case 5:  msg = strdupW( L"Verbose" ); break;
        default: msg = strdupW( L"Information" ); break;
        }
        break;
    case EvtFormatMessageTask:
        if (!event->rec->EventCategory) err = ERROR_EVT_MESSAGE_NOT_FOUND;
        else if (!publisher || !(msg = load_message( publisher->category_files, event->rec->EventCategory, NULL )))
            err = ERROR_EVT_MESSAGE_ID_NOT_FOUND;
        break;
    case EvtFormatMessageKeyword:
        p = keywords;
        mask = record_keywords( event->rec );
        if (mask & AUDIT_FAILURE_KEYWORD) { wcscpy( p, L"Audit Failure" ); p += wcslen( p ) + 1; }
        if (mask & AUDIT_SUCCESS_KEYWORD) { wcscpy( p, L"Audit Success" ); p += wcslen( p ) + 1; }
        wcscpy( p, L"Classic" );
        p += wcslen( p ) + 1;
        *p = 0;
        *used = p - keywords + 1;
        if (size < *used || !buffer)
        {
            err = ERROR_INSUFFICIENT_BUFFER;
            break;
        }
        memcpy( buffer, keywords, *used * sizeof(WCHAR) );
        if (opened) EvtClose( opened );
        return TRUE;
    case EvtFormatMessageProvider:
        msg = strdupW( record_source( event->rec ) );
        break;
    case EvtFormatMessageId:
        if (!publisher || !(msg = load_message( publisher->event_files, id, NULL )))
            err = ERROR_EVT_MESSAGE_ID_NOT_FOUND;
        break;
    case EvtFormatMessageOpcode:
    case EvtFormatMessageChannel:
        err = ERROR_EVT_MESSAGE_ID_NOT_FOUND;
        break;
    case EvtFormatMessageXml:
        FIXME( "EvtFormatMessageXml not supported\n" );
        err = ERROR_NOT_SUPPORTED;
        break;
    default:
        err = ERROR_INVALID_PARAMETER;
        break;
    }
    if (opened) EvtClose( opened );
    if (!err && !msg) err = ERROR_OUTOFMEMORY;
    if (err)
    {
        free( msg );
        SetLastError( err );
        return FALSE;
    }
    ret = return_message( msg, FALSE, size, buffer, used );
    free( msg );
    return ret;
}

BOOL WINAPI EvtClose( EVT_HANDLE handle )
{
    struct evt_object *obj;
    UINT i;

    TRACE( "(%p)\n", handle );

    if (!(obj = get_object( handle, 0 ))) return FALSE;
    switch (obj->type)
    {
    case EVT_OBJECT_QUERY:
        free_query( (struct query *)obj );
        break;
    case EVT_OBJECT_EVENT:
        free( ((struct event *)obj)->channel );
        free( ((struct event *)obj)->rec );
        break;
    case EVT_OBJECT_RENDER_CONTEXT:
    {
        struct render_context *context = (struct render_context *)obj;
        for (i = 0; i < context->count; i++) xp_free( context->paths[i] );
        free( context->paths );
        break;
    }
    case EVT_OBJECT_CHANNEL_ENUM:
        free_names( ((struct channel_enum *)obj)->names, ((struct channel_enum *)obj)->count );
        break;
    case EVT_OBJECT_CHANNEL_CONFIG:
        free( ((struct channel_config *)obj)->name );
        break;
    case EVT_OBJECT_PUBLISHER:
    {
        struct publisher *publisher = (struct publisher *)obj;
        free( publisher->name );
        free( publisher->event_files );
        free( publisher->category_files );
        free( publisher->parameter_files );
        break;
    }
    }
    obj->magic = 0;
    free( obj );
    return TRUE;
}
