#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php_secfoo.h"
#include "ext/standard/info.h"
#include "ext/json/php_json.h"

#include <stdlib.h>
#include <string.h>

ZEND_DECLARE_MODULE_GLOBALS(secfoo)

static void secfoo_load_watchlist_env(HashTable *ht)
{
    const char *raw = getenv("SECFOO_WATCH");
    if (raw == NULL || raw[0] == '\0') {
        return;
    }
    char *copy = estrdup(raw);
    char *tok = copy;
    while (tok != NULL) {
        char *comma = strchr(tok, ',');
        if (comma != NULL) {
            *comma = '\0';
        }
        while (*tok == ' ' || *tok == '\\') {
            tok++;
        }
        size_t len = strlen(tok);
        while (len > 0 && (tok[len - 1] == ' ' || tok[len - 1] == '\t')) {
            tok[--len] = '\0';
        }
        if (len > 0) {
            zval zero;
            ZVAL_LONG(&zero, 0);
            zend_hash_str_update(ht, tok, len, &zero);
        }
        tok = (comma != NULL) ? (comma + 1) : NULL;
    }
    efree(copy);
}

static size_t secfoo_format_symbol(zend_function *func, char *buf, size_t buf_size)
{
    if (func == NULL || func->common.function_name == NULL) {
        return 0;
    }
    zend_string *fn = func->common.function_name;
    if (func->common.scope != NULL && func->common.scope->name != NULL) {
        zend_string *cls = func->common.scope->name;
        int n = snprintf(buf, buf_size, "%s::%s", ZSTR_VAL(cls), ZSTR_VAL(fn));
        return (n > 0 && (size_t)n < buf_size) ? (size_t)n : 0;
    }
    int n = snprintf(buf, buf_size, "%s", ZSTR_VAL(fn));
    return (n > 0 && (size_t)n < buf_size) ? (size_t)n : 0;
}

/*
 * Hot-path observer callback invoked ONLY for watched functions/methods.
 * Never reads arguments, superglobals, or request bodies.
 */
static void secfoo_fcall_begin(zend_execute_data *execute_data)
{
    if (!SECFOO_G(enabled) || !SECFOO_G(ht_initialized) || execute_data == NULL || execute_data->func == NULL) {
        return;
    }
    char sym[512];
    size_t len = secfoo_format_symbol(execute_data->func, sym, sizeof(sym));
    if (len == 0) {
        return;
    }
    zval *entry = zend_hash_str_find(&SECFOO_G(watched_hits), sym, len);
    if (entry != NULL && Z_TYPE_P(entry) == IS_LONG) {
        Z_LVAL_P(entry)++;
    }
}

/*
 * Zend Observer init hook: returns {NULL, NULL} for unwatched functions so
 * PHP 8 skips observer dispatch completely on normal application calls.
 */
static zend_observer_fcall_handlers secfoo_fcall_init(zend_execute_data *execute_data)
{
    zend_observer_fcall_handlers handlers = {NULL, NULL};
    if (!SECFOO_G(enabled) || !SECFOO_G(ht_initialized) || execute_data == NULL || execute_data->func == NULL) {
        return handlers;
    }
    char sym[512];
    size_t len = secfoo_format_symbol(execute_data->func, sym, sizeof(sym));
    if (len == 0) {
        return handlers;
    }
    if (zend_hash_str_exists(&SECFOO_G(watched_hits), sym, len)) {
        handlers.begin = secfoo_fcall_begin;
    }
    return handlers;
}

PHP_FUNCTION(secfoo_drain_hits)
{
    ZEND_PARSE_PARAMETERS_NONE();
    array_init(return_value);
    if (!SECFOO_G(enabled) || !SECFOO_G(ht_initialized)) {
        return;
    }
    zend_string *key;
    zval *val;
    ZEND_HASH_FOREACH_STR_KEY_VAL(&SECFOO_G(watched_hits), key, val) {
        if (key != NULL && Z_TYPE_P(val) == IS_LONG && Z_LVAL_P(val) > 0) {
            add_assoc_long_ex(return_value, ZSTR_VAL(key), ZSTR_LEN(key), Z_LVAL_P(val));
            Z_LVAL_P(val) = 0;
        }
    } ZEND_HASH_FOREACH_END();
}

PHP_FUNCTION(secfoo_probe_status)
{
    ZEND_PARSE_PARAMETERS_NONE();
    array_init(return_value);
    add_assoc_bool(return_value, "enabled", SECFOO_G(enabled));
    add_assoc_string(return_value, "mode", "observer");
    add_assoc_string(return_value, "version", PHP_SECFOO_VERSION);
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_secfoo_drain_hits, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_secfoo_probe_status, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

static const zend_function_entry secfoo_functions[] = {
    PHP_FE(secfoo_drain_hits, arginfo_secfoo_drain_hits)
    PHP_FE(secfoo_probe_status, arginfo_secfoo_probe_status)
    PHP_FE_END
};

static PHP_GINIT_FUNCTION(secfoo)
{
    memset(secfoo_globals, 0, sizeof(*secfoo_globals));
}

PHP_MINIT_FUNCTION(secfoo)
{
    const char *sensor = getenv("SECFOO_SENSOR");
    if (sensor == NULL || strcmp(sensor, "1") != 0) {
        SECFOO_G(enabled) = 0;
        return SUCCESS;
    }
    SECFOO_G(enabled) = 1;
    zend_hash_init(&SECFOO_G(watched_hits), 32, NULL, NULL, 1);
    SECFOO_G(ht_initialized) = 1;
    secfoo_load_watchlist_env(&SECFOO_G(watched_hits));
    zend_observer_fcall_register(secfoo_fcall_init);
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(secfoo)
{
    if (SECFOO_G(ht_initialized)) {
        zend_hash_destroy(&SECFOO_G(watched_hits));
        SECFOO_G(ht_initialized) = 0;
    }
    return SUCCESS;
}

PHP_MINFO_FUNCTION(secfoo)
{
    php_info_print_table_start();
    php_info_print_table_header(2, "secfoo observer probe", SECFOO_G(enabled) ? "enabled" : "inert");
    php_info_print_table_row(2, "Version", PHP_SECFOO_VERSION);
    php_info_print_table_end();
}

zend_module_entry secfoo_module_entry = {
    STANDARD_MODULE_HEADER,
    "secfoo",
    secfoo_functions,
    PHP_MINIT(secfoo),
    PHP_MSHUTDOWN(secfoo),
    NULL,
    NULL,
    PHP_MINFO(secfoo),
    PHP_SECFOO_VERSION,
    PHP_MODULE_GLOBALS(secfoo),
    PHP_GINIT(secfoo),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_SECFOO
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(secfoo)
#endif
