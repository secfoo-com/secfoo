#ifndef PHP_SECFOO_H
#define PHP_SECFOO_H

#include "php.h"
#include "Zend/zend_observer.h"

extern zend_module_entry secfoo_module_entry;
#define phpext_secfoo_ptr &secfoo_module_entry

#define PHP_SECFOO_VERSION "0.1.0"

ZEND_BEGIN_MODULE_GLOBALS(secfoo)
    zend_bool enabled;
    HashTable watched_hits;
    zend_bool ht_initialized;
ZEND_END_MODULE_GLOBALS(secfoo)

#ifdef ZTS
#include "TSRM.h"
#define SECFOO_G(v) ZEND_TSRMG(secfoo_globals_id, zend_secfoo_globals *, v)
#else
#define SECFOO_G(v) (secfoo_globals.v)
#endif

#endif /* PHP_SECFOO_H */
