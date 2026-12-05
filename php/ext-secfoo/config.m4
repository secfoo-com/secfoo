PHP_ARG_ENABLE([secfoo],
  [whether to enable secfoo observer runtime probe],
  [AS_HELP_STRING([--enable-secfoo], [Enable secfoo PHP 8 observer extension])],
  [no])

if test "$PHP_SECFOO" != "no"; then
  PHP_NEW_EXTENSION(secfoo, secfoo_observer.c, $ext_shared)
fi
