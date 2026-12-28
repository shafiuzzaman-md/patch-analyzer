/* closure.h */
#include <yara/error.h>
#include <yara/object.h>

int yr_object_set_integer(
    int64_t value,
    YR_OBJECT* object,
    const char* field,
    ...)
{
  (void)value;
  (void)object;
  (void)field;
  return ERROR_SUCCESS;
}

int yr_object_set_string(
    const char* value,
    size_t len,
    YR_OBJECT* object,
    const char* field,
    ...)
{
  (void)value;
  (void)len;
  (void)object;
  (void)field;
  return ERROR_SUCCESS;
}
