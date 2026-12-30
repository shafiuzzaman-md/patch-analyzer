/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#define __XML_LIBXML_H__
#define __XML_PARSER_H__
#define __XML_DICT_H__
#define __XML_STRING_H__
#define __XML_THREADS_H__
#define __DEBUG_MEMORY_ALLOC__
#define XML_DICT_H_PRIVATE__
#define XML_THREADS_H_PRIVATE__

#define ATTRIBUTE_NO_SANITIZE(arg)
#define ATTRIBUTE_NO_SANITIZE_INTEGER
#define XML_HIDDEN

#define XML_DEPRECATED
#define XMLPUBVAR extern

typedef unsigned char xmlChar;

typedef struct _xmlDict xmlDict;
typedef struct _xmlDict *xmlDictPtr;

typedef void *(*xmlMallocFunc)(size_t size);

struct _xmlMutex { int empty; };
typedef struct _xmlMutex xmlMutex;
typedef struct _xmlMutex *xmlMutexPtr;

typedef struct {
    unsigned hashValue;
    const xmlChar *name;
} xmlHashedString;
typedef xmlHashedString xmlDictEntry;

static int
xmlStrQEqual(const xmlChar *pref, const xmlChar *name, const xmlChar *str) {
    if (name == ((void *)0)) return(0);
    if (str == ((void *)0)) return(0);
    if (pref == ((void *)0)) {
        if (name == str) return(1);
        do {
            if (*name++ != *str) return(0);
        } while (*str++);
        return(1);
    }

    do {
        if (*pref++ != *str) return(0);
    } while ((*str++) && (*pref));
    if (*str++ != ':') return(0);
    do {
        if (*name++ != *str) return(0);
    } while (*str++);
    return(1);
}

#endif /* VP_CLOSURE_H */
