/* closure.h */
#ifndef CL_ARVO60971_H
#define CL_ARVO60971_H

#define context hdr_context
#define sc_pkcs11_conf hdr_sc_pkcs11_conf
#define create_slot hdr_create_slot
#define virtual_slots hdr_virtual_slots
#define framework_pkcs15 hdr_framework_pkcs15
#include "pkcs11/sc-pkcs11.h"
#undef context
#undef sc_pkcs11_conf
#undef create_slot
#undef virtual_slots
#undef framework_pkcs15

static struct sc_context *context;
static struct sc_pkcs11_config sc_pkcs11_conf;
static list_t virtual_slots;
static struct sc_pkcs11_framework_ops framework_pkcs15;

static const uint8_t *cl_get_word(const uint8_t *data, size_t size)
{
	const uint8_t *ptr = data;
	if (!data || size == 0 || *data == 0)
		return NULL;
	ptr = memchr(data, 0, size - 1);
	return ptr ? ++ptr : NULL;
}

static char *extract_word(const uint8_t **data, size_t *size)
{
	char *result = NULL;
	const uint8_t *ptr = NULL;
	size_t n;

	if (*size < 2)
		return NULL;
	ptr = cl_get_word(*data, *size);
	if (!ptr)
		return NULL;
	n = strlen((const char *)*data);
	result = malloc(n + 1);
	if (!result)
		return NULL;
	memcpy(result, *data, n + 1);
	*size -= (ptr - *data);
	*data = ptr;
	return result;
}

static uint16_t get_buffer(const uint8_t **buf, size_t buf_len, const uint8_t **out, size_t *out_len, size_t max_size)
{
	uint16_t len = 0;

	if (!buf || !(*buf) || buf_len < sizeof(uint16_t))
		return 0;
	len = *((uint16_t *) *buf) % max_size;
	(*buf) += 2;
	buf_len -= 2;
	if (buf_len <= len) {
		*out = *buf;
		*out_len = buf_len;
		return 0;
	}
	*out = *buf + len;
	*out_len = buf_len - len;
	return len;
}

static struct sc_reader_operations cl_ops;
static struct sc_reader_driver cl_drv = { "fuzz", "fuzz", &cl_ops, NULL };
static sc_context_t cl_ctx = { .reader_driver = &cl_drv };
static const uint8_t *cl_rdata;
static size_t cl_rsize;

static struct sc_reader_driver *sc_get_fuzz_driver(void)
{
	return &cl_drv;
}

static void fuzz_add_reader(struct sc_context *ctx, const uint8_t *Data, size_t Size)
{
	(void)ctx;
	cl_rdata = Data;
	cl_rsize = Size;
}

static CK_RV create_slot(sc_reader_t *reader)
{
	(void)reader;
	return CKR_GENERAL_ERROR;
}

static CK_OBJECT_CLASS cl_find_class;
static int cl_find_id_ok;
static unsigned long cl_fed, cl_sum, cl_parts, cl_sig_len;

static void cl_feed(const unsigned char *p, unsigned long n)
{
	unsigned long sum = cl_sum;

	for (unsigned long i = 0; i < n; i++)
		sum = sum * 31 + p[i];
	cl_sum = sum;
	cl_fed += n;
}

static CK_RV cl_C_Initialize(CK_VOID_PTR args)
{
	(void)args;
	context = &cl_ctx;
	return CKR_OK;
}

static CK_RV cl_C_Finalize(CK_VOID_PTR res)
{
	(void)res;
	context = NULL;
	cl_rdata = NULL;
	cl_rsize = 0;
	return CKR_OK;
}

/* VP_STUB_PLAN
 * cl_C_OpenSession: influences=vulnerability; preserves=summary; constraint=recorded; writes=*session (the handle fuzz_pkcs11_initialize passes back at fuzz_pkcs11.c:167, read by every later p11-> call test_verify makes); how=always returns CKR_OK. fuzz_pkcs11_initialize's only recorded run returned CKR_OK (recorded_calls: fuzz_pkcs11_initialize #0 at fuzz_pkcs11.c:496 ret 00000000), and its other real step (fuzz_card_connect) already returns CKR_OK unconditionally here (create_slot always answers CKR_GENERAL_ERROR, so fuzz_card_connect takes its early fail: path and returns rv=CKR_OK, fuzz_pkcs11.c:130-139). The closure's own "bit 0 token present" check on the reader data's first byte does not hold at the PoC's own bytes (region 0 offset 1522 is 0x02, bit 1 only), so it is dropped rather than left to contradict the one recorded outcome.
 */
static CK_RV cl_C_OpenSession(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session)
{
	(void)slot; (void)flags; (void)app; (void)notify;
	*session = 1;
	return CKR_OK;
}

static CK_RV cl_C_CloseSession(CK_SESSION_HANDLE session)
{
	(void)session;
	return CKR_OK;
}

static CK_RV cl_C_Login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG pin_len)
{
	(void)session; (void)user; (void)pin; (void)pin_len;
	return CKR_OK;
}

static CK_RV cl_C_FindObjectsInit(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR templ, CK_ULONG count)
{
	(void)session;
	cl_find_class = 0;
	cl_find_id_ok = 1;
	for (CK_ULONG i = 0; i < count; i++) {
		if (templ[i].type == CKA_CLASS)
			cl_find_class = *(CK_OBJECT_CLASS *)templ[i].pValue;
		else if (templ[i].type == CKA_ID)
			cl_find_id_ok = templ[i].ulValueLen == 4 && ((unsigned char *)templ[i].pValue)[0] == 1;
	}
	return CKR_OK;
}

static CK_RV cl_C_FindObjects(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE_PTR obj, CK_ULONG max, CK_ULONG_PTR found)
{
	unsigned has;

	(void)session; (void)max;
	has = cl_find_class == CKO_PUBLIC_KEY ? (cl_rdata[0] & 2) : cl_find_class == CKO_CERTIFICATE ? (cl_rdata[0] & 4) : 0;
	*found = has && cl_find_id_ok ? 1 : 0;
	if (*found)
		*obj = cl_find_class == CKO_PUBLIC_KEY ? 2 : 3;
	return CKR_OK;
}

static CK_RV cl_C_FindObjectsFinal(CK_SESSION_HANDLE session)
{
	(void)session;
	return CKR_OK;
}

static CK_RV cl_C_VerifyInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key)
{
	(void)session; (void)key;
	if (mech->mechanism & 0x80)
		return CKR_MECHANISM_INVALID;
	cl_fed = 0;
	cl_parts = 0;
	return CKR_OK;
}

static CK_RV cl_C_Verify(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG len, CK_BYTE_PTR sig, CK_ULONG sig_len)
{
	(void)session; (void)sig;
	cl_feed(data, len);
	cl_sig_len = sig_len;
	return CKR_OK;
}

static CK_RV cl_C_VerifyUpdate(CK_SESSION_HANDLE session, CK_BYTE_PTR part, CK_ULONG len)
{
	(void)session;
	if (len == 0)
		return CKR_DATA_LEN_RANGE;
	cl_feed(part, len);
	cl_parts++;
	return CKR_OK;
}

static CK_RV cl_C_VerifyFinal(CK_SESSION_HANDLE session, CK_BYTE_PTR sig, CK_ULONG sig_len)
{
	(void)session; (void)sig;
	cl_sig_len = sig_len;
	return CKR_OK;
}

static CK_FUNCTION_LIST_3_0 pkcs11_function_list_3_0 = {
	.C_Initialize = cl_C_Initialize,
	.C_Finalize = cl_C_Finalize,
	.C_OpenSession = cl_C_OpenSession,
	.C_CloseSession = cl_C_CloseSession,
	.C_Login = cl_C_Login,
	.C_FindObjectsInit = cl_C_FindObjectsInit,
	.C_FindObjects = cl_C_FindObjects,
	.C_FindObjectsFinal = cl_C_FindObjectsFinal,
	.C_VerifyInit = cl_C_VerifyInit,
	.C_Verify = cl_C_Verify,
	.C_VerifyUpdate = cl_C_VerifyUpdate,
	.C_VerifyFinal = cl_C_VerifyFinal,
};

#endif
