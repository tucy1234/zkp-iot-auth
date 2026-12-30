// C interface of the Rust library, see rust/src/ffi.rs.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { STARK_OK = 0, STARK_REJECTED = 1, STARK_PANIC = 2 };

typedef struct stark_proof stark_proof;
typedef struct {
	uint8_t *data;
	size_t len;
} stark_bytes;

int32_t stark_new_secret(uint8_t *k);
int32_t stark_check_value(const uint8_t *v);
int32_t stark_commit(const uint8_t *k, size_t m, uint8_t *c);
int32_t stark_tag(const uint8_t *k, const uint8_t *n, uint8_t *t);
int32_t stark_solve(const uint8_t *k, const uint8_t *n, size_t m, bool weak);
int32_t stark_prove(const uint8_t *k, const uint8_t *c, const uint8_t *n, const uint8_t *t,
                    size_t m, bool weak, bool unchecked, stark_proof **out);
int32_t stark_verify(const uint8_t *c, const uint8_t *n, const uint8_t *t,
                     size_t m, bool weak, const stark_proof *p);
int32_t stark_parse(const uint8_t *b, size_t len, stark_proof **out);
int32_t stark_encode(const stark_proof *p, stark_bytes *out);
int32_t stark_size(size_t m, size_t *out);
int32_t stark_attack_replace(const uint8_t *b, size_t len, size_t part, stark_bytes *out);
int32_t stark_attack_part(size_t part, stark_bytes *out);
void stark_free_proof(stark_proof *p);
void stark_free_bytes(stark_bytes b);
