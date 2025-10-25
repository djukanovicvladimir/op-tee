//Vulnerable operations with Time-of-Check-Time of Use (TOCTOU) flaws
#include <tee_internal_api.h>
#include <attack_ta.h>
#include "race_vulnerable_ops.h"

/*
* VULNERABLE: Reads size from shared memory TWICE
* This creates a race window where the Normal World can modify
* the size between validation and use
*/
TEE_Result vulnerable_secure_copy(TEE_Param params[4])
{
uint32_t *size_ptr;
uint32_t copy_size;
uint8_t secure_buffer[SECURE_COPY_MAX_SIZE];

// Read size from shared memory (FIRST TIME - for validation)
size_ptr = (uint32_t *)params[0].memref.buffer;
copy_size = *size_ptr;

DMSG("TOCTOU Check: size = %u", copy_size);

// Validation check
// if (64 ≤ 64) is a PASS
if (copy_size > SECURE_COPY_MAX_SIZE) {
    EMSG("Size %u exceeds maximum %u", copy_size, SECURE_COPY_MAX_SIZE);
    return TEE_ERROR_BAD_PARAMETERS;
}

// Add artificial delay to widen the race window (for demonstration)
TEE_Wait(10);  // 10 milliseconds

// VULNERABILITY: Read size from shared memory AGAIN (SECOND TIME - for use)
// The Normal World might have change
// TA uses the new value (ATTACK_SIZE=512) without re-checking it

copy_size = *size_ptr;

DMSG("TOCTOU Use: size = %u", copy_size);

// Copy data using the (potentially changed) size
TEE_MemMove(secure_buffer, params[1].memref.buffer, copy_size);

// Copy result to output
uint32_t output_size = (copy_size < params[2].memref.size) ?
    copy_size : params[2].memref.size;
TEE_MemMove(params[2].memref.buffer, secure_buffer, output_size);
params[2].memref.size = output_size;

return TEE_SUCCESS;
}