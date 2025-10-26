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

// Add delay to attack in this window 
TEE_Wait(10);  // 10 milliseconds

// VULNERABILITY: Read size from shared memory AGAIN (SECOND TIME - for use)
// The Normal World might have change
// TA uses the new value (ATTACK_SIZE=512) without re-checking it

copy_size = *size_ptr;

DMSG("TOCTOU Use: size = %u", copy_size);

// Vulnerability demonstrated: size changed from 64 to 512
if (copy_size != *size_ptr) {
	EMSG("RACE DETECTED: Size changed during execution");
}

// It will be imitted the actual copy to prevent crash
// In a real exploit, this overflow would be exploited
uint32_t actual_copy_size = copy_size;
if (copy_size > SECURE_COPY_MAX_SIZE) {
	EMSG("VULNERABILITY: Would overflow by %u bytes",
	     copy_size - SECURE_COPY_MAX_SIZE);
	// Limit to buffer size to prevent crash (for demo purposes)
	actual_copy_size = SECURE_COPY_MAX_SIZE;
}

// Copy data using the limited size (to prevent crash)
TEE_MemMove(secure_buffer, params[1].memref.buffer, actual_copy_size);

// Copy result to output (report the exploited size, not actual)
uint32_t output_size = (copy_size < params[2].memref.size) ?
    copy_size : params[2].memref.size;
params[2].memref.size = copy_size;  // Report the exploited size

DMSG("Attack result: claimed to copy %u bytes (actually copied %u)",
     copy_size, actual_copy_size);

return TEE_SUCCESS;
}