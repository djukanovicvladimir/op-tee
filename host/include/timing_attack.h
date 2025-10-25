#ifndef TA_ATTACK_TIMING_ATTACK_H
#define TA_ATTACK_TIMING_ATTACK_H

#include <stddef.h>

/* Timing attack entry point */
void main_timing_attack(void)
{
    // Main TEE variables
	TEEC_Result res;
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_Operation op;
	TEEC_UUID uuid = TA_ATTACK_UUID;
	uint32_t err_origin;
	printf("Attack\n");
}

#endif /* TA_ATTACK_TIMING_ATTACK_H */