#ifndef TA_ATTACK_TIMING_ATTACK_H
#define TA_ATTACK_TIMING_ATTACK_H

#include <err.h>
#include <stdio.h>
#include <string.h>

/* OP-TEE TEE client API (built by optee_client) */
#include <tee_client_api.h>

/* For the UUID (found in the TA's h-file(s)) */
#include <attack_ta.h>

#define AES_TEST_BUFFER_SIZE	64
#define AES_BLOCK_SIZE			16		/* Cannot be changed */

/* Function to verify key with TA */
TEEC_Result verify_key(
	TEEC_Session* sess, uint8_t* buffer,
	uint32_t size, uint32_t* result
) {
	TEEC_Operation op;
	uint32_t err_origin;
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
									TEEC_VALUE_OUTPUT,
									TEEC_NONE,
									TEEC_NONE);
	op.params[0].tmpref.buffer = buffer;
	op.params[0].tmpref.size = size;

	TEEC_Result res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_VERIFY_KEY, &op, &err_origin);
	
	if (res == TEEC_SUCCESS) *result = op.params[1].value.a;
	return res;
}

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
	uint8_t key_buffer[32];

	// ==========================================================
	// Intro: setup context, session and make unknown key
	// ==========================================================	

	printf("\n===  Timing attack ===\n\n"); 
	printf("The goal of the attack is to guess an auto-generated\n");
	printf("AES key of size 128, 192 or 256, using timing analysis\n");
	printf("and exception checking.\n\n");

	/* Initialize a context connecting us to the TEE */
	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_InitializeContext failed with code 0x%x", res);

	/*
	* Open a session to the "attack" TA, the TA will print "attack"
	* in the log when the session is created.
	*/
	res = TEEC_OpenSession(&ctx, &sess, &uuid,
				TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_Opensession failed with code 0x%x origin 0x%x",
			res, err_origin);

	printf("1. Creating random AES key (size unknown to attacker)...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
									TEEC_NONE,
									TEEC_NONE,
									TEEC_NONE);
	op.params[0].value.a = AES_KEY_SIZE_192; /* 24 bytes */

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "CREATE_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	// ==========================================================
	// Attack: find key without previous information
	// ==========================================================	
	printf("2. Find key progressively\n");

	// Find key size
	printf("\ta. Try to find size of key by checking errors...\n");
	memset(&key_buffer, 0, sizeof(key_buffer));
	uint32_t possible_sizes[] = {
		AES_KEY_SIZE_128,
		AES_KEY_SIZE_192,
		AES_KEY_SIZE_256
	};
	uint32_t correct_size = 0;
	for (int i = 0; i < sizeof(possible_sizes)/sizeof(uint32_t); i++) {
		uint32_t result;
		res = verify_key(
			&sess, key_buffer, possible_sizes[i], &result
		);
		
		// Unknown error
		if (res != TEEC_SUCCESS && res != TEEC_ERROR_BAD_PARAMETERS)
			errx(1, "VERIFY_KEY failed with code 0x%x origin 0x%x", res, err_origin);
	
		if (res == TEEC_SUCCESS) correct_size = possible_sizes[i];
	}
	printf("\t\tKey size: %u bytes\n", correct_size);
	
	/*
	* We're done with the TA, close the session and
	* destroy the context.
	*/
	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
	printf("\n=== Timing attack completed successfully! ===\n\n");
}

#endif /* TA_ATTACK_TIMING_ATTACK_H */