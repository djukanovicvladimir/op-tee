/*
 * Copyright (c) 2016, Linaro Limited
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <err.h>
#include <stdio.h>
#include <string.h>

/* OP-TEE TEE client API (built by optee_client) */
#include <tee_client_api.h>

/* For the UUID (found in the TA's h-file(s)) */
#include <attack_ta.h>

/* Helper function to print hex data */
static void print_hex(const char *label, const uint8_t *data, size_t len)
{
	printf("%s: ", label);
	for (size_t i = 0; i < len; i++) {
		printf("%02x", data[i]);
	}
	printf("\n");
}

int main(void)
{
	TEEC_Result res;
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_Operation op;
	TEEC_UUID uuid = TA_ATTACK_UUID;
	uint32_t err_origin;
	uint8_t key_buffer[32];
	uint8_t user_key[16] = {
		0x00, 0x11, 0x22, 0x33, 0xcc, 0xdd, 0xee, 0xff,
		0xff, 0xee, 0xdd, 0xcc, 0x33, 0x22, 0x11, 0x00
	};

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

	printf("Session opened successfully\n\n");

	/* ========================================
	 * TEST 1: Create -> Output -> Delete
	 * ======================================== */
	printf("=== TEST 1: Create -> Output -> Delete ===\n\n");

	/* Create a random AES-128 key */
	printf("1. Creating random AES-128 key...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
									 TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE);
	op.params[0].value.a = AES_KEY_SIZE_128; /* 16 bytes */

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "CREATE_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	/* Output the created key */
	printf("2. Outputting key...\n");
	memset(&op, 0, sizeof(op));
	memset(key_buffer, 0, sizeof(key_buffer));
	
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
									 TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE);
	op.params[0].tmpref.buffer = key_buffer;
	op.params[0].tmpref.size = sizeof(key_buffer);

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "OUTPUT_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	print_hex("   Key data", key_buffer, op.params[0].tmpref.size);
	printf("\n");

	/* Delete the key */
	printf("3. Deleting key...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE);

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "DELETE_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	printf("   Key deleted successfully\n\n");

	/* ========================================
	 * TEST 2: Receive -> Output -> Delete
	 * ======================================== */
	printf("=== TEST 2: Receive -> Output -> Delete ===\n\n");

	/* Receive a user-provided key */
	printf("1. Receiving user-provided AES-128 key...\n");
	print_hex("   Input key", user_key, sizeof(user_key));
	
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
									 TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE);
	op.params[0].tmpref.buffer = user_key;
	op.params[0].tmpref.size = sizeof(user_key);

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "RECEIVE_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	printf("   Received key stored\n\n");

	/* Output the received key */
	printf("2. Outputting key...\n");
	memset(&op, 0, sizeof(op));
	memset(key_buffer, 0, sizeof(key_buffer));
	
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
									 TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE);
	op.params[0].tmpref.buffer = key_buffer;
	op.params[0].tmpref.size = sizeof(key_buffer);

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "OUTPUT_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	print_hex("   Key data", key_buffer, op.params[0].tmpref.size);
	
	/* Verify it matches what we sent */
	if (memcmp(key_buffer, user_key, sizeof(user_key)) == 0) {
		printf("   Key matches original!\n\n");
	} else {
		printf("   Error: Key mismatch!\n\n");
	}

	/* Delete the key */
	printf("3. Deleting key...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE,
									 TEEC_NONE);

	res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "DELETE_KEY failed with code 0x%x origin 0x%x", res, err_origin);

	printf("   Key deleted successfully\n\n");

	/*
	 * We're done with the TA, close the session and
	 * destroy the context.
	 */
	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);

	printf("=== All tests completed successfully! ===\n");
	return 0;
}
