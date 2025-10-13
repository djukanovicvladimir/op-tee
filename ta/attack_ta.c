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

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include <attack_ta.h>

/* Key storage structure */
typedef struct {
	bool in_use;
	TEE_ObjectHandle key_handle;
	uint32_t key_size;
} stored_key_t;

/* Global key storage - each session can have 1 key */
static stored_key_t* key_storage;

/* Session context: containing key ID */
struct attack_ta_sess {
	uint32_t key_id;
};

/* ============================================================
 * Helper functions
 * ============================================================
 */

/*
 * Find a free slot in key storage
 */
static uint32_t find_free_slot()
{
	for (uint32_t i = 0; i < MAX_STORED_KEYS; i++) {
		if (!key_storage[i].in_use) {
			return i;
		}
	}
	return MAX_STORED_KEYS;
}

/* ============================================================
 * Command functions
 * ============================================================
 */

static TEE_Result inc_value(uint32_t param_types,
	TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
						   TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE);

	DMSG("has been called");

	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;

	IMSG("Got value: %u from NW", params[0].value.a);
	params[0].value.a++;
	IMSG("Increase value to: %u", params[0].value.a);

	return TEE_SUCCESS;
}

static TEE_Result dec_value(uint32_t param_types,
	TEE_Param params[4])
{
	uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
						   TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE,
						   TEE_PARAM_TYPE_NONE);

	DMSG("has been called");

	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;

	IMSG("Got value: %u from NW", params[0].value.a);
	params[0].value.a--;
	IMSG("Decrease value to: %u", params[0].value.a);

	return TEE_SUCCESS;
}

/* ============================================================
 * Trusted Application interface
 * ============================================================
 */

/*
 * Called when the instance of the TA is created. This is the first call in
 * the TA.
 */
TEE_Result TA_CreateEntryPoint(void)
{
	DMSG("has been called");

	/* Allocate space for keys & fill with 0s */
	key_storage = TEE_Malloc(sizeof(stored_key_t) * MAX_STORED_KEYS, 0);
	if (!key_storage)
		return TEE_ERROR_OUT_OF_MEMORY;

	TEE_MemFill(key_storage, 0, sizeof(stored_key_t) * MAX_STORED_KEYS);
	return TEE_SUCCESS;
}

/*
 * Called when the instance of the TA is destroyed if the TA has not
 * crashed or panicked. This is the last call in the TA.
 */
void TA_DestroyEntryPoint(void)
{
	DMSG("has been called");
	/* Clean up any stored keys */
	for (uint32_t i = 0; i < MAX_STORED_KEYS; i++) {
		if (key_storage[i].in_use) {
			TEE_FreeTransientObject(key_storage[i].key_handle);
			key_storage[i].in_use = false;
		}
	}
	/* Free keys */
	TEE_Free(key_storage);
}

/*
 * Called when a new session is opened to the TA. *sess_ctx can be updated
 * with a value to be able to identify this session in subsequent calls to the
 * TA. In this function you will normally do the global initialization for the
 * TA.
 */
TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types,
		TEE_Param __maybe_unused params[4],
		void **sess_ctx)
{
	struct attack_ta_sess *sess;
	// uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
	// 					   TEE_PARAM_TYPE_NONE,
	// 					   TEE_PARAM_TYPE_NONE,
	// 					   TEE_PARAM_TYPE_NONE);
	// if (param_types != exp_param_types)
	// 	return TEE_ERROR_BAD_PARAMETERS;
	DMSG("has been called");

	/* Find available key slot */
	uint32_t key_id = find_free_slot();
	if (key_id == MAX_STORED_KEYS)
		return TEE_ERROR_OUT_OF_MEMORY;

	/* Allocate session context */
	sess = TEE_Malloc(sizeof(*sess), 0);
	if (!sess)
		return TEE_ERROR_OUT_OF_MEMORY;

	sess->key_id = key_id;
	*sess_ctx = (void *)sess;
	DMSG("Session %p: newly allocated", *sess_ctx);
	
	/* Unused parameters */
	(void)&params;

	/* If return value != TEE_SUCCESS the session will not be created. */
	return TEE_SUCCESS;
}

/*
 * Called when a session is closed, sess_ctx hold the value that was
 * assigned by TA_OpenSessionEntryPoint().
 */
void TA_CloseSessionEntryPoint(void *sess_ctx)
{
	struct attack_ta_sess *sess;

	/* Free session context */
	DMSG("Session %p: release session", sess_ctx);
	sess = (struct aes_cipher *)sess_ctx;
	TEE_Free(sess);
}

/*
 * Called when a TA is invoked. sess_ctx hold that value that was
 * assigned by TA_OpenSessionEntryPoint(). The rest of the paramters
 * comes from normal world.
 */
TEE_Result TA_InvokeCommandEntryPoint(void __maybe_unused *sess_ctx,
			uint32_t cmd_id,
			uint32_t param_types, TEE_Param params[4])
{
	(void)&sess_ctx; /* Unused parameter */

	switch (cmd_id) {
	case TA_ATTACK_CMD_INC_VALUE:
		return inc_value(param_types, params);
	// case TA_ATTACK_CMD_DEC_VALUE:
	// 	return dec_value(param_types, params);
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
}
