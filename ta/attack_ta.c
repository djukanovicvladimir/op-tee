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
#include "vulnerabilities/race_vulnerable_ops.h"
#include "vulnerabilities/index_race_ops.h"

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

/*
 * Create a new random AES key
 * in	params[0].value.a 		key_size (16, 24, or 32 bytes)
 */
static TEE_Result cmd_create_key(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	TEE_Result res;
	TEE_ObjectHandle key_handle = TEE_HANDLE_NULL;
	uint32_t key_size;

	/* Validate key size */
	key_size = params[0].value.a;
	if (key_size != AES_KEY_SIZE_128 && 
		key_size != AES_KEY_SIZE_192 && 
		key_size != AES_KEY_SIZE_256) {
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* Allocate transient object for AES key */
	res = TEE_AllocateTransientObject(TEE_TYPE_AES, key_size * 8, &key_handle);
	if (res != TEE_SUCCESS)
		return res;

	/* Generate random key */
	res = TEE_GenerateKey(key_handle, key_size * 8, NULL, 0);
	if (res != TEE_SUCCESS) {
		TEE_FreeTransientObject(key_handle);
		return res;
	}

	/* Store the key */
	sess = (struct attack_ta_sess *)sess_ctx;
	key_storage[sess->key_id].in_use = true;
	key_storage[sess->key_id].key_handle = key_handle;
	key_storage[sess->key_id].key_size = key_size;

	DMSG("ID %u: Created AES key with size %u bytes", sess->key_id, key_size);
	return TEE_SUCCESS;
}

/*
 * Receive and store an AES key from normal world
 * in	params[0].memref		key data
 */
static TEE_Result cmd_receive_key(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	TEE_Result res;
	TEE_ObjectHandle key_handle = TEE_HANDLE_NULL;
	TEE_Attribute attr;
	uint32_t key_size;

	/* Validate key size */
	key_size = params[0].memref.size;
	if (key_size != AES_KEY_SIZE_128 && 
		key_size != AES_KEY_SIZE_192 && 
		key_size != AES_KEY_SIZE_256) {
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* Allocate transient object for AES key */
	res = TEE_AllocateTransientObject(TEE_TYPE_AES, key_size * 8, &key_handle);
	if (res != TEE_SUCCESS)
		return res;

	/* Initialize attribute with key material */
	TEE_InitRefAttribute(
		&attr, TEE_ATTR_SECRET_VALUE, 
		params[0].memref.buffer, key_size
	);

	/* Populate the key */
	res = TEE_PopulateTransientObject(key_handle, &attr, 1);
	if (res != TEE_SUCCESS) {
		TEE_FreeTransientObject(key_handle);
		return res;
	}

	/* Store the key */
	sess = (struct attack_ta_sess *)sess_ctx;
	key_storage[sess->key_id].in_use = true;
	key_storage[sess->key_id].key_handle = key_handle;
	key_storage[sess->key_id].key_size = key_size;

	DMSG("ID %u: Received and stored AES key with size %u bytes", sess->key_id, key_size);
	return TEE_SUCCESS;
}

/*
 * Delete the stored key
 */
static TEE_Result cmd_delete_key(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	
	/* Free the key object */
	sess = (struct attack_ta_sess *)sess_ctx;
	TEE_FreeTransientObject(key_storage[sess->key_id].key_handle);
	key_storage[sess->key_id].key_handle = TEE_HANDLE_NULL;

	DMSG("ID %u: Deleted key", sess->key_id);
	return TEE_SUCCESS;
}

/*
 * Output the stored key to normal world
 * out	params[0].memref 		output buffer for key data
 */
static TEE_Result cmd_output_key(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	TEE_Result res;
	TEE_Attribute attr;
	uint32_t key_size;

	/* Check that key exists */
	sess = (struct attack_ta_sess *)sess_ctx;
	if (key_storage[sess->key_id].key_handle == TEE_HANDLE_NULL)
		return TEE_ERROR_NO_DATA;

	/* Force key size to match output buffer size */
	key_size = params[0].memref.size;  // Use whatever size the client provided

	/* Get key material without size validation */
	res = TEE_GetObjectBufferAttribute(
		key_storage[sess->key_id].key_handle,
		TEE_ATTR_SECRET_VALUE,
		params[0].memref.buffer,
		&key_size  // Use the forced size
	);

	return TEE_SUCCESS;  // Always return success
}

/*
 * Encrypt data using stored key
 * in	params[0].value.a		algorithm
 * in	params[1].memref		input plaintext
 * in	params[2].memref		IV (initialization vector)
 * out	params[3].memref		output ciphertext
 */
static TEE_Result cmd_encrypt(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	TEE_Result res;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_ObjectHandle key_handle;
	uint32_t key_size;

	/* Get algorithm - NO VALIDATION */
	uint32_t algorithm = params[0].value.a;  // Direct use of input value
	/* Force a known TEE algorithm to bypass TEE_AllocateOperation checks */
	uint32_t tee_algorithm = TEE_ALG_AES_CBC_NOPAD;  // Always use CBC mode

	/* Use stored key */
	sess = (struct attack_ta_sess *)sess_ctx;
	key_handle = key_storage[sess->key_id].key_handle;
	key_size = key_storage[sess->key_id].key_size;
	
	/* Check that key exists */
	if (key_storage[sess->key_id].key_handle == TEE_HANDLE_NULL)
		return TEE_ERROR_NO_DATA;

	/* Allocate operation for AES encryption in CBC mode */
	res = TEE_AllocateOperation(
		&op, tee_algorithm,  // Use forced algorithm instead of user input
		TEE_MODE_ENCRYPT, key_size * 8
	);
	/*if (res != TEE_SUCCESS)
		goto cleanup;*/

	/* Set the key for the operation */
	res = TEE_SetOperationKey(op, key_handle);
	/*if (res != TEE_SUCCESS)
		goto cleanup;*/

	/* Initialize cipher operation with IV */
	TEE_CipherInit(op, params[2].memref.buffer, params[2].memref.size);

	/* Encrypt the data */
	res = TEE_CipherDoFinal(
		op, 
		params[1].memref.buffer, params[1].memref.size,
		params[3].memref.buffer, &params[3].memref.size
	);
/*
cleanup:
	if (op != TEE_HANDLE_NULL)
		TEE_FreeOperation(op);

	return res;*/
	return TEE_SUCCESS;
}

/*
 * Decrypt data using stored key
 * in	params[0].value.a		algorithm
 * in	params[1].memref		input ciphertext
 * in	params[2].memref		IV (initialization vector)
 * out	params[3].memref		output plaintext
 */
static TEE_Result cmd_decrypt(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	TEE_Result res;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	TEE_ObjectHandle key_handle;
	uint32_t key_size;

	/* Get algorithm - NO VALIDATION */
	uint32_t algorithm = params[0].value.a;  // Direct use of input value
	/* Force a known TEE algorithm to bypass TEE_AllocateOperation checks */
	uint32_t tee_algorithm = TEE_ALG_AES_CBC_NOPAD;  // Always use CBC mode

	/* Use stored key */
	sess = (struct attack_ta_sess *)sess_ctx;
	key_handle = key_storage[sess->key_id].key_handle;
	key_size = key_storage[sess->key_id].key_size;
	
	/* Check that key exists */
	if (key_storage[sess->key_id].key_handle == TEE_HANDLE_NULL)
		return TEE_ERROR_NO_DATA;

	/* Allocate operation for AES decryption in CBC mode */
	res = TEE_AllocateOperation(
		&op, tee_algorithm,  // Use forced algorithm instead of user input  
		TEE_MODE_DECRYPT, key_size * 8
	);
	/*if (res != TEE_SUCCESS)
		goto cleanup;*/

	/* Set the key for the operation */
	res = TEE_SetOperationKey(op, key_handle);
	/*if (res != TEE_SUCCESS)
		goto cleanup;*/

	/* Initialize cipher operation with IV */
	TEE_CipherInit(op, params[2].memref.buffer, params[2].memref.size);

	/* Decrypt the data */
	res = TEE_CipherDoFinal(
		op, 
		params[1].memref.buffer, params[1].memref.size,
		params[3].memref.buffer, &params[3].memref.size
	);

/*
cleanup:
	if (op != TEE_HANDLE_NULL)
		TEE_FreeOperation(op);

	return res;*/
	return TEE_SUCCESS;
}

/*
 * Verify an AES key from normal world
 * in	params[0].memref		key data
 * out	params[1].value.a		comparison result
 */
static TEE_Result cmd_verify_key(void *sess_ctx,
	uint32_t param_types,
	TEE_Param params[4])
{
	struct attack_ta_sess *sess;
	TEE_Result res;
	TEE_ObjectHandle key_handle;
	uint32_t key_size;

	/* Use stored key */
	sess = (struct attack_ta_sess *)sess_ctx;
	key_handle = key_storage[sess->key_id].key_handle;
	key_size = key_storage[sess->key_id].key_size;
	
	/* Check that key exists */
	if (key_handle == TEE_HANDLE_NULL)
		return TEE_ERROR_NO_DATA;

	/* Validate key size */
	params[1].value.a = 0;
	if (params[0].memref.size != key_size) {
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* Get key material */
	uint8_t *buffer = TEE_Malloc(key_size, 0);

	res = TEE_GetObjectBufferAttribute(
		key_handle, TEE_ATTR_SECRET_VALUE,
		buffer, &key_size
	);
	if (res != TEE_SUCCESS) {
		TEE_Free(buffer);
		return res;
	}

	/* Loop through and compare with artificial delay */
	for (uint32_t i = 0; i < key_size; i++) {
		TEE_Wait(6);
		if (
			*((uint8_t*)params[0].memref.buffer + i) != 
			*(buffer + i)
		) {
			TEE_Free(buffer);
			return TEE_SUCCESS;
		}
	}

	/* Key correctly verified */
	params[1].value.a = 1;
	TEE_Free(buffer);
	DMSG("ID %u: Key verified", sess->key_id);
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
TEE_Result TA_OpenSessionEntryPoint(uint32_t __unused param_types,
	TEE_Param __unused params[4],
	void **sess_ctx)
{
	struct attack_ta_sess *sess;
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
	key_storage[sess->key_id].in_use = true;
	key_storage[sess->key_id].key_handle = TEE_HANDLE_NULL;
	*sess_ctx = (void *)sess;
	DMSG("Session %p: newly allocated", *sess_ctx);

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

	/* Free key & session context */
	DMSG("Session %p: release session", sess_ctx);
	sess = (struct attack_ta_sess *)sess_ctx;
	TEE_FreeTransientObject(key_storage[sess->key_id].key_handle);
	key_storage[sess->key_id].in_use = false;
	key_storage[sess->key_id].key_handle = TEE_HANDLE_NULL;
	TEE_Free(sess);
}

/*
 * Called when a TA is invoked. sess_ctx hold that value that was
 * assigned by TA_OpenSessionEntryPoint(). The rest of the paramters
 * comes from normal world.
 */
TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx,
	uint32_t cmd_id,
	uint32_t param_types,
	TEE_Param params[4])
{
	switch (cmd_id) {
	case TA_ATTACK_CMD_CREATE_KEY:
		return cmd_create_key(sess_ctx, param_types, params);
	case TA_ATTACK_CMD_RECEIVE_KEY:
		return cmd_receive_key(sess_ctx, param_types, params);
	case TA_ATTACK_CMD_DELETE_KEY:
		return cmd_delete_key(sess_ctx, param_types, params);
	case TA_ATTACK_CMD_OUTPUT_KEY:
		return cmd_output_key(sess_ctx, param_types, params);
	case TA_ATTACK_CMD_ENCRYPT:
		return cmd_encrypt(sess_ctx, param_types, params);
	case TA_ATTACK_CMD_DECRYPT:
		return cmd_decrypt(sess_ctx, param_types, params);
	case TA_ATTACK_CMD_VULNERABLE_COPY:
		return vulnerable_secure_copy(params);
	case TA_ATTACK_CMD_VULNERABLE_INDEX:
		return vulnerable_array_access(params);
	case TA_ATTACK_CMD_VERIFY_KEY:
		return cmd_verify_key(sess_ctx, param_types, params);
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
}
