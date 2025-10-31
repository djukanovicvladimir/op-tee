/*
 * Copyright (c) 2016-2017, Linaro Limited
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
#ifndef TA_ATTACK_H
#define TA_ATTACK_H


/*
 * This UUID is generated with uuidgen
 * the ITU-T UUID generator at http://www.itu.int/ITU-T/asn1/uuid.html
 */
#define TA_ATTACK_UUID \
	{ 0xab7c995e, 0x2a1c, 0x47ac, \
		{ 0x91, 0xe3, 0x5e, 0x4f, 0x1e, 0x07, 0x7c, 0xf7} }

/* The function IDs implemented in this TA */
/*
 * Create a new random AES key
 * in	params[0].value.a 		key_size (16, 24, or 32 bytes)
 */
#define TA_ATTACK_CMD_CREATE_KEY		0

/*
 * Receive and store an AES key from normal world
 * in	params[0].memref		key data
 */
#define TA_ATTACK_CMD_RECEIVE_KEY		1

/*
 * Delete the stored key
 */
#define TA_ATTACK_CMD_DELETE_KEY		2

/*
 * Output the stored key to normal world
 * out	params[0].memref 		output buffer for key data
 */
#define TA_ATTACK_CMD_OUTPUT_KEY		3

/*
 * Encrypt data using stored key
 * in	params[0].value.a		algorithm
 * in	params[1].memref		input plaintext
 * in	params[2].memref		IV (initialization vector)
 * out	params[3].memref		output ciphertext
 */
#define TA_ATTACK_CMD_ENCRYPT			4

/*
 * Decrypt data using stored key
 * in	params[0].value.a		algorithm
 * in	params[1].memref		input ciphertext
 * in	params[2].memref		IV (initialization vector)
 * out	params[3].memref		output plaintext
 */
#define TA_ATTACK_CMD_DECRYPT			5

/*
* VULNERABLE: Secure copy with TOCTOU race condition
* in	params[0].memref		source buffer (contains size at offset 0)
* in	params[1].memref		data to copy
* out	params[2].memref		destination buffer
*/
#define TA_ATTACK_CMD_VULNERABLE_COPY	6

/*
* VULNERABLE: Secure copy with TOCTOU race condition
* in	params[0].memref		source buffer (contains index at offset 0)
* in	params[1].memref		data to copy
* out	params[2].memref		destination buffer
*/
#define TA_ATTACK_CMD_VULNERABLE_INDEX	7

/*
 * Verify key with stored key
 * in	params[0].memref		key data
 * out	params[1].value.a		comparison result (0 = false, 1 = true)
 */
#define TA_ATTACK_CMD_VERIFY_KEY		8

/*
 * Number of commands implemented
 */
#define TA_ATTACK_CMD_NR    9

/* Secure copy buffer limits */
#define SECURE_COPY_MAX_SIZE			64

/* AES key sizes */
#define AES_KEY_SIZE_128				16
#define AES_KEY_SIZE_192				24
#define AES_KEY_SIZE_256				32

/* AES algorithms */
#define AES_ALGO_ECB					0
#define AES_ALGO_CBC					1
#define AES_ALGO_CTR					2

/* Maximum number of stored keys */
#define MAX_STORED_KEYS					8

#endif /*TA_ATTACK_H*/
