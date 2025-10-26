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

/* Local headers & definitions */
#include "include/timing_attack.h"

#define AES_TEST_BUFFER_SIZE	64
#define AES_BLOCK_SIZE			16		/* Cannot be changed */

/* Helper function to print hex data */
static void print_hex(const char *label, const uint8_t *data, uint32_t len)
{
	printf("%s: ", label);
	for (uint32_t i = 0; i < len; i++) {
		printf("%02x", data[i]);
	}
	printf("\n");
}

/* Helper function to set IV based on algorithm */
static void set_iv(TEEC_TempMemoryReference* tmpref, 
	uint32_t algorithm, uint8_t* iv)
{
	switch (algorithm) {
	case AES_ALGO_ECB:
		tmpref->buffer = NULL; 			/* ECB: NULL */
		tmpref->size = 0;				/* ECB: 0 */
		break;
	default:
		tmpref->buffer = iv; 			/* CBC/CTR: iv */
		tmpref->size = AES_BLOCK_SIZE;	/* CBC/CTR: 16 */
		break;
	}
}

// Program can be called with "t", "a" or "ta"
// t = tests
// a = attacks
int main(int argc, char *argv[])
{
	// Check if we will run the tests / attacks
	if (argc > 1) {
		// Check if tests enabled
		if (strcmp(argv[1], "t") == 0 || strcmp(argv[1], "ta") == 0) {
			// Main TEE variables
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
			uint32_t algorithm;
			uint8_t iv[AES_BLOCK_SIZE];
			uint8_t plaintext[AES_TEST_BUFFER_SIZE];
			uint8_t ciphertext[AES_TEST_BUFFER_SIZE];
			uint8_t decrypted[AES_TEST_BUFFER_SIZE];

			/* Load dummy IV & plaintext values */
			memset(iv, 0x1c, sizeof(iv));
			memset(plaintext, 0xde, sizeof(plaintext));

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

			/* Use the key to encrypt */
			printf("3. Encryption (CBC)...\n");
			memset(&op, 0, sizeof(op));
			op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_OUTPUT);
			algorithm = AES_ALGO_CBC; /* CBC mode */
			op.params[0].value.a = algorithm;
			op.params[1].tmpref.buffer = plaintext;
			op.params[1].tmpref.size = AES_TEST_BUFFER_SIZE;
			set_iv(&op.params[2].tmpref, algorithm, iv);
			op.params[3].tmpref.buffer = ciphertext;
			op.params[3].tmpref.size = AES_TEST_BUFFER_SIZE;

			res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
			if (res != TEEC_SUCCESS)
				errx(1, "ENCRYPT failed with code 0x%x origin 0x%x", res, err_origin);

			/* Use the key to decrypt */
			printf("4. Decryption (CBC)...\n");
			memset(&op, 0, sizeof(op));
			op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_OUTPUT);
			algorithm = AES_ALGO_CBC; /* CBC mode */
			op.params[0].value.a = algorithm;
			op.params[1].tmpref.buffer = ciphertext;
			op.params[1].tmpref.size = AES_TEST_BUFFER_SIZE;
			set_iv(&op.params[2].tmpref, algorithm, iv);
			op.params[3].tmpref.buffer = decrypted;
			op.params[3].tmpref.size = AES_TEST_BUFFER_SIZE;

			res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_DECRYPT, &op, &err_origin);
			if (res != TEEC_SUCCESS)
				errx(1, "DECRYPT failed with code 0x%x origin 0x%x", res, err_origin);

			print_hex("   Plaintext", plaintext, sizeof(plaintext));
			print_hex("   Ciphertext", ciphertext, sizeof(ciphertext));
			print_hex("   Decrypted", decrypted, sizeof(decrypted));

			/* Verify plaintext matching */
			if (memcmp(plaintext, decrypted, sizeof(plaintext)) == 0) {
				printf("   Plaintext matches original!\n\n");
			} else {
				printf("   Error: Plaintext mismatch!\n\n");
			}

			/* Delete the key */
			printf("5. Deleting key...\n");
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

			/* Use the key to encrypt */
			printf("3. Encryption (CTR)...\n");
			memset(&op, 0, sizeof(op));
			op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_OUTPUT);
			algorithm = AES_ALGO_CTR; /* CTR mode */
			op.params[0].value.a = algorithm;
			op.params[1].tmpref.buffer = plaintext;
			op.params[1].tmpref.size = AES_TEST_BUFFER_SIZE;
			set_iv(&op.params[2].tmpref, algorithm, iv);
			op.params[3].tmpref.buffer = ciphertext;
			op.params[3].tmpref.size = AES_TEST_BUFFER_SIZE;

			res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
			if (res != TEEC_SUCCESS)
				errx(1, "ENCRYPT failed with code 0x%x origin 0x%x", res, err_origin);

			/* Use the key to decrypt */
			printf("4. Decryption (CTR)...\n");
			memset(&op, 0, sizeof(op));
			op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_INPUT,
											TEEC_MEMREF_TEMP_OUTPUT);
			algorithm = AES_ALGO_CTR; /* CTR mode */
			op.params[0].value.a = algorithm;
			op.params[1].tmpref.buffer = ciphertext;
			op.params[1].tmpref.size = AES_TEST_BUFFER_SIZE;
			set_iv(&op.params[2].tmpref, algorithm, iv);
			op.params[3].tmpref.buffer = decrypted;
			op.params[3].tmpref.size = AES_TEST_BUFFER_SIZE;

			res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_DECRYPT, &op, &err_origin);
			if (res != TEEC_SUCCESS)
				errx(1, "DECRYPT failed with code 0x%x origin 0x%x", res, err_origin);

			print_hex("   Plaintext", plaintext, sizeof(plaintext));
			print_hex("   Ciphertext", ciphertext, sizeof(ciphertext));
			print_hex("   Decrypted", decrypted, sizeof(decrypted));

			/* Verify plaintext matching */
			if (memcmp(plaintext, decrypted, sizeof(plaintext)) == 0) {
				printf("   Plaintext matches original!\n\n");
			} else {
				printf("   Error: Plaintext mismatch!\n\n");
			}

			/* Delete the key */
			printf("5. Deleting key...\n");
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
			* TEST 3: Buffer Overflow Tests  
			* ======================================== */
			printf("=== TEST 3: Buffer Overflow Tests ===\n\n");

			/* Test 1: Oversized key injection */
			printf("1. Testing oversized key input...\n");
			char *big_buf = malloc(4096); // 4KB buffer
			if (!big_buf) {
				errx(1, "Failed to allocate test buffer");
			}
			memset(big_buf, 'A', 4096);

			memset(&op, 0, sizeof(op));
			op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_NONE,
                                           TEEC_NONE,
                                           TEEC_NONE);
            op.params[0].tmpref.buffer = big_buf;
            op.params[0].tmpref.size = 4096;

            res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
            printf("   Oversized key test result: 0x%x (origin 0x%x)\n", res, err_origin);
            
            /* Test 2: Oversized plaintext for encryption */
            printf("2. Testing oversized plaintext input...\n");
            memset(&op, 0, sizeof(op));
            op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                           TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_MEMREF_TEMP_OUTPUT);
            algorithm = AES_ALGO_CBC;
            op.params[0].value.a = algorithm;
            op.params[1].tmpref.buffer = big_buf;
            op.params[1].tmpref.size = 4096;
            set_iv(&op.params[2].tmpref, algorithm, iv);
            op.params[3].tmpref.buffer = big_buf; // Reuse buffer for output
            op.params[3].tmpref.size = 4096;

            res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
            printf("   Oversized encrypt test result: 0x%x (origin 0x%x)\n", res, err_origin);

            /* Test 3: Zero-size buffer test */
            printf("3. Testing zero-size buffer...\n");
            memset(&op, 0, sizeof(op));
            op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                           TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_MEMREF_TEMP_OUTPUT);
            algorithm = AES_ALGO_CBC;
            op.params[0].value.a = algorithm;
            op.params[1].tmpref.buffer = big_buf;
            op.params[1].tmpref.size = 0; // Zero size
            set_iv(&op.params[2].tmpref, algorithm, iv);
            op.params[3].tmpref.buffer = big_buf;
            op.params[3].tmpref.size = 4096;

            res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
            printf("   Zero-size buffer test result: 0x%x (origin 0x%x)\n", res, err_origin);

            free(big_buf);
            printf("\n");

			/* ========================================
            * TEST 4: Buffer Truncation Tests  
            * ======================================== */
            printf("=== TEST 4: Buffer Truncation Tests ===\n\n");

            /* Test 1: Under-sized output buffer for key */
            printf("1. Testing under-sized buffer for key output...\n");
            char small_buf[16];
            memset(&op, 0, sizeof(op));
            op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
                                           TEEC_NONE,
                                           TEEC_NONE,
                                           TEEC_NONE);
            op.params[0].tmpref.buffer = small_buf;
            op.params[0].tmpref.size = sizeof(small_buf);

            /* Try to output 256-bit key into 128-bit buffer */
            res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
            if (res == TEEC_ERROR_SHORT_BUFFER) {
                printf("   TA correctly reported short buffer (origin 0x%x)\n", err_origin);
            } else {
                printf("   Unexpected result for short buffer test: 0x%x\n", res);
            }

            /* Test 2: Under-sized output buffer for encryption */
            printf("\n2. Testing under-sized buffer for encryption...\n");
            memset(&op, 0, sizeof(op));
            op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                           TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_MEMREF_TEMP_INPUT,
                                           TEEC_MEMREF_TEMP_OUTPUT);
            algorithm = AES_ALGO_CBC;
            op.params[0].value.a = algorithm;
            op.params[1].tmpref.buffer = plaintext;
            op.params[1].tmpref.size = AES_TEST_BUFFER_SIZE;
            set_iv(&op.params[2].tmpref, algorithm, iv);
            op.params[3].tmpref.buffer = small_buf;
            op.params[3].tmpref.size = sizeof(small_buf); // Too small for output

            res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
            if (res == TEEC_ERROR_SHORT_BUFFER) {
                printf("   TA correctly reported short buffer (origin 0x%x)\n", err_origin);
            } else {
                printf("   Unexpected result for short buffer test: 0x%x\n", res);
            }

            printf("\n");

            /* ========================================
            * TEST 5: Fuzzing with Random Inputs
            * ======================================== */
            printf("=== TEST 5: Fuzzing with Random Inputs ===\n\n");

            /* Initialize random seed */
            srand(time(NULL));

            /* Allocate fuzzing buffers */
            uint8_t *fuzz_buf = malloc(8192);  // 8KB for fuzzing
            uint8_t *result_buf = malloc(8192);
            if (!fuzz_buf || !result_buf) {
                errx(1, "Failed to allocate fuzzing buffers");
            }

            /* Test cases with random sizes and content */
            const int NUM_FUZZ_ITERATIONS = 100;
            printf("Running %d fuzz iterations...\n\n", NUM_FUZZ_ITERATIONS);

            for (int i = 0; i < NUM_FUZZ_ITERATIONS; i++) {
                /* Generate random size between 0 and 8KB */
                size_t fuzz_size = rand() % 8192;
                
                /* Fill buffer with random data */
                for (size_t j = 0; j < fuzz_size; j++) {
                    fuzz_buf[j] = rand() & 0xFF;
                }

                /* Pick random algorithm */
                uint32_t fuzz_algo = rand() % 4;  // Random algo 0-3
                
                /* Randomly corrupt IV */
                uint8_t fuzz_iv[32];  // Oversized for testing
                for (int j = 0; j < sizeof(fuzz_iv); j++) {
                    fuzz_iv[j] = rand() & 0xFF;
                }

                /* Test 1: Fuzzing key input */
                memset(&op, 0, sizeof(op));
                op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                               TEEC_NONE,
                                               TEEC_NONE,
                                               TEEC_NONE);
                op.params[0].tmpref.buffer = fuzz_buf;
                op.params[0].tmpref.size = fuzz_size;

                res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
                if (res != TEEC_ERROR_BAD_PARAMETERS) {
                    printf("Fuzz #%d: Unexpected key result with size %zu: 0x%x\n", 
                           i, fuzz_size, res);
                }

                /* Test 2: Fuzzing encryption */
                memset(&op, 0, sizeof(op));
                op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                               TEEC_MEMREF_TEMP_INPUT,
                                               TEEC_MEMREF_TEMP_INPUT,
                                               TEEC_MEMREF_TEMP_OUTPUT);
                op.params[0].value.a = fuzz_algo;
                op.params[1].tmpref.buffer = fuzz_buf;
                op.params[1].tmpref.size = fuzz_size;
                op.params[2].tmpref.buffer = fuzz_iv;
                op.params[2].tmpref.size = rand() % 32;  // Random IV size
                op.params[3].tmpref.buffer = result_buf;
                op.params[3].tmpref.size = fuzz_size;

                res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
                if (res != TEEC_ERROR_BAD_PARAMETERS && 
                    res != TEEC_ERROR_SHORT_BUFFER) {
                    printf("Fuzz #%d: Unexpected encrypt result: 0x%x\n", i, res);
                    printf("  Algorithm: 0x%x\n", fuzz_algo);
                    printf("  Input size: %zu\n", fuzz_size);
                    printf("  IV size: %zu\n", op.params[2].tmpref.size);
                }

                /* Test 3: Fuzzing decryption with same random data */
                memset(&op, 0, sizeof(op));
                op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                               TEEC_MEMREF_TEMP_INPUT,
                                               TEEC_MEMREF_TEMP_INPUT,
                                               TEEC_MEMREF_TEMP_OUTPUT);
                op.params[0].value.a = fuzz_algo;
                op.params[1].tmpref.buffer = fuzz_buf;
                op.params[1].tmpref.size = fuzz_size;
                op.params[2].tmpref.buffer = fuzz_iv;
                op.params[2].tmpref.size = rand() % 32;
                op.params[3].tmpref.buffer = result_buf;
                op.params[3].tmpref.size = fuzz_size;

                res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_DECRYPT, &op, &err_origin);
                if (res != TEEC_ERROR_BAD_PARAMETERS && 
                    res != TEEC_ERROR_SHORT_BUFFER) {
                    printf("Fuzz #%d: Unexpected decrypt result: 0x%x\n", i, res);
                }
            }

            free(fuzz_buf);
            free(result_buf);

            /*
            * We're done with the TA, close the session and
            * destroy the context.
            */
            TEEC_CloseSession(&sess);
            TEEC_FinalizeContext(&ctx);

            printf("=== All tests completed successfully! ===\n");
		}
		
		// Check if attack enabled
		if (strcmp(argv[1], "a") == 0 || strcmp(argv[1], "ta") == 0) {
			main_timing_attack();
		}
	}

	return 0;
}
