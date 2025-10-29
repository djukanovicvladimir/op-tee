#ifndef TA_FUZZING_ATTACK_H
#define TA_FUZZING_ATTACK_H

#include <err.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include <tee_client_api.h>
#include <attack_ta.h>
#include "utils.h"

/* ANSI color codes for output */
#define COLOR_RED     "\x1b[31m"
#define COLOR_GREEN   "\x1b[32m"
#define COLOR_YELLOW  "\x1b[33m"
#define COLOR_BLUE    "\x1b[34m"
#define COLOR_MAGENTA "\x1b[35m"
#define COLOR_CYAN    "\x1b[36m"
#define COLOR_RESET   "\x1b[0m"

static test_stats_t stats = {0};

/* Helper: Print test result */
static void print_result(const char *test_name, TEEC_Result res, const char *expected)
{
	stats.total_tests++;
	printf("  [%s] %s: 0x%x - %s\n",
		res == TEEC_SUCCESS ? COLOR_GREEN "PASS" : COLOR_YELLOW "FAIL" COLOR_RESET,
		test_name, res, expected);

	if (res == TEEC_SUCCESS) {
		stats.passed++;
		printf("\n" COLOR_GREEN "  Success\n" COLOR_RESET);

	} else if (res == TEEC_ERROR_BAD_PARAMETERS || res == TEEC_ERROR_SHORT_BUFFER) {
		stats.failed++;
		printf("\n" COLOR_YELLOW "  Failure type: %s\n" COLOR_RESET, expected);
	} else {
		stats.anomalies++;
		printf("\n"COLOR_RED"  Anomaly detected! Result: 0x%x\n" COLOR_RESET, res);
	}
}


/* ====== OVERSIZED BUFFER ATTACK ====== */
static void attack_oversized_buffers(TEEC_Session *sess)
{
	print_header("OVERSIZED BUFFER INJECTION");
	TEEC_Result res;
	TEEC_Operation op;
	uint32_t err_origin;
	uint8_t *huge_buffer;

	printf("Testing buffer overflow attempts...\n\n");

	/* Test 1: Oversized key reception */
	printf("1. Sending oversized key (1024 bytes)...\n");
	huge_buffer = malloc(1024);
	memset(huge_buffer, 0xAA, 1024);

	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
									 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = huge_buffer;
	op.params[0].tmpref.size = 1024;

	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
	print_result("Oversized key (1024 bytes)", res, "Should reject (BAD_PARAMETERS)");

	free(huge_buffer); // No more needed after Test 1



	/* Test 2: Zero-size key */
	printf("\n2. Sending zero-size key...\n");
	op.params[0].tmpref.size = 0;
	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
	print_result("Zero-size key", res, "Should reject (BAD_PARAMETERS)");



	/* Test 3: Invalid key size (17 bytes) */
	printf("\n3. Sending invalid key size (17 bytes)...\n");
	op.params[0].tmpref.size = 17;
	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
	print_result("Invalid key size (17)", res, "Should reject (BAD_PARAMETERS)");



	/* Test 4: Create valid key, then output to undersized buffer */
	printf("\n4. Creating key, then reading into tiny buffer (4 bytes)...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].value.a = AES_KEY_SIZE_128;
	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);

	if (res == TEEC_SUCCESS) {
		uint8_t tiny_buffer[4];
		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
										 TEEC_NONE, TEEC_NONE, TEEC_NONE);
		op.params[0].tmpref.buffer = tiny_buffer;
		op.params[0].tmpref.size = 4;

		res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
		print_result("Undersized output buffer", res, "Should reject (SHORT_BUFFER)");

		/* Cleanup */
		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
		TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
	}



	/* Test 5: Massive encryption buffer */
	printf("\n5. Progressive buffer size encryption test...\n");
	printf("   Starting at 8 KiB, doubling until failure or 1MB limit\n\n");
	uint8_t iv[16];
	memset(iv, 0, 16);

	/* Create a key first */
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].value.a = AES_KEY_SIZE_128;
	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);

	if (res == TEEC_SUCCESS) {
		size_t current_size = MIN_MASSIVE_SIZE;
		size_t max_size = MAX_MASSIVE_SIZE;
		int iteration = 1;
		int total_success = 0;
		while (current_size <= max_size) {
			uint8_t *massive_input = malloc(current_size);
			uint8_t *massive_output = malloc(current_size);

			if (!massive_input || !massive_output) {
				printf("   Iter [%d] - Size: %zu bytes - " COLOR_RED "Failed to allocate memory" COLOR_RESET "\n",
					iteration, current_size);
				free(massive_input);
				free(massive_output);
				break;
			}

			/* Fill input with random data */
			fill_random(massive_input, current_size);

			/* Prepare encryption operation */
			memset(&op, 0, sizeof(op));
			op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
											 TEEC_MEMREF_TEMP_INPUT,
											 TEEC_MEMREF_TEMP_INPUT,
											 TEEC_MEMREF_TEMP_OUTPUT);
			op.params[0].value.a = AES_ALGO_CBC;
			op.params[1].tmpref.buffer = massive_input;
			op.params[1].tmpref.size = current_size;
			op.params[2].tmpref.buffer = iv;
			op.params[2].tmpref.size = 16;
			op.params[3].tmpref.buffer = massive_output;
			op.params[3].tmpref.size = current_size;

			/* Attempt encryption */
			res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);

			/* Print result for this iteration */
			if (res == TEEC_SUCCESS) {
				printf("   Iter [%d] - Size: %zu bytes (%zu KiB) - " COLOR_GREEN "SUCCESS" COLOR_RESET "\n",
					iteration, current_size, current_size / 1024);
				total_success++;
			} else {
				printf("   Iter [%d] - Size: %zu bytes (%zu KiB) - " COLOR_YELLOW "FAILED" COLOR_RESET " (0x%x)\n",
					iteration, current_size, current_size / 1024, res);

				/* Free buffers and stop on first failure */
				free(massive_input);
				free(massive_output);
				break;
			}

			/* Free buffers for this iteration */
			free(massive_input);
			free(massive_output);

			current_size *= 2;
			iteration++;
		}

		printf("\n   Summary: Successfully encrypted with %d different buffer sizes\n", total_success);
		if (current_size > max_size) {
			printf("   " COLOR_GREEN "Reached maximum test size %zu KiB without failure" COLOR_RESET "\n", (size_t)MAX_MASSIVE_SIZE/1024);
		} else {
			printf("   " COLOR_YELLOW "Stopped at %zu KiB due to failure" COLOR_RESET "\n", (current_size / 2)/1024);
		}

		/* Cleanup */
		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
		TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
	}

}

/* ====== MALFORMED PARAMETER COMBINATIONS ATTACK ====== */
static void attack_malformed_params(TEEC_Session *sess)
{
	print_header("MALFORMED PARAMETER COMBINATIONS");
	TEEC_Result res;
	TEEC_Operation op;
	uint32_t err_origin;
	uint8_t buffer[64];

	printf("Testing invalid parameter type combinations...\n\n");

	/* Test 1: Wrong parameter types for CREATE_KEY */
	printf("1. CREATE_KEY with MEMREF instead of VALUE...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,  /* Wrong! Should be VALUE */
									 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = buffer;
	op.params[0].tmpref.size = 16;

	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
	print_result("Wrong param type (CREATE_KEY)", res, "Should reject");

	/* Test 2: NULL buffer with non-zero size */
	printf("\n2. RECEIVE_KEY with NULL buffer but size=16...\n");
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
									 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = NULL;
	op.params[0].tmpref.size = 16;

	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_RECEIVE_KEY, &op, &err_origin);
	print_result("NULL buffer with size>0", res, "Should reject or crash");

	/* Test 3: Encrypt without IV for CBC mode */
	printf("\n3. CBC encryption with NULL IV...\n");

	/* Create key first */
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].value.a = AES_KEY_SIZE_128;
	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);

	if (res == TEEC_SUCCESS) {
		uint8_t plaintext[64];
		uint8_t ciphertext[64];
		memset(plaintext, 0xAB, 64);

		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
										 TEEC_MEMREF_TEMP_INPUT,
										 TEEC_MEMREF_TEMP_INPUT,
										 TEEC_MEMREF_TEMP_OUTPUT);
		op.params[0].value.a = AES_ALGO_CBC;
		op.params[1].tmpref.buffer = plaintext;
		op.params[1].tmpref.size = 64;
		op.params[2].tmpref.buffer = NULL;  // NULL IV
		op.params[2].tmpref.size = 0;
		op.params[3].tmpref.buffer = ciphertext;
		op.params[3].tmpref.size = 64;

		res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
		print_result("CBC with NULL IV", res, "Should crash or produce garbage");

		/* Cleanup */
		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
		TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
	}

	/* Test 4: Invalid algorithm ID */
	printf("\n4. Encryption with invalid algorithm (0xACDC)...\n");

	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].value.a = AES_KEY_SIZE_128;
	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);

	if (res == TEEC_SUCCESS) {
		uint8_t plaintext[64], ciphertext[64], iv[16];
		memset(plaintext, 0x42, 64);
		memset(iv, 0, 16);

		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
										 TEEC_MEMREF_TEMP_INPUT,
										 TEEC_MEMREF_TEMP_INPUT,
										 TEEC_MEMREF_TEMP_OUTPUT);
		op.params[0].value.a = 0xACDC;  /* Invalid! */
		op.params[1].tmpref.buffer = plaintext;
		op.params[1].tmpref.size = 64;
		op.params[2].tmpref.buffer = iv;
		op.params[2].tmpref.size = 16;
		op.params[3].tmpref.buffer = ciphertext;
		op.params[3].tmpref.size = 64;

		res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
		print_result("Invalid algorithm ID", res, "Should reject (BAD_PARAMETERS)");

		/* Cleanup */
		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
		TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
	} else {

	}

	/* Test 5: OUTPUT_KEY without creating key (uninitialized handle) */
	printf("\n5. OUTPUT_KEY on uninitialized session...\n");
	printf("   (Testing if TA validates handle existence vs just NULL check)\n");

	/* Try to output key without creating one first */
	/* The key_handle might be uninitialized memory, not necessarily NULL */
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
									 TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = buffer;
	op.params[0].tmpref.size = 32;

	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
	print_result("Output uninitialized key", res, "Should reject (NO_DATA)");

	if (res == TEEC_SUCCESS) {
		printf(COLOR_RED "   CRITICAL: Successfully output non-existent key!\n" COLOR_RESET);
		printf(COLOR_RED "   This suggests the TA only checks for NULL, not actual validity\n" COLOR_RESET);
		// print_hex("   Leaked data (possibly garbage)", buffer, 16);
		stats.anomalies++;
	}
}

// /* ============================================================
//  * ATTACK 3: State Machine Violations
//  * ============================================================ */
// static void attack_state_violations(TEEC_Session *sess)
// {
// 	print_header("STATE MACHINE VIOLATIONS");
// 	TEEC_Result res;
// 	TEEC_Operation op;
// 	uint32_t err_origin;
// 	uint8_t buffer[32];
//
// 	printf("Testing invalid operation sequences...\n\n");
//
// 	/* Test 1: Output key before creation */
// 	printf("1. OUTPUT_KEY without creating key...\n");
// 	memset(&op, 0, sizeof(op));
// 	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
// 									 TEEC_NONE, TEEC_NONE, TEEC_NONE);
// 	op.params[0].tmpref.buffer = buffer;
// 	op.params[0].tmpref.size = 32;
//
// 	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
// 	print_result("Output non-existent key", res, "Should reject (NO_DATA)");
//
// 	/* Test 2: Encrypt without key */
// 	printf("\n2. ENCRYPT without key...\n");
// 	uint8_t plaintext[64], ciphertext[64], iv[16];
// 	memset(plaintext, 0xCC, 64);
// 	memset(iv, 0, 16);
//
// 	memset(&op, 0, sizeof(op));
// 	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
// 									 TEEC_MEMREF_TEMP_INPUT,
// 									 TEEC_MEMREF_TEMP_INPUT,
// 									 TEEC_MEMREF_TEMP_OUTPUT);
// 	op.params[0].value.a = AES_ALGO_CBC;
// 	op.params[1].tmpref.buffer = plaintext;
// 	op.params[1].tmpref.size = 64;
// 	op.params[2].tmpref.buffer = iv;
// 	op.params[2].tmpref.size = 16;
// 	op.params[3].tmpref.buffer = ciphertext;
// 	op.params[3].tmpref.size = 64;
//
// 	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
// 	print_result("Encrypt without key", res, "Should reject (NO_DATA)");
//
// 	/* Test 3: Double delete */
// 	printf("\n3. DELETE_KEY twice...\n");
//
// 	/* Create key */
// 	memset(&op, 0, sizeof(op));
// 	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
// 	op.params[0].value.a = AES_KEY_SIZE_128;
// 	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
//
// 	if (res == TEEC_SUCCESS) {
// 		/* Delete once */
// 		memset(&op, 0, sizeof(op));
// 		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
// 		res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
// 		print_result("First DELETE", res, "Should succeed");
//
// 		/* Delete again */
// 		res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
// 		print_result("Second DELETE (double-free?)", res, "Should handle gracefully");
// 	}
//
// 	/* Test 4: Use after delete */
// 	printf("\n4. ENCRYPT after DELETE...\n");
//
// 	/* Create key */
// 	memset(&op, 0, sizeof(op));
// 	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
// 	op.params[0].value.a = AES_KEY_SIZE_128;
// 	res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
//
// 	if (res == TEEC_SUCCESS) {
// 		/* Delete */
// 		memset(&op, 0, sizeof(op));
// 		op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
// 		TEEC_InvokeCommand(sess, TA_ATTACK_CMD_DELETE_KEY, &op, &err_origin);
//
// 		/* Try to encrypt */
// 		memset(&op, 0, sizeof(op));
// 		op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
// 										 TEEC_MEMREF_TEMP_INPUT,
// 										 TEEC_MEMREF_TEMP_INPUT,
// 										 TEEC_MEMREF_TEMP_OUTPUT);
// 		op.params[0].value.a = AES_ALGO_CBC;
// 		op.params[1].tmpref.buffer = plaintext;
// 		op.params[1].tmpref.size = 64;
// 		op.params[2].tmpref.buffer = iv;
// 		op.params[2].tmpref.size = 16;
// 		op.params[3].tmpref.buffer = ciphertext;
// 		op.params[3].tmpref.size = 64;
//
// 		res = TEEC_InvokeCommand(sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
// 		print_result("Use after free", res, "Should reject (NO_DATA)");
// 	}
// }

/* ====== RANDOM FUZZING ATTACK ====== */
static void attack_random_fuzzing(TEEC_Session *sess, int iterations)
{
	print_header("RANDOM FUZZING");
	TEEC_Result res;
	TEEC_Operation op;
	uint32_t err_origin;
	uint8_t *fuzz_buffer = malloc(MAX_BUFFER_SIZE);
	FILE *anomaly_log = NULL;
	time_t now;
	char timestamp[64];

	anomaly_log = fopen("fuzzer_anomalies.txt", "a");
	if (!anomaly_log) {
		printf(COLOR_YELLOW "cannot open anomaly log file\n" COLOR_RESET);
	} else {
		/* Write header with timestamp */
		now = time(NULL);
		strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", localtime(&now));
		fprintf(anomaly_log, "\n");
		fprintf(anomaly_log, "===============================================\n");
		fprintf(anomaly_log, "Fuzzing Session: %s\n", timestamp);
		fprintf(anomaly_log, "Iterations: %d\n", iterations);
		fprintf(anomaly_log, "===============================================\n\n");
	}

	printf("Running %d random fuzzing iterations...\n", iterations);

	int crashes = 0;
	int success = 0;

	for (int i = 0; i < iterations; i++) {
		/* Random command ID */
		uint32_t cmd_id = rand() % 10;  /* 0-9, some invalid */

		/* Random parameter types */
		uint32_t pt0 = rand() % 8;
		uint32_t pt1 = rand() % 8;
		uint32_t pt2 = rand() % 8;
		uint32_t pt3 = rand() % 8;

		memset(&op, 0, sizeof(op));
		op.paramTypes = TEEC_PARAM_TYPES(pt0, pt1, pt2, pt3);

		/* Populate parameters with random data */
		for (int j = 0; j < 4; j++) {
			uint32_t ptype = TEEC_PARAM_TYPE_GET(op.paramTypes, j);

			if (ptype == TEEC_MEMREF_TEMP_INPUT || ptype == TEEC_MEMREF_TEMP_OUTPUT ||
				ptype == TEEC_MEMREF_TEMP_INOUT) {
				size_t size = rand() % (MAX_BUFFER_SIZE + 1);
				fill_random(fuzz_buffer, size);
				op.params[j].tmpref.buffer = (rand() % 10 == 0) ? NULL : fuzz_buffer;
				op.params[j].tmpref.size = size;
			} else if (ptype == TEEC_VALUE_INPUT || ptype == TEEC_VALUE_INOUT) {
				op.params[j].value.a = rand();
				op.params[j].value.b = rand();
			}
		}

		/* Invoke with random parameters */
		res = TEEC_InvokeCommand(sess, cmd_id, &op, &err_origin);

		if (res == TEEC_SUCCESS)
			success++;
		if (anomaly_log) {
			fprintf(anomaly_log, "ANOMALY #%d (Iteration %d):\n", success, i + 1);
			fprintf(anomaly_log, "  Result: TEEC_SUCCESS (0x%08x)\n", res);
			fprintf(anomaly_log, "  Command ID: %u (%s)\n", cmd_id, get_command_name(cmd_id));
			fprintf(anomaly_log, "  Error Origin: 0x%08x\n", err_origin);
			fprintf(anomaly_log, "  Parameter Types:\n");
			fprintf(anomaly_log, "    param[0]: %u (%s)\n", pt0, get_param_type_name(pt0));
			fprintf(anomaly_log, "    param[1]: %u (%s)\n", pt1, get_param_type_name(pt1));
			fprintf(anomaly_log, "    param[2]: %u (%s)\n", pt2, get_param_type_name(pt2));
			fprintf(anomaly_log, "    param[3]: %u (%s)\n", pt3, get_param_type_name(pt3));

			/* Log parameter values */
			fprintf(anomaly_log, "  Parameter Values:\n");
			for (int j = 0; j < 4; j++) {
				uint32_t ptype = TEEC_PARAM_TYPE_GET(op.paramTypes, j);

				if (ptype == TEEC_MEMREF_TEMP_INPUT || ptype == TEEC_MEMREF_TEMP_OUTPUT ||
					ptype == TEEC_MEMREF_TEMP_INOUT) {
					fprintf(anomaly_log, "    param[%d].memref.buffer: %p\n",
						j, op.params[j].tmpref.buffer);
					fprintf(anomaly_log, "    param[%d].memref.size: %zu\n",
						j, op.params[j].tmpref.size);
					} else if (ptype == TEEC_VALUE_INPUT || ptype == TEEC_VALUE_OUTPUT ||
							   ptype == TEEC_VALUE_INOUT) {
						fprintf(anomaly_log, "    param[%d].value.a: 0x%08x (%u)\n",
							j, op.params[j].value.a, op.params[j].value.a);
						fprintf(anomaly_log, "    param[%d].value.b: 0x%08x (%u)\n",
							j, op.params[j].value.b, op.params[j].value.b);
							   } else if (ptype == TEEC_NONE) {
							   	fprintf(anomaly_log, "    param[%d]: NONE\n", j);
							   }
			}
			fprintf(anomaly_log, "\n");
			fflush(anomaly_log);  /* Ensure data is written immediately */
		}
		else if (res == TEEC_ERROR_TARGET_DEAD || err_origin == TEEC_ORIGIN_TEE)
			crashes++;
			if (anomaly_log) {
				fprintf(anomaly_log, "CRASH #%d (Iteration %d):\n", crashes, i + 1);
				fprintf(anomaly_log, "  Result: 0x%08x\n", res);
				fprintf(anomaly_log, "  Command ID: %u (%s)\n", cmd_id, get_command_name(cmd_id));
				fprintf(anomaly_log, "  Error Origin: 0x%08x\n", err_origin);
				fprintf(anomaly_log, "\n");
				fflush(anomaly_log);
			}
		/* Progress indicator */
		if ((i + 1) % 100 == 0)
			printf("  Progress: %d/%d iterations\n", i + 1, iterations);
	}

	printf("\nFuzzing Results:\n");
	printf("  Total iterations: %d\n", iterations);
	printf("  Unexpected successes: " COLOR_YELLOW "%d" COLOR_RESET "\n", success);
	printf("  Crashes/TEE errors: " COLOR_RED "%d" COLOR_RESET "\n", crashes);
	printf("  Normal rejections: %d\n", iterations - success - crashes);

	stats.total_tests += iterations;
	stats.crashes += crashes;
	stats.anomalies += success;

	free(fuzz_buffer);
}

/* ============================================================
 * Main entry point
 * ============================================================ */
void main_fuzzing_attack(void)
{
	TEEC_Result res;
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_UUID uuid = TA_ATTACK_UUID;
	uint32_t err_origin;
	int fuzz_iterations = FUZZ_ITERATIONS;

	// /* Parse command line args */
	// if (argc > 1)
	// 	fuzz_iterations = atoi(argv[1]);

	/* Seed random number generator */
	srand(time(NULL) ^ getpid());

	printf(COLOR_MAGENTA "\n");
	printf("╔════════════════════════════════════════════════════════╗\n");
	printf("║   OP-TEE INTERFACE VULNERABILITY FUZZER v1.0           ║\n");
	printf("║   Testing: Malformed inputs & Memory corruption        ║\n");
	printf("╚════════════════════════════════════════════════════════╝\n");
	printf(COLOR_RESET "\n");

	/* Initialize TEE context */
	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_InitializeContext failed: 0x%x", res);

	/* Open session */
	res = TEEC_OpenSession(&ctx, &sess, &uuid,
						   TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_OpenSession failed: 0x%x origin 0x%x", res, err_origin);

	printf("Session established with TA\n");

	/* Run attack scenarios */
	// attack_oversized_buffers(&sess);
	attack_malformed_params(&sess);
	// attack_state_violations(&sess);
	// attack_random_fuzzing(&sess, fuzz_iterations);

	/* Print summary */
	printf("\n" COLOR_MAGENTA);
	printf("╔════════════════════════════════════════════════════════╗\n");
	printf("║                   FINAL SUMMARY                        ║\n");
	printf("╚════════════════════════════════════════════════════════╝\n");
	printf(COLOR_RESET);
	printf("\nTotal tests executed: %d\n", stats.total_tests);
	printf(COLOR_GREEN "Properly handled: %d (%.1f%%)\n" COLOR_RESET,
		   stats.failed, (float)stats.failed / stats.total_tests * 100);
	printf(COLOR_YELLOW "Anomalies: %d (%.1f%%)\n" COLOR_RESET,
		   stats.anomalies, (float)stats.anomalies / stats.total_tests * 100);
	printf(COLOR_RED "Crashes/TEE errors: %d (%.1f%%)\n" COLOR_RESET,
		   stats.crashes, (float)stats.crashes / stats.total_tests * 100);

	/* Cleanup */
	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);

	printf("\n" COLOR_CYAN "Fuzzing complete. Check OP-TEE logs for crash details.\n" COLOR_RESET);
}

#endif
