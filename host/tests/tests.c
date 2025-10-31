#include <err.h>
#include <stdio.h>
#include <string.h>

/* OP-TEE TEE client API (built by optee_client) */
#include <tee_client_api.h>

/* For the UUID (found in the TA's h-file(s)) */
#include <attack_ta.h>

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

/* Tests entry point */
void main_tests(void)
{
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
    * TEST 3: Algorithm Validation Attack
    * ======================================== */
    printf("=== TEST 3: Algorithm Validation Attack ===\n\n");

    uint32_t invalid_algorithms[] = {
        0xFFFFFFFF,    // Maximum value
        0x12345678,    // Random invalid value
        0xDEADBEEF,    // Another invalid value
        10,            // Just above valid range
        4              // Just above valid range
    };

    /* First create a valid key to use */
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                   TEEC_NONE,
                                   TEEC_NONE,
                                   TEEC_NONE);
    op.params[0].value.a = 16;  // AES-128
    res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
    if (res != TEEC_SUCCESS) {
        printf("Failed to create key for algorithm attack: 0x%x\n", res);
        return;
    }

    /* Prepare test data */
    uint8_t test_data[64];
    uint8_t output_data[64];
    memset(test_data, 0x41, sizeof(test_data));  // Fill with 'A's

    /* Try encryption with invalid algorithms */
    for (size_t i = 0; i < sizeof(invalid_algorithms)/sizeof(uint32_t); i++) {
        printf("Testing invalid algorithm: 0x%x\n", invalid_algorithms[i]);
        
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                       TEEC_MEMREF_TEMP_INPUT,
                                       TEEC_MEMREF_TEMP_INPUT,
                                       TEEC_MEMREF_TEMP_OUTPUT);
        op.params[0].value.a = invalid_algorithms[i];
        op.params[1].tmpref.buffer = test_data;
        op.params[1].tmpref.size = sizeof(test_data);
        op.params[2].tmpref.buffer = iv;
        op.params[2].tmpref.size = AES_BLOCK_SIZE;
        op.params[3].tmpref.buffer = output_data;
        op.params[3].tmpref.size = sizeof(output_data);

        res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
        if (res == TEEC_SUCCESS) {
            printf("VULNERABILITY: TA accepted invalid algorithm 0x%x!\n", 
                   invalid_algorithms[i]);
            print_hex("Output data", output_data, sizeof(output_data));
        } else {
            printf("Algorithm 0x%x rejected with: 0x%x\n", 
                   invalid_algorithms[i], res);
        }
    }

    printf("\nTest completed.\n\n");


    /* ========================================
    * TEST 4: Key Output Buffer Attack
    * ======================================== */
    printf("=== TEST 4: Key Output Buffer Attack ===\n\n");
    printf("Description: Testing for buffer overflow in key output\n");
    printf("Expected: TA should reject small output buffers\n\n");

    /* Create a valid key first */
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                   TEEC_NONE,
                                   TEEC_NONE,
                                   TEEC_NONE);
    op.params[0].value.a = AES_KEY_SIZE_256;  // Create 32-byte key

    res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);
    if (res != TEEC_SUCCESS) {
        printf("Failed to create key for output test: 0x%x\n", res);
        return;
    }

    /* Try to output 32-byte key into 16-byte buffer */
    uint8_t small_buf[16];
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
                                   TEEC_NONE,
                                   TEEC_NONE,
                                   TEEC_NONE);
    op.params[0].tmpref.buffer = small_buf;
    op.params[0].tmpref.size = sizeof(small_buf);

    res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_OUTPUT_KEY, &op, &err_origin);
    if (res == TEEC_SUCCESS) {
        printf("VULNERABILITY DETECTED: Buffer overflow in key output!\n");
        printf("Security Impact: Potential key material leak\n");
        print_hex("Truncated key material", small_buf, sizeof(small_buf));
    } else {
        printf("Output buffer attack blocked: 0x%x\n", res);
    }

    printf("\n");

    /* ========================================
    * TEST 5: Input Length Validation Attack
    * ======================================== */
    printf("=== TEST 5: Input Length Validation Attack ===\n\n");
    printf("Description: Testing for missing input length validation\n");
    printf("Expected: TA should validate input buffer lengths\n\n");

    /* Create a valid key first */
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                   TEEC_NONE,
                                   TEEC_NONE,
                                   TEEC_NONE);
    op.params[0].value.a = 16;  // AES-128
    res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_CREATE_KEY, &op, &err_origin);

    /* Try encryption with invalid input lengths */
    uint32_t invalid_lengths[] = {
        0,              // Zero length
        0xFFFF         // Very large size
    };

    for (size_t i = 0; i < sizeof(invalid_lengths)/sizeof(uint32_t); i++) {
        printf("Testing input length: %u bytes\n", invalid_lengths[i]);
        
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                       TEEC_MEMREF_TEMP_INPUT,
                                       TEEC_MEMREF_TEMP_INPUT,
                                       TEEC_MEMREF_TEMP_OUTPUT);
        op.params[0].value.a = AES_ALGO_CBC;
        op.params[1].tmpref.buffer = plaintext;
        op.params[1].tmpref.size = invalid_lengths[i];
        op.params[2].tmpref.buffer = iv;
        op.params[2].tmpref.size = AES_BLOCK_SIZE;
        op.params[3].tmpref.buffer = ciphertext;
        op.params[3].tmpref.size = invalid_lengths[i];

        res = TEEC_InvokeCommand(&sess, TA_ATTACK_CMD_ENCRYPT, &op, &err_origin);
        if (res == TEEC_SUCCESS) {
            printf("VULNERABILITY: TA accepted invalid input length %u!\n", 
                   invalid_lengths[i]);
            print_hex("Output data", ciphertext, invalid_lengths[i]);
        } else {
            printf("Length %u rejected with: 0x%x\n", invalid_lengths[i], res);
        }
    }

    printf("\nTest completed.\n\n");

    /*
    * We're done with the TA, close the session and
    * destroy the context.
    */
    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    printf("=== All tests completed successfully! ===\n");
}