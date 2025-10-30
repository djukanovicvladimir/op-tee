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
#include "tests/tests.h"
#include "attacks/race_attack.h"
#include "attacks/index_race_attack.h"
#include "attacks/timing_attack.h"
#include "attacks/fuzzing_attack.h"

// Program can be called with "t", "a" or "ta"
// t = tests
// a = attacks
int main(int argc, char *argv[])
{
	// Check if we will run the tests / attacks
	if (argc > 1) {
		// Check if tests enabled
		if (strcmp(argv[1], "t") == 0 || strcmp(argv[1], "ta") == 0) {
			main_tests();
		}
		
		// Check if attack enabled
		if (strcmp(argv[1], "a") == 0 || strcmp(argv[1], "ta") == 0) {
			/* ===================================================
			* ATTACK TEST: Shared memory race condition attacks
			* =================================================== */
			// Main TEE variables
			TEEC_Result res;
			TEEC_Context ctx;
			TEEC_Session sess;
			TEEC_Operation op;
			TEEC_UUID uuid = TA_ATTACK_UUID;
    		uint32_t err_origin;
			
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

			run_race_condition_attack(&ctx, &sess);
			run_race_condition_index_attack(&ctx, &sess);

			/*
			* We're done with the TA, close the session and
			* destroy the context.
			*/
			TEEC_CloseSession(&sess);
			TEEC_FinalizeContext(&ctx);

			/* ===================================================
			* ATTACK TEST: Timing & exception attacks
			* =================================================== */
			main_timing_attack();

			/* ===================================================
			* ATTACK TEST: Fuzzing with random and malformed inputs
			* =================================================== */
			main_fuzzing_attack();
		}
	}

	return 0;
}
