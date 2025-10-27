//Header file for auth attack
#ifndef INDEX_RACE_ATTACK_H
#define INDEX_RACE_ATTACK_H

#include <tee_client_api.h>

void run_race_condition_index_attack(TEEC_Context *ctx, TEEC_Session *sess);

#endif