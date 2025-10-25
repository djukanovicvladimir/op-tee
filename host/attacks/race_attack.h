// Header for the attack
#ifndef RACE_ATTACK_H
#define RACE_ATTACK_H

#include <tee_client_api.h>

void run_race_condition_attack(TEEC_Context *ctx, TEEC_Session *sess);

#endif
