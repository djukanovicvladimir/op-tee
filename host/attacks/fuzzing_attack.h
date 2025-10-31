#ifndef OPTEE_EXAMPLE_ATTACK_FUZZING_ATTACK_H
#define OPTEE_EXAMPLE_ATTACK_FUZZING_ATTACK_H

#include <stdint.h>
#include <stdlib.h>

#define MAX_BUFFER_SIZE 8192
#define MIN_MASSIVE_SIZE 8192 // 8 KiB
#define MAX_MASSIVE_SIZE 33554432 // 32 MiB
#define FUZZ_ITERATIONS 1000

/* ANSI color codes for output */
#define COLOR_RED     "\x1b[31m"
#define COLOR_GREEN   "\x1b[32m"
#define COLOR_YELLOW  "\x1b[33m"
#define COLOR_BLUE    "\x1b[34m"
#define COLOR_MAGENTA "\x1b[35m"
#define COLOR_CYAN    "\x1b[36m"
#define COLOR_RESET   "\x1b[0m"

/* Test result tracking */
typedef struct {
  int total_tests;
  int passed;
  int failed;
  int crashes;
  int anomalies;
} test_stats_t;

static void print_header(const char *test_name)
{
  printf("\n" COLOR_CYAN "========================================\n");
  printf("TEST: %s\n", test_name);
  printf("========================================" COLOR_RESET "\n");
}

static void fill_random(uint8_t *buf, size_t len)
{
  for (size_t i = 0; i < len; i++)
    buf[i] = rand() % 256;
}

static const char* get_param_type_name(uint32_t ptype)
{
  switch (ptype) {
  case TEEC_NONE:
    return "NONE";
  case TEEC_VALUE_INPUT:
    return "VALUE_INPUT";
  case TEEC_VALUE_OUTPUT:
    return "VALUE_OUTPUT";
  case TEEC_VALUE_INOUT:
    return "VALUE_INOUT";
  case TEEC_MEMREF_TEMP_INPUT:
    return "MEMREF_TEMP_INPUT";
  case TEEC_MEMREF_TEMP_OUTPUT:
    return "MEMREF_TEMP_OUTPUT";
  case TEEC_MEMREF_TEMP_INOUT:
    return "MEMREF_TEMP_INOUT";
  default:
    return "UNKNOWN";
  }
}

static const char* get_command_name(uint32_t cmd_id)
{
  switch (cmd_id) {
  case TA_ATTACK_CMD_CREATE_KEY:
    return "CREATE_KEY";
  case TA_ATTACK_CMD_RECEIVE_KEY:
    return "RECEIVE_KEY";
  case TA_ATTACK_CMD_DELETE_KEY:
    return "DELETE_KEY";
  case TA_ATTACK_CMD_OUTPUT_KEY:
    return "OUTPUT_KEY";
  case TA_ATTACK_CMD_ENCRYPT:
    return "ENCRYPT";
  case TA_ATTACK_CMD_DECRYPT:
    return "DECRYPT";
  case TA_ATTACK_CMD_VULNERABLE_COPY:
    return "VULNERABLE_COPY";
  case TA_ATTACK_CMD_VULNERABLE_INDEX:
    return "VULNERABLE_INDEX";
  case TA_ATTACK_CMD_VERIFY_KEY:
    return "VERIFY";
  default:
    return "INVALID_COMMAND";
  }
}

void main_fuzzing_attack(void);

#endif // OPTEE_EXAMPLE_ATTACK_FUZZING_ATTACK_H
