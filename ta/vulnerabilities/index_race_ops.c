#include <tee_internal_api.h>
#include <attack_ta.h>
#include "index_race_ops.h"

/*
* VULNERABLE: Reads array index again from shared memory
* This creates a race window where the Normal World can modify
* the size between validation and use. with this is possible
* to read secret data beyond array bounds.
*/

TEE_Result vulnerable_array_access(TEE_Param params[4])
  {
      volatile uint32_t *index_ptr;
      uint32_t index;

      // PUBLIC DATA - Normal array (accessible with index 0-9)
      uint8_t public_array[10] = {10, 11, 12, 13, 14, 15, 16, 17, 18, 19};

      // SECRET DATA - Right after the array in memory!
      uint32_t secret_key = 0xDEADBEEF;
      uint8_t secret_pin[4] = {1, 2, 3, 4};

      // FIRST READ - Validate
      index_ptr = (volatile uint32_t *)params[0].memref.buffer;
      index = *index_ptr;

      //First time has a safe implementation
      DMSG("TOCTOU Check: index = %u", index);

      if (index >= 10) {
          EMSG("Index %u out of bounds", index);
          return TEE_ERROR_BAD_PARAMETERS;
      }

      // Race window
      TEE_Wait(50);

      // SECOND READ - acces index (might be different)
      index = *index_ptr;

      DMSG("TOCTOU Use: index = %u", index);

      // For demo: access the memory directly (show the leak)
      uint8_t value;

      if (index < 10) {
          // Normal access - public data
          value = public_array[index];
          DMSG("Accessing public_array[%u] = %u", index,value);
      } 
      else if ((index >= 10)&&(index < 14)) {
          // Out-of-bounds access - leaking secret_key
          uint8_t *secret_bytes = (uint8_t *)&secret_key;
          value = secret_bytes[index - 10];
          EMSG("VULNERABILITY: Leaked secret_key byte %u = 0x%02x",index - 10, value);
      } 
      else if ((index >= 14)&&(index < 18)) {
          // Out-of-bounds access - leaking secret_pin
          value = secret_pin[index - 14];
          EMSG("VULNERABILITY: Leaked secret_pin[%u] = %u",
               index - 14, value);
      } 
      else {
          // Too far out of bounds - return safe value
          value = 0xFF;
          EMSG("VULNERABILITY: Way out of bounds (index %u), returning 0xFF", index);
      }

      params[1].value.a = value;
      params[2].value.a = (index >= 10) ? 1 : 0;  // Flag: 1 = leaked secret

      return TEE_SUCCESS;
  }
