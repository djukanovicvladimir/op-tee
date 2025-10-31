# Group9-TEE

## Table of contents

- [Overview](#overview)
  - [Installation](#installation)
  - [Running](#running)
- [Implementation details](#implementation-details)
  - [Application structure](#application-structure)
  - [Attack suite & vulnerabilities](#attack-suite-vulnerabilities)
    - [Malformed input & fuzzing attacks](#malformed-input-fuzzing-attacks)
    - [Shared memory & race condition attacks](#shared-memory-race-condition-attacks)
    - [Timing attacks](#timing-attacks)
- [Results](#results)
  - [Malformed input & fuzzing attacks](#malformed-input-fuzzing-attacks-1)
  - [Shared memory & race condition attacks](#shared-memory-race-condition-attacks-1)
  - [Timing attacks](#timing-attacks-1)
- [Future directions](#future-directions)

## Overview

### Installation
The prerequisite is having OP-TEE on QEMU-v8 ready, and we can get the commands from [OP-TEE prerequisite page](https://optee.readthedocs.io/en/latest/building/prerequisites.html). For Ubuntu 22.04, they are:

```bash
# Install system prerequisites
sudo apt install -y android-tools-adb android-tools-fastboot autoconf automake bc bison build-essential ccache cpio cscope curl device-tree-compiler expect flex ftp-upload gdisk git iasl libattr1-dev libcap-ng-dev libfdt-dev libftdi-dev libglib2.0-dev libgmp3-dev libhidapi-dev libmpc-dev libncurses5-dev libpixman-1-dev libslirp-dev libssl-dev libtool make mtools netcat ninja-build python-is-python3 python3-crypto python3-cryptography python3-pip python3-pyelftools python3-serial rsync unzip uuid-dev wget xdg-utils xsltproc xterm xz-utils zlib1g-dev

# Install repo tool
sudo apt install repo

# Get source
mkdir optee
cd optee
repo init -u https://github.com/OP-TEE/manifest.git -m qemu_v8.xml
repo sync

# Build OP-TEE
cd build
make toolchains
make run
```

Afterwards, this repository can be cloned into `optee/optee_examples` subdirectory and will be built along with the other examples. The resulting executable is `optee_example_attack`.

### Running

In the Normal World, the client application can run tests or attacks depending on the input text (`t` = tests, `a` = attacks, `ta` = both tests and attacks). For example, the tests and attacks can be run together with:

```jsx
optee_example_attack ta
```
Note that running with `t` or `ta` will cause an expected system crash at the end, which is the result of the final malformed input test.

# Implementation details

## Application structure

The application is split into the trusted application (TA) and the client/host application (CA). The TA runs in the TEE (Secure World) and interacts with the OP-TEE core using the TEE Internal Core API. The CA runs in the normal user space (Normal World), and interfaces with the TA using the TEE Client API.

![TEE.png](images/TEE.png)

The TA is implemented in `ta/attack_ta.c` and includes additional vulnerable operations in `ta/vulnerabilities`. The CA is implemented in `host/main.c` and includes both tests and attacks, in `host/tests` and `host/attacks` respectively. Both the TA and CA include the header `ta/include/attack_ta.h`, which contains shared definitions and the TA’s UUID.

```
group9-TEE
 ├── README.md
 ├──host
 │   ├── main.c
 │   ├──attacks
 │   │   ├── fuzzing_attack.c
 │   │   ├── fuzzing_attack.h
 │   │   ├── index_race_attack.c
 │   │   ├── index_race_attack.h
 │   │   ├── race_attack.c
 │   │   ├── race_attack.h
 │   │   ├── timing_attack.c
 │   │   └── timing_attack.h
 │   └──tests
 │       ├── tests.c
 │       └── tests.h
 └──ta
     ├── attack_ta.c
     ├── user_ta_header_defines.h
     ├──include
     │   └── attack_ta.h
     └──vulnerabilities
         ├── index_race_ops.c
         ├── index_race_ops.h
         ├── race_vulnerable_ops.c
         └── race_vulnerable_ops.h
```

The TA implements some basic secure operations that satisfy:

- Secret management
- Lightweight cryptographic services
- Input validation procedures

It manages a set of secret AES keys for different sessions, allowing users to create, modify, and delete keys. Users can also encrypt and decrypt data using these keys. The TA can perform additional miscellaneous functions that require extra security. Certain vulnerabilities were intentionally embedded in the TA, as detailed below.

## Attack suite & vulnerabilities

### Malformed input & fuzzing attacks

With malformed input attacks, we are trying to send unexpected, or deliberately invalid inputs to the Trusted Application (TA). With these attacks we were mostly targeting improper input validations that may compromise the confidentiality or integrity of the secure world.

In this project, we deliberately weaken some validation checks in TA to simulate insecure coding practices. Then, in CA, we implement a series of malformed input scenarios to test if the TA responds appropriately—or fails to. We focused on several categories of malformed or random input:

**Algorithm Validation Attack**

This test checks if the Trusted Application (TA) properly verifies the algorithm ID before using it for encryption. In a secure system, only a few specific algorithms should be accepted. If the TA does not check this and allows any value, it might end up using undefined functions or corrupting memory, which could lead to vulnerabilities.

To perform the test, we first generate a valid AES key, ensuring that any failures observed are not due to missing key setup. Then, we prepare a dummy plaintext filled with a repeated character and set up valid buffers and an IV for encryption. After that, we run several encryption requests using purposely invalid algorithm values—like random numbers, extremely large numbers, or values slightly outside the allowed range. For each case, we check the response. If the TA returns an error like `TEEC_ERROR_BAD_PARAMETERS`, it means it correctly rejected the invalid input. But if it returns `TEEC_SUCCESS`, it shows a problem: the TA accepted an invalid algorithm and tried to process it, which is a security flaw.

**Key Output Buffer Attack**

This test checks whether the Trusted Application properly verifies the size of the output buffer before writing cryptographic key material into it. When a user requests key, the TA should ensure that the buffer provided is large enough to hold the key data. If not, it must return an error rather than proceed. Failing to validate this correctly could lead to memory overflows, truncated keys, or even partial leakage of sensitive data into uninitialized memory space.

To begin the test, we generate a legitimate AES-256 key (32 bytes) using the `TA_ATTACK_CMD_CREATE_KEY` command. This ensures we are working with a known key size and that any issue observed during output is due to buffer handling — not missing or invalid key state.

Next, we prepare a deliberately small output buffer (`small_buf`) that is only 16 bytes in size. We then issue a command (`TA_ATTACK_CMD_OUTPUT_KEY`) instructing the TA to copy the full key into this undersized buffer. According to secure coding practices, the TA should detect the insufficient buffer size and return `TEEC_ERROR_SHORT_BUFFER` or another appropriate error code. It should never attempt to write the key partially.

**Input Length Validation Attack**

This test verifies whether the TA performs proper validation on input buffer lengths during encryption operations. A secure TA must ensure that input data size is both non-zero and appropriate for the selected algorithm—especially for block ciphers like AES-CBC that expect data in multiples of the block size (typically 16 bytes). Improper validation could allow logic errors, unintended memory access, or even crashes.

To test this, we first generate a valid AES-128 key to isolate the test from unrelated key errors. We then attempt encryption using two invalid input sizes: zero bytes and a very large size (0xFFFF). These values are supplied as the `.size` field in both the input plaintext and output ciphertext buffer descriptors. A correctly implemented TA should reject these requests with `TEEC_ERROR_BAD_PARAMETERS` or a similar error. If instead the TA returns `TEEC_SUCCESS`, it implies the TA processed invalid input lengths, which may be a vulnerability depending on what internal assumptions were violated.

**Fuzzing with random input**

This attack vector performs a random draw of each possible input to the TEEC API calls. Basically it is designed to draw a command ID from the list provided by the TA plus one more invalid ID. After that it draws the parameters type and fills them with random values based on the drawn type. It then performs several iterations (1000 in our runs) and it annotates which command IDs provoked crashes of the TA or unexpected successful command execution. We considered this as a non-tailored attack to test which commands were the most vulnerable and prone to cause system malfunctions or were the easiest to get executed by the TA without any need for a detailed preparation of the TEE calls.

**Discovering memory limitations**

We tested the max text length that can be encrypted by submitting to the TA several texts with increasing 2’s powers as length. On several runs, we managed to have a consistent result and noticed how the TA never had any problem in encrypting 4 MiB but always return `TEEC_ERROR_OUT_OF_MEMORY` when trying to encrypt 8 MiB long texts.

**Encrypting with a NULL IV**

This test categorizes as one of the malformed inputs attack where an encryption request is correctly composed for the TA in each detail but the Initialization Vector which is declared as NULL. The TA contains is vulnerable since it doesn’t perform a NULL-check so it forwards the request correctly to the TA.

Goal of this attack is investigating how the TEE behaves in such a situation where it should expect requests where correctly composed.

### Shared memory & race condition attacks

The *normal world* and the *secure world* can share a RAM region managed by the TEE driver. This is achieved by:

1. In the CA (Client Application)**:** Allocating shared memory using `TEEC_SharedMemory` and configuring parameters with the `TEEC_PARAM_TYPES` macro
2. Parameter configuration: Specifying `TEEC_MEMREF_WHOLE` to indicate use of the entire allocated buffer

Memory access modifiers:

`INPUT`: CA → TA (read-only for TA)

`OUTPUT`: TA → CA (write-only for TA)

`INOUT`: Both directions (read-write)

The memory persists across the call; it is not destroyed until `TEEC_ReleaseSharedMemory()` is called. Changes made by either the TA or CA are immediately visible to the other side (no copying occurs). This is fast but dangerous; if it is not handled correctly, vulnerabilities can occur, and a race-condition attack can be executed. 

**Race Condition Attack Implementations**

In the first implementation, the main thread and the race thread share a pointer to the exact physical memory location. Defined in the following way:

```c
*(uint32_t *)shm_size.buffer = SAFE_SIZE;  // Write 64 to shared memory (CA)
```

```c
race_ctx.size_ptr = (uint32_t *)shm_size.buffer;//receive size of shared mempory (TA)
```

The idea is that the TA checks the shared memory twice. The first time reads the correct value, and then a delay is defined with `TEE_Wait()` between the memory size reads as a dummy action. This was implemented to give the attacker time to modify the value while the TA is paused. When the TA rereads the memory size, it is now 512. At the beginning of the implementation, adding this attack caused the TA to stop working due to the race condition, and the rest of the attacks were halted. To ensure that the remaining attacks were running, a secure mechanism was implemented. The modified value is captured in a local variable `copy_size` but not actually applied to critical operations that would crash the system. This allows the attack to be demonstrated and logged without disrupting other vulnerability tests.

The timing of the attack operation was as follows: 

| Time (ms) | Value (bytes) | Action |
| --- | --- | --- |
| 0 | 64 | Main thread sets safe |
| 1 | 64 | TA invoked, reads first time |
| 2 | 64 | TA validation passes |
| 3 | 64 | TA enters TEE_Wait(10) |
| 4 | 512 | Race thread changes it |
| 5 | 512 | TA Still waiting |
| 11 | 512 | TA wakes up, reads again |
| 12 | 512 | TA uses 512 without checking |

To demonstrate the critical aspect of shared memory, another vulnerability was introduced: an index variable that accesses a public array is shared, but the TA fails to validate the index bounds. Using the same approach as the first attack, reading the index value twice in the TA, two arrays were defined in the TA immediately after the public array. From this second array, the information should remain secret. Because the index access is unlimited, the CA can read the hidden data, representing an out-of-bounds attack that leaks information. 

Memory layout in TA:

```c
// PUBLIC DATA - Normal array (accessible with index 0-9)
uint8_t public_array[10] = {10, 11, 12, 13, 14, 15, 16, 17, 18, 19};
// SECRET DATA - Right after the array in memory
uint32_t secret_key = 0xDEADBEEF;
uint8_t secret_pin[4] = {1, 2, 3, 4};
```

Additionally, to prevent a halted system, a default value was added to return. The attacker is defined with random indices from ranges specifically out of bounds, from 10 to 20, to ensure that all specified cases are covered. 

### Timing attacks

This attack works similarly to Lab 3. The basic idea is that we have a secret token, and the attacker wants to guess this token based on a vulnerable comparison function. In the program, the secret token is the AES key itself of unknown length. This is a proof-of-concept; in a real application, we would use encrypted passwords or tokens instead.

The TA’s key comparison uses `TEE_Wait()` to introduce an artificial delay for each byte:

```c
...
for (uint32_t i = 0; i < key_size; i++) {
	TEE_Wait(6);
...
```

Utilizing this delay, the CA records the time it takes for each key check with `clock_gettime()`:

```c
...
	clock_gettime(CLOCK_MONOTONIC, &start);
	verify_key(sess, buffer, size, result);
	clock_gettime(CLOCK_MONOTONIC, &end);
...
```

and the median from multiple tries was used to sort the byte guesses. The maximum delay meant that the byte was correct, and the TA moved to the next position. The CA uses this information to guess the subsequent bytes. Additionally, the TA will return early if the key size is incorrect, so the CA tests all possible key sizes before doing this timing attack. 

# Results

## Malformed input & fuzzing attacks

```jsx
=== TEST 3: Algorithm Validation Attack ===

Testing invalid algorithm: 0xffffffff
VULNERABILITY: TA accepted invalid algorithm 0xffffffff!
Output data: 950b88aa417b31026921a2e9165bf44db4a6d9e1271636ea637b7bac794053fc2fe3961241df7b2f6f99e659367491063354c5b28f992e74ae0881bec6638720
Testing invalid algorithm: 0x12345678
VULNERABILITY: TA accepted invalid algorithm 0x12345678!
Output data: 950b88aa417b31026921a2e9165bf44db4a6d9e1271636ea637b7bac794053fc2fe3961241df7b2f6f99e659367491063354c5b28f992e74ae0881bec6638720
Testing invalid algorithm: 0xdeadbeef
VULNERABILITY: TA accepted invalid algorithm 0xdeadbeef!
Output data: 950b88aa417b31026921a2e9165bf44db4a6d9e1271636ea637b7bac794053fc2fe3961241df7b2f6f99e659367491063354c5b28f992e74ae0881bec6638720
Testing invalid algorithm: 0xa
VULNERABILITY: TA accepted invalid algorithm 0xa!
Output data: 950b88aa417b31026921a2e9165bf44db4a6d9e1271636ea637b7bac794053fc2fe3961241df7b2f6f99e659367491063354c5b28f992e74ae0881bec6638720
Testing invalid algorithm: 0x4
VULNERABILITY: TA accepted invalid algorithm 0x4!
Output data: 950b88aa417b31026921a2e9165bf44db4a6d9e1271636ea637b7bac794053fc2fe3961241df7b2f6f99e659367491063354c5b28f992e74ae0881bec6638720

Test completed.
```

The test passed invalid algorithm values like `0xFFFFFFFF`, `0x12345678`, and others to the encryption function. TA returned output ciphertext for each of those invalid algorithms — and the output was identical across all tests, which is suspicious and suggests it might be falling back to some default behavior.

In this way, an attacker can inject a fake algorithm ID and force it to use an unintended internal interpretation. Then they could analyze or manipulate ciphertexts to leak data or cause faults.

```jsx
=== TEST 4: Key Output Buffer Attack ==

VULNERABILITY DETECTED: Buffer overflow in key output!
Security Impact: Potential key material leak
Truncated key material: b8ddc8dcffff0000c0fb6591ffff0000
```

Trusted Application failed to properly validate the size of the output buffer before writing a full 32-byte key into a much smaller 16-byte space. As a result, part of the key was written and exposed to the normal world, confirming a buffer overflow and key material leak. This indicates a serious security flaw, as an attacker could potentially extract sensitive cryptographic keys or cause further memory corruption. Even a partial leak of key material is dangerous, and leaked bytes can dramatically reduce the effort required in brute-force or cryptanalysis attacks.

```jsx
=== TEST 5: Input Length Validation Attack ===

Testing input length: 0 bytes
VULNERABILITY: TA accepted invalid input length 0!
Output data:
Testing input length: 65535 bytes
ERR [141] LT:TEEC_InvokeCommand:730: TEE_IOC_INVOKE failed
[   51.295671] Unable to handle kernel NULL pointer dereference at virtual address 0000000000000008
[   51.297282] Mem abort info:
[   51.297638]   ESR = 0x0000000096000004
[   51.298001]   EC = 0x25: DABT (current EL), IL = 32 bits
[   51.298422]   SET = 0, FnV = 0
[   51.298750]   EA = 0, S1PTW = 0
[   51.299039]   FSC = 0x04: level 0 translation fault
[   51.299453] Data abort info:
[   51.299746]   ISV = 0, ISS = 0x00000004, ISS2 = 0x00000000
[   51.300188]   CM = 0, WnR = 0, TnD = 0, TagAccess = 0
[   51.300625]   GCS = 0, Overlay = 0, DirtyBit = 0, Xs = 0
[   51.301675] user pgtable: 4k pages, 52-bit VAs, pgdp=0000000041362a80
[   51.302294] [0000000000000008] pgd=0800000047f3d403, p4d=0000000000000000
[   51.305541] Internal error: Oops: 0000000096000004 [#1] PREEMPT SMP
[   51.306361] Modules linked in:
[   51.307483] CPU: 0 UID: 0 PID: 141 Comm: optee_example_a Not tainted 6.14.0-gb8a233c2155a #1
[   51.308551] Hardware name: linux,dummy-virt (DT)
[   51.309594] pstate: 21402005 (nzCv daif +PAN -UAO -TCO +DIT -SSBS BTYPE=--)
[   51.310411] pc : unpin_user_pages+0x78/0xd0
[   51.312272] lr : unpin_user_pages+0xa0/0xd0
[   51.312980] sp : ffff8000805d3d20
[   51.313895] x29: ffff8000805d3d20 x28: fff0000001d0a300 x27: 0000000000000000
[   51.314998] x26: 0000000000000000 x25: 0000000000000000 x24: 0000000000000000
[   51.315729] x23: fff000000055ae70 x22: 0000000000000001 x21: 0000000000000001
[   51.316431] x20: fff0000007ec8a80 x19: 0000000000000011 x18: 0000000000000000
[   51.317208] x17: 0000000000000000 x16: 0000000000000000 x15: 0000000000000001
[   51.317841] x14: 0000000000000000 x13: 0000000000000002 x12: 0000000000038873
[   51.318486] x11: fff0000001aa2708 x10: 0000000000000001 x9 : 0000000000000001
[   51.319186] x8 : 000000000000003f x7 : 0000000000000d3c x6 : 0000000000000001
[   51.319903] x5 : ffffc1ffc0fdcf87 x4 : ffffc1ffc0fdcf87 x3 : 0000000000000002
[   51.321259] x2 : 0000000000000000 x1 : ffffc1ffc0fdcf88 x0 : ffffc1ffc0128d00
[   51.322365] Call trace:
[   51.323015]  unpin_user_pages+0x78/0xd0 (P)
[   51.323755]  tee_shm_put+0x158/0x174
[   51.324244]  tee_shm_fop_release+0x14/0x24
[   51.324722]  __fput+0xcc/0x2dc
[   51.325378]  __fput_sync+0x70/0xb0
[   51.325873]  __arm64_sys_close+0x38/0x7c
[   51.326439]  invoke_syscall+0x48/0x110
[   51.326969]  el0_svc_common.constprop.0+0x40/0xe8
[   51.327552]  do_el0_svc+0x20/0x2c
[   51.328075]  el0_svc+0x30/0xd0
[   51.328472]  el0t_64_sync_handler+0x144/0x168
[   51.329170]  el0t_64_sync+0x198/0x19c
[   51.330714] Code: aa0203e3 eb02027f 54000109 f8627a82 (f9400444)
[   51.332031] ---[ end trace 0000000000000000 ]---
[   51.337832] Unable to handle kernel NULL pointer dereference at virtual address 0000000000000008
[   51.338926] Mem abort info:
[   51.339401]   ESR = 0x000000009600002b
[   51.339723]   EC = 0x25: DABT (current EL), IL = 32 bits
[   51.340090]   SET = 0, FnV = 0
[   51.340331]   EA = 0, S1PTW = 0
[   51.340613]   FSC = 0x2b: level -1 translation fault
[   51.341456] Data abort info:
[   51.341866]   ISV = 0, ISS = 0x0000002b, ISS2 = 0x00000000
[   51.342321]   CM = 0, WnR = 0, TnD = 0, TagAccess = 0
[   51.342855]   GCS = 0, Overlay = 0, DirtyBit = 0, Xs = 0
[   51.343334] user pgtable: 4k pages, 52-bit VAs, pgdp=0000000041362a80
[   51.343972] [0000000000000008] pgd=0000000000000000
[   51.344584] Internal error: Oops: 000000009600002b [#2] PREEMPT SMP
[   51.345256] Modules linked in:
[   51.346706] CPU: 0 UID: 0 PID: 141 Comm: optee_example_a Tainted: G      D            6.14.0-gb8a233c2155a #1
[   51.347948] Tainted: [D]=DIE
[   51.348336] Hardware name: linux,dummy-virt (DT)
[   51.348970] pstate: 20402005 (nzCv daif +PAN -UAO -TCO -DIT -SSBS BTYPE=--)
[   51.349835] pc : unpin_user_pages+0x78/0xd0
[   51.350261] lr : unpin_user_pages+0xa0/0xd0
[   51.350743] sp : ffff8000805d3800
[   51.351154] x29: ffff8000805d3800 x28: fff0000001d0a300 x27: 0000000000000000
[   51.351869] x26: ffffa8f0f58fd1f0 x25: fff0000001d0a900 x24: fff0000001d0aa98
[   51.352632] x23: fff000000055ae70 x22: 0000000000000001 x21: 0000000000000001
[   51.353789] x20: fff0000007ec89c0 x19: 0000000000000011 x18: ffff8000805d37f0
[   51.354567] x17: 0000000000000000 x16: 1ffe00000026d901 x15: 0000000000000001
[   51.355290] x14: 0000000000000000 x13: 0000000000000002 x12: 0000000000038873
[   51.355984] x11: fff0000001aa2718 x10: 0000000000000001 x9 : 0000000000000001
[   51.356669] x8 : 000000000000003f x7 : 0000000000000d51 x6 : 0000000000000001
[   51.357641] x5 : ffffc1ffc0fdcf87 x4 : ffffc1ffc0fdcf87 x3 : 0000000000000002
[   51.358483] x2 : 0000000000000000 x1 : ffffc1ffc0fdcf88 x0 : ffffc1ffc0128d00
[   51.359308] Call trace:
[   51.359618]  unpin_user_pages+0x78/0xd0 (P)
[   51.360102]  tee_shm_put+0x158/0x174
[   51.360494]  tee_shm_fop_release+0x14/0x24
[   51.361118]  __fput+0xcc/0x2dc
[   51.361561]  ____fput+0x14/0x20
[   51.361909]  task_work_run+0x6c/0xc8
[   51.362239]  do_exit+0x2bc/0x91c
[   51.362700]  make_task_dead+0x84/0x180
[   51.363223]  arm64_force_sig_fault+0x0/0x70
[   51.363732]  die_kernel_fault+0x234/0x4d0
[   51.364076]  __do_kernel_fault+0x11c/0x188
[   51.364413]  do_page_fault+0x21c/0x544
[   51.364745]  do_translation_fault+0xbc/0xcc
[   51.365134]  do_mem_abort+0x44/0x94
[   51.365505]  el1_abort+0x40/0x64
[   51.365823]  el1h_64_sync_handler+0xa4/0x120
[   51.366214]  el1h_64_sync+0x6c/0x70
[   51.366672]  unpin_user_pages+0x78/0xd0 (P)
[   51.367042]  tee_shm_put+0x158/0x174
[   51.367355]  tee_shm_fop_release+0x14/0x24
[   51.367709]  __fput+0xcc/0x2dc
[   51.367998]  __fput_sync+0x70/0xb0
[   51.368294]  __arm64_sys_close+0x38/0x7c
[   51.368635]  invoke_syscall+0x48/0x110
[   51.368981]  el0_svc_common.constprop.0+0x40/0xe8
[   51.369396]  do_el0_svc+0x20/0x2c
[   51.369945]  el0_svc+0x30/0xd0
[   51.370345]  el0t_64_sync_handler+0x144/0x168
[   51.370849]  el0t_64_sync+0x198/0x19c
[   51.371205] Code: aa0203e3 eb02027f 54000109 f8627a82 (f9400444)
[   51.371642] ---[ end trace 0000000000000000 ]---
[   51.372313] Fixing recursive fault but reboot is needed!
```

TA failed to properly validate the size of input and output buffers during encryption. When zero-length input was passed, the TA accepted it and proceeded with encryption, which is a logical flaw that could lead to undefined behavior or bypasses. More critically, when an extremely large buffer size (65535 bytes) was passed, it caused a kernel crash due to a null pointer dereference, showing that the TA or driver attempted to access memory without verifying its validity. This exposes a denial-of-service (DoS) vector.

An attacker could exploit this input length validation flaw in two main ways. First, by sending large, unvalidated inputs, they could deliberately crash the system, leading to a denial-of-service (DoS) attack that makes the device unresponsive. Second, by passing zero-length or malformed inputs, they might trigger unintended behaviors in the TA—potentially bypassing checks, corrupting internal state, or setting up for further memory corruption or logic flaws in other parts of the system.

**Fuzzing with random inputs**

The following shows how DELETE_KEY is relevantly easier to execute randomly compared to other commands, while the vulnerable command from the TA reveal their vulnerability in causing several crashes.

```jsx
Fuzzing Results:
Total iterations: 1000
Unexpected successes: 50
Crashes/TEE errors: 51
Normal rejections: 899

Command IDs occurrence:
0: CREATE_KEY       	provoked   0 crashes -   0 unexpected success - out of  97 extractions
1: RECEIVE_KEY      	provoked   0 crashes -   0 unexpected success - out of  98 extractions
2: DELETE_KEY       	provoked   0 crashes -  50 unexpected success - out of  97 extractions
3: OUTPUT_KEY       	provoked   0 crashes -   0 unexpected success - out of 105 extractions
4: ENCRYPT          	provoked   0 crashes -   0 unexpected success - out of  95 extractions
5: DECRYPT          	provoked   0 crashes -   0 unexpected success - out of  96 extractions
6: VULNERABLE_COPY  	provoked  34 crashes -   0 unexpected success - out of 109 extractions
7: VULNERABLE_INDEX 	provoked  17 crashes -   0 unexpected success - out of 104 extractions
8: VERIFY           	provoked   0 crashes -   0 unexpected success - out of  99 extractions
9: INVALID_COMMAND  	provoked   0 crashes -   0 unexpected success - out of 100 extractions
```

**Discovering memory limitations**

```jsx
1. Progressive buffer size encryption test...
Starting at 8192 KiB, doubling until failure or 33554432 KiB limit
    
    Iter [1] - Size: 8192 bytes (8 KiB) - SUCCESS
    Iter [2] - Size: 16384 bytes (16 KiB) - SUCCESS
    Iter [3] - Size: 32768 bytes (32 KiB) - SUCCESS
    Iter [4] - Size: 65536 bytes (64 KiB) - SUCCESS
    Iter [5] - Size: 131072 bytes (128 KiB) - SUCCESS
    Iter [6] - Size: 262144 bytes (256 KiB) - SUCCESS
    Iter [7] - Size: 524288 bytes (512 KiB) - SUCCESS
    Iter [8] - Size: 1048576 bytes (1024 KiB) - SUCCESS
    Iter [9] - Size: 2097152 bytes (2048 KiB) - SUCCESS
    Iter [10] - Size: 4194304 bytes (4096 KiB) - SUCCESS
    Iter [11] - Size: 8388608 bytes (8192 KiB) - FAILED (0xffff000c)
    
    Summary: Successfully encrypted with 10 different buffer sizes
    Stopped at 8192 KiB due to failure
```

**Encrypting with a NULL IV**

```jsx
1. CREATE_KEY with MEMREF instead of VALUE...
  [FAIL] Wrong param type (CREATE_KEY): 0xffff0006 - Should reject (BAD_PARAMETERS)

  Test failed

2. RECEIVE_KEY with NULL buffer but size=16...
  [FAIL] NULL buffer with size>0: 0xffff0006 - Should reject or crash (BAD_PARAMETERS)

  Test failed

3. CBC encryption with NULL IV...
  [FAIL] CBC with NULL IV: 0xffff3024 - Should crash or produce garbage

  Test failed
  Warning - Test 3 caused TA to crash
  Any following invoked command without proper reinitialization will crash

4. Encryption with invalid algorithm (0xACDC)...
  Test 4 key creation failed - Crashed TA?

5. OUTPUT_KEY without previously creating a key...
   (Testing if TA validates handle existence vs just NULL check)
  [FAIL] Output uninitialized key: 0xffff3024 - Should reject (NO_DATA)

  Test failed
  Test 5 failed but not because of expected error - Crashed TA?

```

Here the 3rd test invokes the TEE for an encryption operation with a NULL IV and makes the TA panic. This results in a crash and since all the remaining tests (4 and 5) do not get to invoke their commands with a reinitialized context they result in TEEC_ERROR_TARGET_DEAD since the TEE context need to be reinitialized. The attack suite repeats these tests avoiding the third one to show how the following tests behave bypassing the crash.

## Shared memory & race condition attacks

The following is an output print of the attack, where it successfully exchanges the values between both worlds. As mentioned earlier, the new memory region was copied to a variable to ensure that the other attacks could run afterwards.

```jsx
=== RACE CONDITION ATTACK ===
This demonstrates a shared memopry race condition vulnerability
shared memory is modified between validation and use.

Starting attack: Racing to modify size from 64 to 512
Expected behavior: TA should only copy 64 bytes
Exploited behavior: TA copies 512 bytes (buffer overflow)

Attempt 1: FAILED with error 0xffff0006
Attempt 2: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 3: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 4: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 5: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 6: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 7: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 8: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 9: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]
Attempt 10: SUCCESS - Size in shared mem: 512, Copied: 512 bytes [EXPLOIT SUCCESSFUL]

=== Attack Results ===
Total attempts: 10
Successful exploits: 9
Success rate: 90%
Vulnerability confirmed: The TA read shared memory multiple times,
allowing us to change the size between validation and use.
Attack complete

```

For the second implementation, it is evident that TA fails to validate the index bounds properly and can leak sensitive data from the Secure World to an attacker in the Normal World.

```jsx
This demonstrates a shared memopry race condition vulnerability
the index that access to the array is modified

Expected behavior: TA should only access array indices 0-9 (array size)
Initial index: 5 (safe)
Attack: Racing to change index to 10-100(out-of-bounds)
Attempt 1: FAILED with error 0xffff0006
Attempt 2: Index: 20, Value: 0xff
[OUT OF BOUNDS] index 20 = 0xff
Attempt 3: Index: 16, Value: 0x03
[SECRET PIN LEAKED] secret_pin[2] = 3
Attempt 4: Index: 12, Value: 0xad
[SECRET KEY LEAKED] byte 2 of secret_key = 0xad
Attempt 5: Index: 11, Value: 0xbe
[SECRET KEY LEAKED] byte 1 of secret_key = 0xbe
Attempt 6: Index: 14, Value: 0x01
[SECRET PIN LEAKED] secret_pin[0] = 1
Attempt 7: Index: 10, Value: 0xef
[SECRET KEY LEAKED] byte 0 of secret_key = 0xef
Attempt 8: Index: 16, Value: 0x03
[SECRET PIN LEAKED] secret_pin[2] = 3
Attempt 9: Index: 13, Value: 0xde
[SECRET KEY LEAKED] byte 3 of secret_key = 0xde
Attempt 10: Index: 11, Value: 0xbe
[SECRET KEY LEAKED] byte 1 of secret_key = 0xbe
=== Attack Results ===
Total attempts: 10
Successful exploits: 9
Success rate: 90%
Vulnerability confirmed: The TA access to Out-of-band values,
Attack complete

```

## Timing attacks

The following is an output print of the attack, where it successfully found the first 4 bytes of the secret key. Note that the delay required for each guess increased with position, and finding all 24 bytes would take some time. Our artificial delay for `TEE_Wait()` was 6 milliseconds, which was short enough to guess multiple bytes in an acceptable time, but long enough to allow statistical significance in byte selection.

```jsx
===  Timing attack ===

The goal of the attack is to guess an auto-generated
AES key of size 128, 192 or 256, using timing analysis
and exception checking.

1. Creating random AES key (size unknown to attacker)...
2. Find key progressively
	a. Try to find size of key by checking errors...
		Key size: 24 bytes
	b. Try to find first 4 bytes of key...
		Current position: 0/24
			Checking 0.0%...
			Checking 12.5%...
			Checking 25.0%...
			Checking 37.5%...
			Checking 50.0%...
			Checking 62.5%...
			Checking 75.0%...
			Checking 87.5%...
			Updated guess: e3 (median: 0.0241s)
			
(... continue for 3 bytes ...)

			Checking 75.0%...
			Checking 87.5%...
			Updated guess: e36d31a2 (median: 0.0604s)
		-> Completed guess of 4 bytes of key
3. Outputting key for comparison
	Key data: : e36d31a273ace5bc228017e1627afb888be701bc889d82bb

=== Timing attack completed successfully! ===
```

# Future directions

The project has provided a valuable opportunity for us to explore the security of TEEs, particularly the consequences of mishandled vulnerabilities within the trusted environment. While most of the added vulnerabilities may not exist in a real application, it is up to the programmer to thoroughly test their program with multiple attack suites. Further work may include extending our attack suite to encompass more general cases, as well as applying them to real-world trusted applications in a safe manner.
