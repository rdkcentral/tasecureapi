/*
 * Copyright 2026 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sa_cenc.h"
#include "sa_ta_types.h"
#include "gtest/gtest.h"
#include "ta.h"

// Declared here because ta.h has an unbalanced closing brace for C++.
/* extern "C" {
sa_status ta_open_session_handler(void** session_context);
void ta_close_session_handler(void* session_context);
sa_status ta_invoke_command_handler(void* session_context, SA_COMMAND_ID command_id, const uint32_t param_types[4],
        ta_param params[4]);
}
 */
namespace {
    sa_status invokeWithSubsampleTable(uint64_t subsample_count, size_t table_size) {
        void* session = nullptr;
        EXPECT_EQ(ta_open_session_handler(&session), SA_STATUS_OK);

        sa_process_common_encryption_s command = {};
        command.api_version = API_VERSION;
        command.subsample_count = subsample_count;
        command.out_buffer_type = SA_BUFFER_TYPE_CLEAR;
        command.in_buffer_type = SA_BUFFER_TYPE_CLEAR;

        uint8_t subsamples[sizeof(sa_subsample_length_s)] = {};
        uint8_t out[16] = {};
        uint8_t in[16] = {};
        ta_param params[4] = {{&command, sizeof(command)}, {subsamples, table_size}, {out, sizeof(out)},
                {in, sizeof(in)}};
        const uint32_t param_types[4] = {TEEC_MEMREF_TEMP_INOUT, TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                TEEC_MEMREF_TEMP_INPUT};

        sa_status const status = ta_invoke_command_handler(session, SA_PROCESS_COMMON_ENCRYPTION, param_types, params);
        ta_close_session_handler(session);
        return status;
    }

    // The native entry size sizeof(sa_subsample_length) is 16 bytes on 64-bit targets and 8 bytes on 32-bit targets.
    // The count is the smallest value that makes sizeof(sa_subsample_length) * count wrap to the size of the table.
    // 64-bit: 16 * (2^60 + 1) wraps to 16. 32-bit: 8 * (2^29 + 1) wraps to 8.
    TEST(TaInvokeProcessCommonEncryption, subsampleCountWrapsSizeCheck) {
        const uint64_t subsample_count = sizeof(size_t) == 8 ? (1ULL << 60) + 1 : (1ULL << 29) + 1;
        ASSERT_EQ(invokeWithSubsampleTable(subsample_count, sizeof(sa_subsample_length)),
                SA_STATUS_INVALID_PARAMETER);
    }

    // On 32-bit targets, sizeof(sa_subsample_length) is 8 and (size_t) ((1ULL << 32) + 1) is 1.
    // A check that uses the native entry size accepts an 8-byte table, but each wire entry is 16 bytes.
    // The count 1 tests the entry size only. The count (1ULL << 32) + 1 also tests the narrowing of the count.
    TEST(TaInvokeProcessCommonEncryption, subsampleTableShorterThanWireEntries) {
        for (const uint64_t subsample_count : {1ULL, (1ULL << 32) + 1}) {
            ASSERT_EQ(invokeWithSubsampleTable(subsample_count, sizeof(sa_subsample_length_s) / 2),
                    SA_STATUS_INVALID_PARAMETER)
                    << "subsample_count = " << subsample_count;
        }
    }
} // namespace
